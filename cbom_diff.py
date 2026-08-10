"""CBOM Diff Engine – compares two CBOM scans of the same application (or two
applications) to track cryptographic drift and modernization progress over time.

Matching strategy: components are matched by bom-ref first (stable across
re-scans of the same app); any left unmatched fall back to a (name, asset_type)
match so the diff still works when bom-refs are regenerated between scans.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from cbom_parser import CBOMReport, CryptoComponent
from agents import Orchestrator
from scoring import ScoringEngine, ModernizationScore

_ALGO_FIELDS = ("primitive", "parameter_set", "mode", "curve")
_CERT_FIELDS = ("subject_name", "issuer_name", "not_valid_after")
_PROTO_FIELDS = ("protocol_type", "version")


@dataclass
class ComponentChange:
    bom_ref: str
    name: str
    asset_type: str
    field_changes: list[str] = field(default_factory=list)
    risk_before: str = ""
    risk_after: str = ""


@dataclass
class CBOMDiffResult:
    old_label: str
    new_label: str
    added: list[CryptoComponent] = field(default_factory=list)
    removed: list[CryptoComponent] = field(default_factory=list)
    changed: list[ComponentChange] = field(default_factory=list)
    unchanged_count: int = 0
    old_score: ModernizationScore | None = None
    new_score: ModernizationScore | None = None
    score_delta: float = 0.0
    grade_change: str = ""
    summary: str = ""


def _match_components(
    old_report: CBOMReport, new_report: CBOMReport
) -> tuple[list[tuple[CryptoComponent, CryptoComponent]], list[CryptoComponent], list[CryptoComponent]]:
    """Match components across two reports, preferring bom-ref then (name, asset_type)."""
    old_by_ref = {c.bom_ref: c for c in old_report.components}
    new_by_ref = {c.bom_ref: c for c in new_report.components}

    matched: list[tuple[CryptoComponent, CryptoComponent]] = []
    matched_old_refs: set[str] = set()
    matched_new_refs: set[str] = set()

    for ref, old_comp in old_by_ref.items():
        new_comp = new_by_ref.get(ref)
        if new_comp is not None:
            matched.append((old_comp, new_comp))
            matched_old_refs.add(ref)
            matched_new_refs.add(ref)

    remaining_old = [c for c in old_report.components if c.bom_ref not in matched_old_refs]
    remaining_new = [c for c in new_report.components if c.bom_ref not in matched_new_refs]
    used_new_indices: set[int] = set()

    for old_comp in remaining_old:
        for idx, new_comp in enumerate(remaining_new):
            if idx in used_new_indices:
                continue
            if old_comp.name == new_comp.name and old_comp.asset_type == new_comp.asset_type:
                matched.append((old_comp, new_comp))
                matched_old_refs.add(old_comp.bom_ref)
                matched_new_refs.add(new_comp.bom_ref)
                used_new_indices.add(idx)
                break

    removed = [c for c in old_report.components if c.bom_ref not in matched_old_refs]
    added = [c for c in new_report.components if c.bom_ref not in matched_new_refs]

    return matched, added, removed


def _diff_fields(old_comp: CryptoComponent, new_comp: CryptoComponent) -> list[str]:
    changes: list[str] = []

    if old_comp.algorithm_props and new_comp.algorithm_props:
        for f in _ALGO_FIELDS:
            ov = getattr(old_comp.algorithm_props, f)
            nv = getattr(new_comp.algorithm_props, f)
            if ov != nv:
                changes.append(f"{f}: {ov!r} -> {nv!r}")

    if old_comp.certificate_props and new_comp.certificate_props:
        for f in _CERT_FIELDS:
            ov = getattr(old_comp.certificate_props, f)
            nv = getattr(new_comp.certificate_props, f)
            if ov != nv:
                changes.append(f"{f}: {ov!r} -> {nv!r}")

    if old_comp.protocol_props and new_comp.protocol_props:
        for f in _PROTO_FIELDS:
            ov = getattr(old_comp.protocol_props, f)
            nv = getattr(new_comp.protocol_props, f)
            if ov != nv:
                changes.append(f"{f}: {ov!r} -> {nv!r}")

    return changes


def compute_diff(old_report: CBOMReport, new_report: CBOMReport) -> CBOMDiffResult:
    """Compare two CBOM reports and summarise cryptographic drift between them.

    Always runs rule-based (no Ollama needed) so diffs are fast and deterministic.
    """
    matched, added, removed = _match_components(old_report, new_report)

    orchestrator = Orchestrator()
    old_analysis = orchestrator.analyse(old_report, skip_llm=True)
    new_analysis = orchestrator.analyse(new_report, skip_llm=True)

    old_risk_by_ref = {i.bom_ref: i.risk_level for i in old_analysis.risk.items}
    new_risk_by_ref = {i.bom_ref: i.risk_level for i in new_analysis.risk.items}

    changed: list[ComponentChange] = []
    unchanged_count = 0
    for old_comp, new_comp in matched:
        field_changes = _diff_fields(old_comp, new_comp)
        risk_before = old_risk_by_ref.get(old_comp.bom_ref, "")
        risk_after = new_risk_by_ref.get(new_comp.bom_ref, "")
        if field_changes or risk_before != risk_after:
            changed.append(ComponentChange(
                bom_ref=new_comp.bom_ref,
                name=new_comp.name,
                asset_type=new_comp.asset_type,
                field_changes=field_changes,
                risk_before=risk_before,
                risk_after=risk_after,
            ))
        else:
            unchanged_count += 1

    scorer = ScoringEngine()
    old_score = scorer.score(old_report, old_analysis.risk, old_analysis.policy, old_analysis.dependencies)
    new_score = scorer.score(new_report, new_analysis.risk, new_analysis.policy, new_analysis.dependencies)
    score_delta = round(new_score.overall_score - old_score.overall_score, 1)

    if old_score.grade != new_score.grade:
        grade_change = f"{old_score.grade} -> {new_score.grade}"
    else:
        grade_change = f"{new_score.grade} (unchanged)"

    if score_delta > 0:
        direction = "improved"
    elif score_delta < 0:
        direction = "regressed"
    else:
        direction = "unchanged"

    summary = (
        f"Modernization score {direction} by {abs(score_delta)} point(s) "
        f"({old_score.overall_score} -> {new_score.overall_score}, grade {grade_change}). "
        f"{len(added)} component(s) added, {len(removed)} removed, "
        f"{len(changed)} changed, {unchanged_count} unchanged."
    )

    return CBOMDiffResult(
        old_label=f"{old_report.metadata.app_name} v{old_report.metadata.app_version}",
        new_label=f"{new_report.metadata.app_name} v{new_report.metadata.app_version}",
        added=added,
        removed=removed,
        changed=changed,
        unchanged_count=unchanged_count,
        old_score=old_score,
        new_score=new_score,
        score_delta=score_delta,
        grade_change=grade_change,
        summary=summary,
    )
