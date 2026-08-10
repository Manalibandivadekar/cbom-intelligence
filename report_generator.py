"""Report Generator – produces structured Markdown and JSON reports."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from agents import AnalysisResult
from scoring import ModernizationScore, ScoringEngine
from cbom_diff import CBOMDiffResult


def generate_markdown_report(analysis: AnalysisResult, score: ModernizationScore) -> str:
    """Generate a comprehensive Markdown report from the analysis."""
    lines: list[str] = []
    report = analysis.report

    lines.append("# CBOM Intelligence – Cryptographic Modernization Report")
    lines.append(f"\n**Generated:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}")
    lines.append(f"**Application:** {report.metadata.app_name} v{report.metadata.app_version}")
    lines.append(f"**Source CBOM:** {report.source_file}")

    # ── Executive Summary ──
    lines.append("\n---\n## Executive Summary\n")
    lines.append(f"| Metric | Value |")
    lines.append(f"|--------|-------|")
    lines.append(f"| **Modernization Score** | **{score.overall_score}/100 (Grade: {score.grade})** |")
    lines.append(f"| Quantum Readiness | {score.quantum_readiness_pct}% |")
    lines.append(f"| Total Algorithms | {score.total_algorithms} |")
    lines.append(f"| PQC-Safe | {score.pqc_safe_count} |")
    lines.append(f"| Quantum-Vulnerable | {score.quantum_vulnerable_count} |")
    lines.append(f"| Deprecated | {score.deprecated_count} |")
    lines.append(f"| Overall Risk | {analysis.risk.overall_risk} |")
    lines.append(f"| Policy Compliant | {'Yes' if analysis.policy.compliant else 'No'} |")

    # ── Score Breakdown ──
    lines.append("\n## Score Breakdown\n")
    lines.append("| Category | Score | Weight | Weighted | Details |")
    lines.append("|----------|-------|--------|----------|---------|")
    for b in score.breakdown:
        lines.append(f"| {b.category} | {b.score:.0f} | {b.weight:.0%} | "
                     f"{b.weighted_score:.1f} | {b.details} |")

    # ── Cryptographic Inventory ──
    lines.append("\n## Cryptographic Inventory\n")
    lines.append(report.summary_text())

    lines.append("\n### Algorithms\n")
    lines.append("| Name | Primitive | Key/Param Size | Functions | Status |")
    lines.append("|------|-----------|----------------|-----------|--------|")
    for algo in report.algorithms():
        ap = algo.algorithm_props
        primitive = ap.primitive if ap else ""
        param = ap.parameter_set if ap else ""
        funcs = ", ".join(ap.crypto_functions) if ap else ""
        status = _algo_status(algo.name)
        lines.append(f"| {algo.name} | {primitive} | {param} | {funcs} | {status} |")

    if report.certificates():
        lines.append("\n### Certificates\n")
        lines.append("| Name | Subject | Issuer | Valid Until | Status |")
        lines.append("|------|---------|--------|------------|--------|")
        for cert in report.certificates():
            cp = cert.certificate_props
            if cp:
                lines.append(f"| {cert.name} | {cp.subject_name} | {cp.issuer_name} | "
                             f"{cp.not_valid_after} | {_cert_status(cp.not_valid_after)} |")

    if report.protocols():
        lines.append("\n### Protocols\n")
        lines.append("| Name | Type | Version | Cipher Suites |")
        lines.append("|------|------|---------|---------------|")
        for proto in report.protocols():
            pp = proto.protocol_props
            if pp:
                suites = ", ".join(pp.cipher_suites[:3])
                if len(pp.cipher_suites) > 3:
                    suites += f" (+{len(pp.cipher_suites) - 3} more)"
                lines.append(f"| {proto.name} | {pp.protocol_type} | {pp.version} | {suites} |")

    # ── Risk Assessment ──
    lines.append("\n## Risk Assessment\n")
    lines.append(f"**Overall Risk Level:** {analysis.risk.overall_risk} "
                 f"(score: {analysis.risk.overall_score})\n")
    lines.append("| Component | Risk Level | Score | Reasons | Recommendation |")
    lines.append("|-----------|-----------|-------|---------|----------------|")
    for item in analysis.risk.items:
        reasons = "; ".join(item.reasons)
        lines.append(f"| {item.component_name} | {item.risk_level} | {item.risk_score}/4 | "
                     f"{reasons} | {item.recommendation} |")

    # ── Policy Violations ──
    lines.append("\n## Policy Compliance\n")
    if analysis.policy.compliant:
        lines.append("All components comply with organisational policy.\n")
    else:
        lines.append(f"**{len(analysis.policy.violations)} violation(s) found:**\n")
        lines.append("| Component | Severity | Violation |")
        lines.append("|-----------|----------|-----------|")
        for v in analysis.policy.violations:
            lines.append(f"| {v.component_name} | {v.severity} | {v.violation} |")

    # ── Dependency Analysis ──
    lines.append("\n## Dependency Analysis\n")
    if analysis.dependencies.nodes:
        lines.append("| Component | Blast Radius | Depth | Dependents |")
        lines.append("|-----------|-------------|-------|------------|")
        for node in analysis.dependencies.nodes:
            if node.blast_radius > 0 or node.dependents:
                deps = ", ".join(node.dependents) if node.dependents else "—"
                lines.append(f"| {node.name} | {node.blast_radius} | {node.depth} | {deps} |")

    # ── Migration Roadmap ──
    lines.append("\n## Migration Roadmap\n")
    lines.append(f"**Timeline:** {analysis.migration_plan.timeline_recommendation}\n")

    if analysis.migration_plan.steps:
        lines.append("| Priority | Component | Current | Replacement | Effort | Rationale |")
        lines.append("|----------|-----------|---------|-------------|--------|-----------|")
        for step in analysis.migration_plan.steps:
            lines.append(f"| {step.priority} | {step.component_name} | {step.current_algorithm} | "
                         f"{step.recommended_replacement} | {step.effort} | {step.rationale} |")

    if analysis.migration_plan.summary:
        lines.append(f"\n### Detailed Plan\n\n{analysis.migration_plan.summary}")

    # ── Standards References ──
    if analysis.standards:
        lines.append("\n## Standards Analysis (RAG-Retrieved)\n")
        for sr in analysis.standards:
            lines.append(f"### {sr.algorithm_name}\n")
            lines.append(sr.llm_analysis)
            if sr.retrieved_context:
                lines.append("\n**Sources:**")
                sources = set(r["source"] for r in sr.retrieved_context)
                for src in sources:
                    lines.append(f"- {Path(src).name}")
            lines.append("")

    lines.append("\n---\n*Report generated by CBOM Intelligence Framework*")
    return "\n".join(lines)


def generate_json_report(analysis: AnalysisResult, score: ModernizationScore) -> dict:
    """Generate a JSON-serializable report dictionary."""
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "application": {
            "name": analysis.report.metadata.app_name,
            "version": analysis.report.metadata.app_version,
            "source_cbom": analysis.report.source_file,
        },
        "modernization_score": {
            "overall": score.overall_score,
            "grade": score.grade,
            "quantum_readiness_pct": score.quantum_readiness_pct,
            "breakdown": [
                {
                    "category": b.category,
                    "score": b.score,
                    "weight": b.weight,
                    "weighted_score": b.weighted_score,
                    "details": b.details,
                }
                for b in score.breakdown
            ],
        },
        "inventory": {
            "total_components": len(analysis.report.components),
            "algorithms": len(analysis.report.algorithms()),
            "certificates": len(analysis.report.certificates()),
            "protocols": len(analysis.report.protocols()),
            "libraries": len(analysis.report.libraries()),
        },
        "risk_assessment": {
            "overall_risk": analysis.risk.overall_risk,
            "overall_score": analysis.risk.overall_score,
            "items": [
                {
                    "component": i.component_name,
                    "risk_level": i.risk_level,
                    "risk_score": i.risk_score,
                    "reasons": i.reasons,
                    "recommendation": i.recommendation,
                }
                for i in analysis.risk.items
            ],
        },
        "policy_compliance": {
            "compliant": analysis.policy.compliant,
            "violations": [
                {
                    "component": v.component_name,
                    "severity": v.severity,
                    "violation": v.violation,
                }
                for v in analysis.policy.violations
            ],
        },
        "migration_plan": {
            "timeline": analysis.migration_plan.timeline_recommendation,
            "steps": [
                {
                    "priority": s.priority,
                    "component": s.component_name,
                    "current": s.current_algorithm,
                    "replacement": s.recommended_replacement,
                    "effort": s.effort,
                    "rationale": s.rationale,
                    "dependencies_affected": s.dependencies_affected,
                }
                for s in analysis.migration_plan.steps
            ],
        },
    }


def save_report(analysis: AnalysisResult, score: ModernizationScore, output_dir: str | Path):
    """Save both Markdown and JSON reports to the output directory."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    app_name = analysis.report.metadata.app_name.replace(" ", "_").lower()
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    md_path = out / f"report_{app_name}_{timestamp}.md"
    md_path.write_text(generate_markdown_report(analysis, score), encoding="utf-8")

    json_path = out / f"report_{app_name}_{timestamp}.json"
    json_path.write_text(json.dumps(generate_json_report(analysis, score), indent=2), encoding="utf-8")

    return md_path, json_path


# ── helpers ────────────────────────────────────────────────────────────

def _algo_status(name: str) -> str:
    from config import DEPRECATED_ALGORITHMS, QUANTUM_VULNERABLE_ALGORITHMS, PQC_SAFE_ALGORITHMS
    if name in DEPRECATED_ALGORITHMS:
        return "DEPRECATED"
    if name in QUANTUM_VULNERABLE_ALGORITHMS:
        return "QUANTUM-VULNERABLE"
    if name in PQC_SAFE_ALGORITHMS or any(s in name for s in ("AES", "SHA-256", "SHA-384", "SHA-512")):
        return "SECURE"
    return "REVIEW"


def _cert_status(not_valid_after: str) -> str:
    from datetime import datetime, timezone
    try:
        expiry = datetime.fromisoformat(not_valid_after.replace("Z", "+00:00"))
        days = (expiry - datetime.now(timezone.utc)).days
        if days < 0:
            return f"EXPIRED ({abs(days)}d ago)"
        if days < 30:
            return f"EXPIRING ({days}d)"
        return f"VALID ({days}d)"
    except (ValueError, TypeError):
        return "UNKNOWN"


# ── CBOM Diff Reports ──────────────────────────────────────────────────

def generate_diff_markdown(diff: CBOMDiffResult) -> str:
    """Generate a Markdown report describing cryptographic drift between two CBOMs."""
    lines: list[str] = []

    lines.append("# CBOM Diff Report – Cryptographic Drift Analysis")
    lines.append(f"\n**Generated:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}")
    lines.append(f"**Baseline:** {diff.old_label}")
    lines.append(f"**Compared:** {diff.new_label}")

    lines.append("\n---\n## Summary\n")
    lines.append(diff.summary)

    if diff.old_score and diff.new_score:
        lines.append("\n## Modernization Score Comparison\n")
        lines.append("| | Baseline | Compared | Delta |")
        lines.append("|---|---------|----------|-------|")
        lines.append(f"| Score | {diff.old_score.overall_score}/100 ({diff.old_score.grade}) | "
                     f"{diff.new_score.overall_score}/100 ({diff.new_score.grade}) | {diff.score_delta:+.1f} |")
        qr_delta = diff.new_score.quantum_readiness_pct - diff.old_score.quantum_readiness_pct
        lines.append(f"| Quantum Readiness | {diff.old_score.quantum_readiness_pct}% | "
                     f"{diff.new_score.quantum_readiness_pct}% | {qr_delta:+.1f}% |")

    if diff.added:
        lines.append("\n## Added Components\n")
        lines.append("| Name | Type |")
        lines.append("|------|------|")
        for c in diff.added:
            lines.append(f"| {c.name} | {c.asset_type} |")

    if diff.removed:
        lines.append("\n## Removed Components\n")
        lines.append("| Name | Type |")
        lines.append("|------|------|")
        for c in diff.removed:
            lines.append(f"| {c.name} | {c.asset_type} |")

    if diff.changed:
        lines.append("\n## Changed Components\n")
        lines.append("| Name | Risk Before → After | Field Changes |")
        lines.append("|------|---------------------|---------------|")
        for c in diff.changed:
            if c.risk_before != c.risk_after:
                risk = f"{c.risk_before} → {c.risk_after}"
            else:
                risk = c.risk_before or "—"
            field_text = "; ".join(c.field_changes) if c.field_changes else "—"
            lines.append(f"| {c.name} | {risk} | {field_text} |")

    lines.append(f"\n**Unchanged components:** {diff.unchanged_count}")
    lines.append("\n---\n*Report generated by CBOM Intelligence Framework*")
    return "\n".join(lines)


def generate_diff_json(diff: CBOMDiffResult) -> dict:
    """Generate a JSON-serializable diff report dictionary."""
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "baseline": diff.old_label,
        "compared": diff.new_label,
        "summary": diff.summary,
        "score_comparison": {
            "baseline": {
                "overall": diff.old_score.overall_score,
                "grade": diff.old_score.grade,
                "quantum_readiness_pct": diff.old_score.quantum_readiness_pct,
            } if diff.old_score else None,
            "compared": {
                "overall": diff.new_score.overall_score,
                "grade": diff.new_score.grade,
                "quantum_readiness_pct": diff.new_score.quantum_readiness_pct,
            } if diff.new_score else None,
            "score_delta": diff.score_delta,
            "grade_change": diff.grade_change,
        },
        "added": [{"name": c.name, "asset_type": c.asset_type} for c in diff.added],
        "removed": [{"name": c.name, "asset_type": c.asset_type} for c in diff.removed],
        "changed": [
            {
                "name": c.name,
                "asset_type": c.asset_type,
                "field_changes": c.field_changes,
                "risk_before": c.risk_before,
                "risk_after": c.risk_after,
            }
            for c in diff.changed
        ],
        "unchanged_count": diff.unchanged_count,
    }


def save_diff_report(diff: CBOMDiffResult, output_dir: str | Path):
    """Save both Markdown and JSON diff reports to the output directory."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    md_path = out / f"diff_{timestamp}.md"
    md_path.write_text(generate_diff_markdown(diff), encoding="utf-8")

    json_path = out / f"diff_{timestamp}.json"
    json_path.write_text(json.dumps(generate_diff_json(diff), indent=2), encoding="utf-8")

    return md_path, json_path
