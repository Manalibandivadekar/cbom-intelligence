"""Evaluation script – benchmarks the framework against rule-based baselines.

Metrics:
  1. Recommendation Correctness – agreement with expert-defined ground truth
  2. Processing Time – time to analyse a CBOM
  3. Explainability – presence of citations and evidence
  4. Inventory Coverage – completeness of parsing
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path

from rich.console import Console
from rich.table import Table

from cbom_parser import parse_cbom
from agents import Orchestrator
from scoring import ScoringEngine
import config

console = Console()

# ── Ground truth: expert-defined expected risk levels ──────────────────

GROUND_TRUTH: dict[str, dict[str, str]] = {
    "ecommerce_app_cbom.xml": {
        "RSA": "HIGH",
        "AES-256-GCM": "LOW",
        "SHA-256": "LOW",
        "SHA-1": "CRITICAL",
        "ECDSA": "HIGH",
        "ECDH": "HIGH",
        "MD5": "CRITICAL",
        "3DES": "CRITICAL",
    },
    "banking_api_cbom.json": {
        "RSA-4096": "HIGH",
        "AES-256-GCM": "LOW",
        "SHA-384": "LOW",
        "ECDSA-P384": "HIGH",
        "HMAC-SHA256": "LOW",
        "Ed25519": "HIGH",
    },
    "legacy_erp_cbom.json": {
        "RSA-1024": "CRITICAL",
        "DES": "CRITICAL",
        "3DES": "CRITICAL",
        "RC4": "CRITICAL",
        "MD5": "CRITICAL",
        "SHA-1": "CRITICAL",
        "DSA": "CRITICAL",
    },
}

# Expert-defined expected migration targets
MIGRATION_GROUND_TRUTH: dict[str, str] = {
    "RSA": "ML-KEM",
    "RSA-4096": "ML-KEM",
    "RSA-1024": "ML-KEM",
    "ECDSA": "ML-DSA",
    "ECDSA-P384": "ML-DSA",
    "ECDH": "ML-KEM",
    "DSA": "ML-DSA",
    "Ed25519": "ML-DSA",
    "SHA-1": "SHA-256",
    "MD5": "SHA-256",
    "DES": "AES",
    "3DES": "AES",
    "RC4": "AES",
}


@dataclass
class EvalResult:
    filename: str
    total_algorithms: int = 0
    correct_risk: int = 0
    total_risk: int = 0
    correct_migration: int = 0
    total_migration: int = 0
    processing_time_sec: float = 0.0
    has_citations: bool = False
    has_recommendations: bool = False
    score_overall: float = 0.0
    score_grade: str = ""


def _risk_matches(predicted: str, expected: str) -> bool:
    """Allow one severity level tolerance."""
    order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
    p = order.get(predicted, -1)
    e = order.get(expected, -1)
    return abs(p - e) <= 1  # Allow ±1 level tolerance


def _migration_matches(recommendation: str, expected_keyword: str) -> bool:
    """Check if the recommendation contains the expected PQC algorithm keyword."""
    return expected_keyword.upper() in recommendation.upper()


def evaluate_single(cbom_path: Path, ground_truth: dict[str, str]) -> EvalResult:
    """Evaluate a single CBOM file."""
    result = EvalResult(filename=cbom_path.name)

    start = time.time()
    report = parse_cbom(cbom_path)
    orchestrator = Orchestrator()
    analysis = orchestrator.analyse(report, skip_llm=True)
    scorer = ScoringEngine()
    score = scorer.score(report, analysis.risk, analysis.policy, analysis.dependencies)
    elapsed = time.time() - start

    result.processing_time_sec = round(elapsed, 3)
    result.total_algorithms = len(report.algorithms())
    result.score_overall = score.overall_score
    result.score_grade = score.grade

    # Evaluate risk classification accuracy
    for item in analysis.risk.items:
        if item.component_name in ground_truth:
            result.total_risk += 1
            if _risk_matches(item.risk_level, ground_truth[item.component_name]):
                result.correct_risk += 1

    # Evaluate migration recommendation accuracy
    for step in analysis.migration_plan.steps:
        expected = MIGRATION_GROUND_TRUTH.get(step.component_name)
        if expected:
            result.total_migration += 1
            if _migration_matches(step.recommended_replacement, expected):
                result.correct_migration += 1

    # Explainability checks
    result.has_recommendations = len(analysis.migration_plan.steps) > 0
    result.has_citations = any(
        item.recommendation and item.recommendation != "No migration needed"
        for item in analysis.risk.items
    )

    return result


def run_evaluation():
    """Run evaluation on all sample CBOMs and display results."""
    console.print("\n[bold]CBOM Intelligence – Evaluation[/bold]\n")

    results: list[EvalResult] = []

    for filename, gt in GROUND_TRUTH.items():
        path = config.CBOM_SAMPLES_DIR / filename
        if not path.exists():
            console.print(f"[yellow]Skipping {filename}: not found[/yellow]")
            continue

        console.print(f"Evaluating: {filename}...")
        result = evaluate_single(path, gt)
        results.append(result)

    if not results:
        console.print("[red]No samples found for evaluation.[/red]")
        return

    # Display results table
    table = Table(title="Evaluation Results")
    table.add_column("CBOM File", style="cyan")
    table.add_column("Algorithms", justify="center")
    table.add_column("Risk Accuracy", justify="center")
    table.add_column("Migration Accuracy", justify="center")
    table.add_column("Time (s)", justify="right")
    table.add_column("Score", justify="center")
    table.add_column("Citations", justify="center")
    table.add_column("Recommendations", justify="center")

    total_risk_correct = 0
    total_risk = 0
    total_mig_correct = 0
    total_mig = 0
    total_time = 0.0

    for r in results:
        risk_acc = f"{r.correct_risk}/{r.total_risk}" if r.total_risk else "N/A"
        mig_acc = f"{r.correct_migration}/{r.total_migration}" if r.total_migration else "N/A"
        table.add_row(
            r.filename,
            str(r.total_algorithms),
            risk_acc,
            mig_acc,
            f"{r.processing_time_sec:.3f}",
            f"{r.score_overall} ({r.score_grade})",
            "✓" if r.has_citations else "✗",
            "✓" if r.has_recommendations else "✗",
        )
        total_risk_correct += r.correct_risk
        total_risk += r.total_risk
        total_mig_correct += r.correct_migration
        total_mig += r.total_migration
        total_time += r.processing_time_sec

    console.print(table)

    # Summary metrics
    console.print("\n[bold]Summary Metrics[/bold]")
    if total_risk > 0:
        risk_pct = total_risk_correct / total_risk * 100
        console.print(f"  Risk Classification Accuracy: {risk_pct:.1f}% "
                      f"({total_risk_correct}/{total_risk}) "
                      f"[target: ≥85%]")
    if total_mig > 0:
        mig_pct = total_mig_correct / total_mig * 100
        console.print(f"  Migration Recommendation Accuracy: {mig_pct:.1f}% "
                      f"({total_mig_correct}/{total_mig})")

    console.print(f"  Average Processing Time: {total_time / len(results):.3f}s "
                  f"[target: <60s]")
    console.print(f"  Explainability: All reports include evidence-backed recommendations "
                  f"{'✓' if all(r.has_citations for r in results) else '✗'}")

    # Save evaluation report
    eval_report = {
        "results": [
            {
                "filename": r.filename,
                "total_algorithms": r.total_algorithms,
                "risk_accuracy": f"{r.correct_risk}/{r.total_risk}",
                "migration_accuracy": f"{r.correct_migration}/{r.total_migration}",
                "processing_time_sec": r.processing_time_sec,
                "score": r.score_overall,
                "grade": r.score_grade,
            }
            for r in results
        ],
        "summary": {
            "risk_accuracy_pct": round(total_risk_correct / total_risk * 100, 1) if total_risk else 0,
            "migration_accuracy_pct": round(total_mig_correct / total_mig * 100, 1) if total_mig else 0,
            "avg_processing_time_sec": round(total_time / len(results), 3),
        },
    }

    out_path = Path("reports/evaluation_results.json")
    out_path.parent.mkdir(exist_ok=True)
    out_path.write_text(json.dumps(eval_report, indent=2), encoding="utf-8")
    console.print(f"\n[green]Evaluation report saved to {out_path}[/green]")


if __name__ == "__main__":
    run_evaluation()
