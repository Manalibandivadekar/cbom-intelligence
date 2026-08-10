"""CLI entry point for CBOM Intelligence.

Usage:
  python main.py analyse <cbom_file> [--llm] [--output <dir>]
  python main.py build-kb [--force]
  python main.py evaluate
  python main.py index-cbom <cbom_file>
  python main.py ask-cbom "<question>" [--app <name>] [--top-k N]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich.panel import Panel

from cbom_parser import parse_cbom
from agents import Orchestrator
from scoring import ScoringEngine
from report_generator import generate_markdown_report, save_report
import config

console = Console()


def cmd_analyse(args):
    """Run full CBOM analysis."""
    console.print(f"\n[bold]Analysing CBOM:[/bold] {args.cbom_file}\n")

    report = parse_cbom(args.cbom_file)
    console.print(Panel(report.summary_text(), title="CBOM Inventory"))

    orchestrator = Orchestrator()
    analysis = orchestrator.analyse(report, skip_llm=not args.llm)

    scorer = ScoringEngine()
    score = scorer.score(report, analysis.risk, analysis.policy, analysis.dependencies)

    # Display score
    table = Table(title="Modernization Score")
    table.add_column("Category", style="cyan")
    table.add_column("Score", justify="right")
    table.add_column("Details")
    for b in score.breakdown:
        table.add_row(b.category, f"{b.score:.0f}/100", b.details)
    table.add_row("[bold]OVERALL[/bold]", f"[bold]{score.overall_score}/100 ({score.grade})[/bold]", "")
    console.print(table)

    # Display risk
    risk_table = Table(title="Risk Assessment")
    risk_table.add_column("Component", style="cyan")
    risk_table.add_column("Risk", justify="center")
    risk_table.add_column("Score", justify="center")
    risk_table.add_column("Recommendation")
    for item in analysis.risk.items:
        color = {"CRITICAL": "red", "HIGH": "yellow", "MEDIUM": "blue", "LOW": "green"}[item.risk_level]
        risk_table.add_row(item.component_name, f"[{color}]{item.risk_level}[/{color}]",
                           str(item.risk_score), item.recommendation)
    console.print(risk_table)

    # Display policy
    if not analysis.policy.compliant:
        pol_table = Table(title="Policy Violations")
        pol_table.add_column("Component")
        pol_table.add_column("Severity")
        pol_table.add_column("Violation")
        for v in analysis.policy.violations:
            pol_table.add_row(v.component_name, v.severity, v.violation)
        console.print(pol_table)
    else:
        console.print("[green]✓ All components comply with policy.[/green]")

    # Display migration steps
    if analysis.migration_plan.steps:
        mig_table = Table(title="Migration Roadmap")
        mig_table.add_column("#", justify="right")
        mig_table.add_column("Component")
        mig_table.add_column("Current → Replacement")
        mig_table.add_column("Effort")
        for step in analysis.migration_plan.steps:
            mig_table.add_row(
                str(step.priority),
                step.component_name,
                f"{step.current_algorithm} → {step.recommended_replacement}",
                step.effort,
            )
        console.print(mig_table)

    console.print(f"\n[bold]Timeline:[/bold] {analysis.migration_plan.timeline_recommendation}")

    # Save reports
    if args.output:
        md_path, json_path = save_report(analysis, score, args.output)
        console.print(f"\n[green]Reports saved to:[/green]")
        console.print(f"  Markdown: {md_path}")
        console.print(f"  JSON:     {json_path}")


def cmd_build_kb(args):
    """Build or rebuild the RAG knowledge base."""
    from knowledge_base import build_knowledge_base
    console.print("[bold]Building knowledge base...[/bold]")
    build_knowledge_base(force_rebuild=args.force)
    console.print("[green]✓ Knowledge base ready.[/green]")


def cmd_add_knowledge(args):
    """Add a new document to the knowledge base incrementally."""
    from knowledge_base import add_document_to_kb
    console.print(f"[bold]Adding document:[/bold] {args.file}")
    count = add_document_to_kb(
        args.file,
        source_org=args.source_org,
        category=args.category,
    )
    console.print(f"[green]✓ Added {count} chunks from {args.file}[/green]")
    console.print(f"  Source: {args.source_org}, Category: {args.category}")


def cmd_evaluate(args):
    """Run evaluation on all sample CBOMs."""
    from evaluate import run_evaluation
    run_evaluation()


def cmd_index_cbom(args):
    """Index a CBOM's components into KB-A so they can be queried with ask-cbom."""
    from knowledge_base import index_cbom_components
    console.print(f"[bold]Indexing components from:[/bold] {args.cbom_file}")
    report = parse_cbom(args.cbom_file)
    index_cbom_components(report)
    console.print(f"[green]✓ Indexed {len(report.components)} components "
                  f"(application: {report.metadata.app_name})[/green]")


def cmd_ask_cbom(args):
    """Ask a natural language question over previously indexed CBOM components."""
    from knowledge_base import query_cbom_components
    filter_metadata = {"application": args.app} if args.app else None
    results = query_cbom_components(args.question, top_k=args.top_k, filter_metadata=filter_metadata)

    if not results:
        console.print("[yellow]No indexed components found. Run 'index-cbom <file>' first.[/yellow]")
        return

    table = Table(title=f"Answers for: {args.question}")
    table.add_column("Component", style="cyan")
    table.add_column("Application")
    table.add_column("Score", justify="right")
    table.add_column("Content")
    for r in results:
        table.add_row(r["name"], r["application"], f"{r['relevance_score']:.2f}", r["content"][:200])
    console.print(table)


def cmd_diff(args):
    """Compare two CBOM files to track cryptographic drift/debt over time."""
    from cbom_diff import compute_diff
    from report_generator import save_diff_report

    console.print(f"\n[bold]Comparing CBOMs:[/bold]\n  Baseline: {args.old_cbom}\n  Compared: {args.new_cbom}\n")

    old_report = parse_cbom(args.old_cbom)
    new_report = parse_cbom(args.new_cbom)
    diff = compute_diff(old_report, new_report)

    console.print(Panel(diff.summary, title="Diff Summary"))

    if diff.old_score and diff.new_score:
        score_table = Table(title="Modernization Score Comparison")
        score_table.add_column("Metric")
        score_table.add_column("Baseline", justify="right")
        score_table.add_column("Compared", justify="right")
        score_table.add_column("Delta", justify="right")
        score_table.add_row(
            "Score",
            f"{diff.old_score.overall_score}/100 ({diff.old_score.grade})",
            f"{diff.new_score.overall_score}/100 ({diff.new_score.grade})",
            f"{diff.score_delta:+.1f}",
        )
        console.print(score_table)

    if diff.added:
        table = Table(title="Added Components")
        table.add_column("Name")
        table.add_column("Type")
        for c in diff.added:
            table.add_row(c.name, c.asset_type)
        console.print(table)

    if diff.removed:
        table = Table(title="Removed Components")
        table.add_column("Name")
        table.add_column("Type")
        for c in diff.removed:
            table.add_row(c.name, c.asset_type)
        console.print(table)

    if diff.changed:
        table = Table(title="Changed Components")
        table.add_column("Name")
        table.add_column("Risk Before → After")
        table.add_column("Field Changes")
        for c in diff.changed:
            risk = f"{c.risk_before} → {c.risk_after}" if c.risk_before != c.risk_after else c.risk_before
            table.add_row(c.name, risk, "; ".join(c.field_changes) if c.field_changes else "—")
        console.print(table)

    console.print(f"\n[bold]Unchanged components:[/bold] {diff.unchanged_count}")

    if args.output:
        md_path, json_path = save_diff_report(diff, args.output)
        console.print(f"\n[green]Diff reports saved to:[/green]")
        console.print(f"  Markdown: {md_path}")
        console.print(f"  JSON:     {json_path}")


def main():
    parser = argparse.ArgumentParser(
        description="CBOM Intelligence – Cryptographic Modernization Framework"
    )
    sub = parser.add_subparsers(dest="command")

    # analyse
    p_analyse = sub.add_parser("analyse", help="Analyse a CBOM file")
    p_analyse.add_argument("cbom_file", help="Path to CBOM file (JSON or XML)")
    p_analyse.add_argument("--llm", action="store_true", help="Enable LLM analysis via Ollama")
    p_analyse.add_argument("--output", "-o", default="reports", help="Output directory for reports")

    # build-kb
    p_kb = sub.add_parser("build-kb", help="Build the RAG knowledge base")
    p_kb.add_argument("--force", action="store_true", help="Force rebuild")

    # add-knowledge
    p_add = sub.add_parser("add-knowledge", help="Add a new document to the knowledge base (incremental)")
    p_add.add_argument("file", help="Path to Markdown file to add")
    p_add.add_argument("--source-org", default="unknown",
                       help="Source organization (NIST, NSA, TNO, PaloAlto, OWASP, ETSI, BSI, etc.)")
    p_add.add_argument("--category", default="general",
                       help="Document category (standard, policy, migration_guide, reference, specification)")

    # evaluate
    sub.add_parser("evaluate", help="Run evaluation on sample CBOMs")

    # index-cbom
    p_index = sub.add_parser("index-cbom", help="Index a CBOM's components for natural-language querying (KB-A)")
    p_index.add_argument("cbom_file", help="Path to CBOM file (JSON or XML)")

    # ask-cbom
    p_ask = sub.add_parser("ask-cbom", help="Ask a question over previously indexed CBOM components")
    p_ask.add_argument("question", help="Natural language question")
    p_ask.add_argument("--app", default=None, help="Restrict to components from this application name")
    p_ask.add_argument("--top-k", type=int, default=5, help="Number of results to return")

    # diff
    p_diff = sub.add_parser("diff", help="Compare two CBOM files (track crypto debt over time)")
    p_diff.add_argument("old_cbom", help="Path to the older/baseline CBOM file")
    p_diff.add_argument("new_cbom", help="Path to the newer CBOM file")
    p_diff.add_argument("--output", "-o", default=None, help="Output directory for the diff report")

    args = parser.parse_args()
    if args.command == "analyse":
        cmd_analyse(args)
    elif args.command == "build-kb":
        cmd_build_kb(args)
    elif args.command == "add-knowledge":
        cmd_add_knowledge(args)
    elif args.command == "evaluate":
        cmd_evaluate(args)
    elif args.command == "diff":
        cmd_diff(args)
    elif args.command == "index-cbom":
        cmd_index_cbom(args)
    elif args.command == "ask-cbom":
        cmd_ask_cbom(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
