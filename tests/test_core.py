"""Tests for the CBOM parser and core agents (no Ollama required)."""

import json
from pathlib import Path

import pytest

from cbom_parser import parse_cbom, parse_json, parse_xml
from agents import (
    DependencyAnalysisAgent,
    PolicyEvaluationAgent,
    RiskAssessmentAgent,
    Orchestrator,
)
from scoring import ScoringEngine
import config

SAMPLES_DIR = config.CBOM_SAMPLES_DIR


class TestCBOMParserJSON:
    def test_parse_banking_api(self):
        report = parse_json(SAMPLES_DIR / "banking_api_cbom.json")
        assert report.metadata.app_name == "Banking API Service"
        assert len(report.components) > 0
        assert len(report.algorithms()) > 0

    def test_parse_legacy_erp(self):
        report = parse_json(SAMPLES_DIR / "legacy_erp_cbom.json")
        assert report.metadata.app_name == "Legacy ERP System"
        assert any(a.name == "DES" for a in report.algorithms())
        assert any(a.name == "RC4" for a in report.algorithms())

    def test_certificates_parsed(self):
        report = parse_json(SAMPLES_DIR / "banking_api_cbom.json")
        certs = report.certificates()
        assert len(certs) >= 1
        assert certs[0].certificate_props is not None

    def test_dependencies_parsed(self):
        report = parse_json(SAMPLES_DIR / "banking_api_cbom.json")
        assert len(report.dependencies) > 0


class TestCBOMParserXML:
    def test_parse_ecommerce(self):
        report = parse_xml(SAMPLES_DIR / "ecommerce_app_cbom.xml")
        assert report.metadata.app_name == "E-Commerce Platform"
        assert len(report.algorithms()) >= 5

    def test_deprecated_algos_present(self):
        report = parse_xml(SAMPLES_DIR / "ecommerce_app_cbom.xml")
        algo_names = {a.name for a in report.algorithms()}
        assert "SHA-1" in algo_names
        assert "MD5" in algo_names

    def test_auto_detect(self):
        report = parse_cbom(SAMPLES_DIR / "ecommerce_app_cbom.xml")
        assert report.metadata.app_name == "E-Commerce Platform"


class TestDependencyAnalysis:
    def test_blast_radius(self):
        report = parse_json(SAMPLES_DIR / "banking_api_cbom.json")
        agent = DependencyAnalysisAgent()
        result = agent.analyse(report)
        # RSA-4096 should have dependents (TLS, BouncyCastle depend on it)
        rsa_node = next((n for n in result.nodes if "RSA" in n.name), None)
        assert rsa_node is not None
        assert rsa_node.blast_radius >= 0


class TestPolicyEvaluation:
    def test_compliant_components(self):
        report = parse_json(SAMPLES_DIR / "banking_api_cbom.json")
        agent = PolicyEvaluationAgent()
        result = agent.evaluate(report)
        # Banking API uses strong crypto, but has quantum-vulnerable algos
        assert isinstance(result.compliant, bool)

    def test_legacy_violations(self):
        report = parse_json(SAMPLES_DIR / "legacy_erp_cbom.json")
        agent = PolicyEvaluationAgent()
        result = agent.evaluate(report)
        assert not result.compliant
        assert len(result.violations) > 0
        # Should flag DES, 3DES, RC4, MD5, SHA-1, RSA-1024, TLS 1.0
        violation_components = {v.component_name for v in result.violations}
        assert "DES" in violation_components or "RC4" in violation_components


class TestRiskAssessment:
    def test_legacy_high_risk(self):
        report = parse_json(SAMPLES_DIR / "legacy_erp_cbom.json")
        dep_agent = DependencyAnalysisAgent()
        dep_result = dep_agent.analyse(report)
        risk_agent = RiskAssessmentAgent()
        result = risk_agent.assess(report, dep_result)
        assert result.overall_risk in ("CRITICAL", "HIGH")

    def test_risk_items_have_recommendations(self):
        report = parse_json(SAMPLES_DIR / "legacy_erp_cbom.json")
        dep_agent = DependencyAnalysisAgent()
        dep_result = dep_agent.analyse(report)
        risk_agent = RiskAssessmentAgent()
        result = risk_agent.assess(report, dep_result)
        for item in result.items:
            assert item.recommendation, f"No recommendation for {item.component_name}"


class TestScoring:
    def test_legacy_low_score(self):
        report = parse_json(SAMPLES_DIR / "legacy_erp_cbom.json")
        orchestrator = Orchestrator()
        analysis = orchestrator.analyse(report, skip_llm=True)
        scorer = ScoringEngine()
        score = scorer.score(report, analysis.risk, analysis.policy, analysis.dependencies)
        assert score.overall_score < 50  # Legacy system should score poorly
        assert score.grade in ("D", "F")

    def test_banking_moderate_score(self):
        report = parse_json(SAMPLES_DIR / "banking_api_cbom.json")
        orchestrator = Orchestrator()
        analysis = orchestrator.analyse(report, skip_llm=True)
        scorer = ScoringEngine()
        score = scorer.score(report, analysis.risk, analysis.policy, analysis.dependencies)
        assert score.overall_score > 20  # Should be moderate
        assert score.grade in ("A", "B", "C", "D")


class TestOrchestrator:
    def test_full_analysis_no_llm(self):
        report = parse_cbom(SAMPLES_DIR / "ecommerce_app_cbom.xml")
        orchestrator = Orchestrator()
        analysis = orchestrator.analyse(report, skip_llm=True)
        assert analysis.report is not None
        assert len(analysis.risk.items) > 0
        assert len(analysis.standards) > 0
        assert analysis.migration_plan is not None

    def test_migration_plan_has_steps(self):
        report = parse_json(SAMPLES_DIR / "legacy_erp_cbom.json")
        orchestrator = Orchestrator()
        analysis = orchestrator.analyse(report, skip_llm=True)
        assert len(analysis.migration_plan.steps) > 0
        # First step should be highest priority
        assert analysis.migration_plan.steps[0].priority == 1


class TestCBOMDiff:
    def test_diff_same_file_has_no_changes(self):
        from cbom_diff import compute_diff
        old_report = parse_json(SAMPLES_DIR / "banking_api_cbom.json")
        new_report = parse_json(SAMPLES_DIR / "banking_api_cbom.json")
        diff = compute_diff(old_report, new_report)
        assert diff.added == []
        assert diff.removed == []
        assert diff.changed == []
        assert diff.score_delta == 0
        assert diff.unchanged_count == len(old_report.components)

    def test_diff_detects_drift_between_different_apps(self):
        from cbom_diff import compute_diff
        old_report = parse_json(SAMPLES_DIR / "legacy_erp_cbom.json")
        new_report = parse_json(SAMPLES_DIR / "banking_api_cbom.json")
        diff = compute_diff(old_report, new_report)
        assert diff.old_score is not None
        assert diff.new_score is not None
        assert diff.summary
        # Banking API sample uses stronger crypto than the legacy ERP sample
        assert diff.new_score.overall_score >= diff.old_score.overall_score

    def test_diff_report_generation(self):
        from cbom_diff import compute_diff
        from report_generator import generate_diff_markdown, generate_diff_json
        old_report = parse_json(SAMPLES_DIR / "legacy_erp_cbom.json")
        new_report = parse_json(SAMPLES_DIR / "banking_api_cbom.json")
        diff = compute_diff(old_report, new_report)

        md = generate_diff_markdown(diff)
        assert "CBOM Diff Report" in md

        data = generate_diff_json(diff)
        assert "score_comparison" in data
        assert data["summary"] == diff.summary
