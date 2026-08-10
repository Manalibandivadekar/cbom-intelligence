"""Modernization Scoring Engine – computes a quantitative readiness score."""

from __future__ import annotations

from dataclasses import dataclass, field

import config
from cbom_parser import CBOMReport
from agents import RiskResult, PolicyResult, DependencyResult


@dataclass
class ScoreBreakdown:
    category: str
    score: float        # 0–100
    weight: float
    weighted_score: float
    details: str = ""


@dataclass
class ModernizationScore:
    overall_score: float = 0.0           # 0–100
    grade: str = ""                       # A, B, C, D, F
    breakdown: list[ScoreBreakdown] = field(default_factory=list)
    quantum_readiness_pct: float = 0.0    # % of algorithms that are PQC-safe
    deprecated_count: int = 0
    quantum_vulnerable_count: int = 0
    total_algorithms: int = 0
    pqc_safe_count: int = 0


class ScoringEngine:
    """Computes a 0–100 modernization readiness score from analysis results."""

    WEIGHTS = {
        "algorithm_security": 0.35,
        "quantum_readiness": 0.25,
        "policy_compliance": 0.20,
        "certificate_health": 0.10,
        "dependency_risk": 0.10,
    }

    def score(
        self,
        report: CBOMReport,
        risk_result: RiskResult,
        policy_result: PolicyResult,
        dep_result: DependencyResult,
    ) -> ModernizationScore:
        breakdowns: list[ScoreBreakdown] = []

        # 1. Algorithm Security Score
        algo_score, algo_details, stats = self._score_algorithms(report)
        breakdowns.append(ScoreBreakdown(
            category="Algorithm Security",
            score=algo_score,
            weight=self.WEIGHTS["algorithm_security"],
            weighted_score=algo_score * self.WEIGHTS["algorithm_security"],
            details=algo_details,
        ))

        # 2. Quantum Readiness Score
        qr_score, qr_details = self._score_quantum_readiness(report)
        breakdowns.append(ScoreBreakdown(
            category="Quantum Readiness",
            score=qr_score,
            weight=self.WEIGHTS["quantum_readiness"],
            weighted_score=qr_score * self.WEIGHTS["quantum_readiness"],
            details=qr_details,
        ))

        # 3. Policy Compliance Score
        pc_score, pc_details = self._score_policy(policy_result)
        breakdowns.append(ScoreBreakdown(
            category="Policy Compliance",
            score=pc_score,
            weight=self.WEIGHTS["policy_compliance"],
            weighted_score=pc_score * self.WEIGHTS["policy_compliance"],
            details=pc_details,
        ))

        # 4. Certificate Health Score
        cert_score, cert_details = self._score_certificates(report)
        breakdowns.append(ScoreBreakdown(
            category="Certificate Health",
            score=cert_score,
            weight=self.WEIGHTS["certificate_health"],
            weighted_score=cert_score * self.WEIGHTS["certificate_health"],
            details=cert_details,
        ))

        # 5. Dependency Risk Score
        dep_score, dep_details = self._score_dependencies(dep_result, risk_result)
        breakdowns.append(ScoreBreakdown(
            category="Dependency Risk",
            score=dep_score,
            weight=self.WEIGHTS["dependency_risk"],
            weighted_score=dep_score * self.WEIGHTS["dependency_risk"],
            details=dep_details,
        ))

        overall = sum(b.weighted_score for b in breakdowns)
        grade = self._grade(overall)

        algos = report.algorithms()
        total = len(algos)
        pqc_safe = sum(1 for a in algos if a.name in config.PQC_SAFE_ALGORITHMS
                       or any(s in a.name for s in ("AES", "SHA-256", "SHA-384", "SHA-512", "SHA-3")))

        return ModernizationScore(
            overall_score=round(overall, 1),
            grade=grade,
            breakdown=breakdowns,
            quantum_readiness_pct=round((pqc_safe / total * 100) if total else 100, 1),
            deprecated_count=stats["deprecated"],
            quantum_vulnerable_count=stats["quantum_vulnerable"],
            total_algorithms=total,
            pqc_safe_count=pqc_safe,
        )

    def _score_algorithms(self, report: CBOMReport) -> tuple[float, str, dict]:
        algos = report.algorithms()
        if not algos:
            return 100.0, "No algorithms found.", {"deprecated": 0, "quantum_vulnerable": 0}

        deprecated = 0
        quantum_vulnerable = 0
        safe = 0

        for a in algos:
            if a.name in config.DEPRECATED_ALGORITHMS:
                deprecated += 1
            elif a.name in config.QUANTUM_VULNERABLE_ALGORITHMS:
                quantum_vulnerable += 1
            else:
                safe += 1

        total = len(algos)
        # Each deprecated algo reduces score heavily, quantum-vulnerable moderately
        penalty = (deprecated * 25 + quantum_vulnerable * 10)
        score = max(0, 100 - penalty)

        details = (f"{safe}/{total} algorithms are currently secure. "
                   f"{deprecated} deprecated, {quantum_vulnerable} quantum-vulnerable.")
        return score, details, {"deprecated": deprecated, "quantum_vulnerable": quantum_vulnerable}

    def _score_quantum_readiness(self, report: CBOMReport) -> tuple[float, str]:
        algos = report.algorithms()
        if not algos:
            return 100.0, "No algorithms to assess."

        pqc_safe = 0
        total = 0
        for a in algos:
            total += 1
            if a.name in config.PQC_SAFE_ALGORITHMS or any(
                s in a.name for s in ("AES", "SHA-256", "SHA-384", "SHA-512", "SHA-3", "HMAC")
            ):
                pqc_safe += 1

        score = (pqc_safe / total) * 100 if total else 100
        details = f"{pqc_safe}/{total} algorithms are quantum-safe."
        return round(score, 1), details

    def _score_policy(self, policy_result: PolicyResult) -> tuple[float, str]:
        if policy_result.compliant:
            return 100.0, "Fully compliant with organisational policy."

        critical = sum(1 for v in policy_result.violations if v.severity == "CRITICAL")
        high = sum(1 for v in policy_result.violations if v.severity == "HIGH")
        medium = sum(1 for v in policy_result.violations if v.severity == "MEDIUM")

        penalty = critical * 20 + high * 10 + medium * 5
        score = max(0, 100 - penalty)
        details = (f"{len(policy_result.violations)} violations: "
                   f"{critical} critical, {high} high, {medium} medium.")
        return score, details

    def _score_certificates(self, report: CBOMReport) -> tuple[float, str]:
        certs = report.certificates()
        if not certs:
            return 100.0, "No certificates to assess."

        from datetime import datetime, timezone
        now = datetime.now(timezone.utc)
        issues = 0

        for cert in certs:
            if cert.certificate_props:
                try:
                    not_after = datetime.fromisoformat(
                        cert.certificate_props.not_valid_after.replace("Z", "+00:00")
                    )
                    days_left = (not_after - now).days
                    if days_left < 0:
                        issues += 2  # expired
                    elif days_left < 90:
                        issues += 1  # expiring soon
                except (ValueError, TypeError):
                    pass

        score = max(0, 100 - issues * 25)
        details = f"{len(certs)} certificates assessed, {issues} issues found."
        return score, details

    def _score_dependencies(self, dep_result: DependencyResult, risk_result: RiskResult) -> tuple[float, str]:
        high_blast = sum(1 for n in dep_result.nodes if n.blast_radius > 2)
        critical_risk = sum(1 for i in risk_result.items if i.risk_level == "CRITICAL")

        penalty = high_blast * 10 + critical_risk * 15
        score = max(0, 100 - penalty)
        details = (f"{high_blast} components with high blast radius, "
                   f"{critical_risk} critical-risk items.")
        return score, details

    def _grade(self, score: float) -> str:
        if score >= 90:
            return "A"
        if score >= 75:
            return "B"
        if score >= 60:
            return "C"
        if score >= 40:
            return "D"
        return "F"
