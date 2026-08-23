"""Multi-agent orchestration framework for CBOM analysis.

Agents
------
1. Standards Retrieval Agent   – queries the RAG knowledge base
2. Dependency Analysis Agent   – analyses CBOM dependency graph
3. Policy Evaluation Agent     – checks against organisational policies
4. Risk Assessment Agent       – scores cryptographic risk
5. Migration Planning Agent    – produces the final roadmap

The Orchestrator coordinates all agents and merges their outputs.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from langchain_ollama import OllamaLLM
from langchain_core.prompts import PromptTemplate

import config
from cbom_parser import CBOMReport, CryptoComponent
from knowledge_base import query_knowledge_base


# ── LLM helper ─────────────────────────────────────────────────────────

def get_llm(temperature: float = 0.1) -> OllamaLLM:
    return OllamaLLM(
        model=config.LLM_MODEL,
        base_url=config.OLLAMA_BASE_URL,
        temperature=temperature,
    )


# ── Agent result models ────────────────────────────────────────────────

@dataclass
class StandardsResult:
    algorithm_name: str
    retrieved_context: list[dict] = field(default_factory=list)
    llm_analysis: str = ""


@dataclass
class DependencyNode:
    bom_ref: str
    name: str
    dependents: list[str] = field(default_factory=list)
    depth: int = 0
    blast_radius: int = 0


@dataclass
class DependencyResult:
    nodes: list[DependencyNode] = field(default_factory=list)
    summary: str = ""


@dataclass
class PolicyViolation:
    component_name: str
    bom_ref: str
    violation: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW


@dataclass
class PolicyResult:
    violations: list[PolicyViolation] = field(default_factory=list)
    compliant: bool = True
    summary: str = ""


@dataclass
class RiskItem:
    component_name: str
    bom_ref: str
    risk_level: str  # CRITICAL, HIGH, MEDIUM, LOW
    risk_score: int  # 1-4
    reasons: list[str] = field(default_factory=list)
    recommendation: str = ""


@dataclass
class RiskResult:
    items: list[RiskItem] = field(default_factory=list)
    overall_risk: str = ""
    overall_score: float = 0.0
    summary: str = ""


@dataclass
class MigrationStep:
    priority: int
    component_name: str
    bom_ref: str
    current_algorithm: str
    recommended_replacement: str
    effort: str  # LOW, MEDIUM, HIGH
    rationale: str = ""
    dependencies_affected: list[str] = field(default_factory=list)


@dataclass
class MigrationPlan:
    steps: list[MigrationStep] = field(default_factory=list)
    summary: str = ""
    timeline_recommendation: str = ""


# ── 1. Standards Retrieval Agent ───────────────────────────────────────

STANDARDS_PROMPT = PromptTemplate(
    input_variables=["algorithm", "context"],
    template="""You are a cryptographic standards expert and PQC migration advisor.

Analyse the algorithm "{algorithm}" using ONLY the retrieved evidence below.
If evidence is insufficient, say "Insufficient evidence."

Retrieved Evidence:
{context}

Respond in this EXACT format:
STATUS: [secure / deprecated / quantum-vulnerable]
STANDARD: [relevant NIST/CNSA/ETSI reference]
REPLACEMENT: [recommended PQC replacement algorithm, or "None needed"]
URGENCY: [immediate / short-term / medium-term / monitor]
CONFIDENCE: [0.0-1.0 based on evidence quality]
REASONING: [2-3 sentence explanation citing specific evidence]""",
)


class StandardsRetrievalAgent:
    """Queries the RAG knowledge base for standards information about each algorithm."""

    def __init__(self):
        self.llm = get_llm()

    def analyse_algorithm(self, algo_name: str) -> StandardsResult:
        from knowledge_base import query_for_algorithm, compress_context

        retrieved = query_for_algorithm(algo_name, top_k=5)
        context = compress_context(retrieved, max_tokens=1500)

        chain = STANDARDS_PROMPT | self.llm
        analysis = chain.invoke({"algorithm": algo_name, "context": context})

        return StandardsResult(
            algorithm_name=algo_name,
            retrieved_context=retrieved,
            llm_analysis=analysis.strip() if isinstance(analysis, str) else str(analysis),
        )

    def analyse_all(self, report: CBOMReport) -> list[StandardsResult]:
        results = []
        for comp in report.algorithms():
            results.append(self.analyse_algorithm(comp.name))
        return results


# ── 2. Dependency Analysis Agent ───────────────────────────────────────

class DependencyAnalysisAgent:
    """Analyses the CBOM dependency graph to find blast radius and depth."""

    def analyse(self, report: CBOMReport) -> DependencyResult:
        nodes: list[DependencyNode] = []

        for comp in report.components:
            dependents = report.dependents_of(comp.bom_ref)
            blast = self._compute_blast_radius(report, comp.bom_ref, set())
            nodes.append(DependencyNode(
                bom_ref=comp.bom_ref,
                name=comp.name,
                dependents=dependents,
                depth=self._compute_depth(report, comp.bom_ref, set()),
                blast_radius=blast,
            ))

        nodes.sort(key=lambda n: n.blast_radius, reverse=True)

        lines = []
        for n in nodes:
            if n.blast_radius > 0:
                lines.append(f"- {n.name}: blast radius {n.blast_radius}, "
                             f"depth {n.depth}, dependents: {n.dependents}")

        return DependencyResult(
            nodes=nodes,
            summary="\n".join(lines) if lines else "No significant dependency chains found.",
        )

    def _compute_blast_radius(self, report: CBOMReport, ref: str, visited: set) -> int:
        if ref in visited:
            return 0
        visited.add(ref)
        dependents = report.dependents_of(ref)
        count = len(dependents)
        for d in dependents:
            count += self._compute_blast_radius(report, d, visited)
        return count

    def _compute_depth(self, report: CBOMReport, ref: str, visited: set) -> int:
        if ref in visited:
            return 0
        visited.add(ref)
        dependents = report.dependents_of(ref)
        if not dependents:
            return 0
        return 1 + max(self._compute_depth(report, d, visited) for d in dependents)


# ── 3. Policy Evaluation Agent ─────────────────────────────────────────

DEFAULT_POLICY = {
    "min_rsa_key_size": 2048,
    "min_symmetric_key_size": 128,
    "banned_algorithms": {"MD5", "SHA-1", "SHA1", "DES", "3DES", "RC4", "RC2", "Blowfish"},
    "banned_protocols": {"SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1"},
    "require_pqc_readiness": True,
    "max_certificate_validity_days": 398,
}


class PolicyEvaluationAgent:
    """Checks cryptographic components against organisational policy."""

    def __init__(self, policy: dict[str, Any] | None = None):
        self.policy = policy or DEFAULT_POLICY

    def evaluate(self, report: CBOMReport) -> PolicyResult:
        violations: list[PolicyViolation] = []

        for comp in report.algorithms():
            self._check_algorithm(comp, violations)

        for comp in report.protocols():
            self._check_protocol(comp, violations)

        for comp in report.certificates():
            self._check_certificate(comp, violations)

        compliant = len(violations) == 0
        summary_lines = [f"Policy check: {'COMPLIANT' if compliant else 'NON-COMPLIANT'}"]
        summary_lines.append(f"Violations found: {len(violations)}")
        for v in violations:
            summary_lines.append(f"  [{v.severity}] {v.component_name}: {v.violation}")

        return PolicyResult(
            violations=violations,
            compliant=compliant,
            summary="\n".join(summary_lines),
        )

    def _check_algorithm(self, comp: CryptoComponent, violations: list[PolicyViolation]):
        name_upper = comp.name.upper().replace("-", "").replace("_", "")
        for banned in self.policy["banned_algorithms"]:
            if banned.upper().replace("-", "").replace("_", "") in name_upper or name_upper in banned.upper().replace("-", "").replace("_", ""):
                violations.append(PolicyViolation(
                    component_name=comp.name,
                    bom_ref=comp.bom_ref,
                    violation=f"Algorithm {comp.name} is banned by policy",
                    severity="CRITICAL",
                ))

        if comp.algorithm_props:
            param = comp.algorithm_props.parameter_set
            if param and param.isdigit():
                key_size = int(param)
                if "RSA" in comp.name.upper() and key_size < self.policy["min_rsa_key_size"]:
                    violations.append(PolicyViolation(
                        component_name=comp.name,
                        bom_ref=comp.bom_ref,
                        violation=f"RSA key size {key_size} below minimum {self.policy['min_rsa_key_size']}",
                        severity="CRITICAL",
                    ))

        if self.policy.get("require_pqc_readiness"):
            if comp.name in config.QUANTUM_VULNERABLE_ALGORITHMS:
                violations.append(PolicyViolation(
                    component_name=comp.name,
                    bom_ref=comp.bom_ref,
                    violation=f"Algorithm {comp.name} is quantum-vulnerable; PQC migration required",
                    severity="HIGH",
                ))

    def _check_protocol(self, comp: CryptoComponent, violations: list[PolicyViolation]):
        if comp.protocol_props:
            proto_id = f"{comp.protocol_props.protocol_type} {comp.protocol_props.version}"
            for banned in self.policy.get("banned_protocols", set()):
                if banned.upper() in proto_id.upper():
                    violations.append(PolicyViolation(
                        component_name=comp.name,
                        bom_ref=comp.bom_ref,
                        violation=f"Protocol {proto_id} is banned by policy",
                        severity="CRITICAL",
                    ))

    def _check_certificate(self, comp: CryptoComponent, violations: list[PolicyViolation]):
        if comp.certificate_props:
            from datetime import datetime
            cp = comp.certificate_props
            try:
                not_after = datetime.fromisoformat(cp.not_valid_after.replace("Z", "+00:00"))
                from datetime import timezone
                now = datetime.now(timezone.utc)
                if not_after < now:
                    violations.append(PolicyViolation(
                        component_name=comp.name,
                        bom_ref=comp.bom_ref,
                        violation=f"Certificate expired on {cp.not_valid_after}",
                        severity="CRITICAL",
                    ))
            except (ValueError, TypeError):
                pass


# ── 4. Risk Assessment Agent ──────────────────────────────────────────

class RiskAssessmentAgent:
    """Scores risk for each cryptographic component."""

    def assess(self, report: CBOMReport, dep_result: DependencyResult) -> RiskResult:
        items: list[RiskItem] = []
        blast_map = {n.bom_ref: n.blast_radius for n in dep_result.nodes}

        for comp in report.algorithms():
            item = self._assess_algorithm(comp, blast_map.get(comp.bom_ref, 0))
            items.append(item)

        for comp in report.protocols():
            item = self._assess_protocol(comp)
            items.append(item)

        for comp in report.certificates():
            item = self._assess_certificate(comp)
            items.append(item)

        items.sort(key=lambda i: i.risk_score, reverse=True)

        if items:
            overall_score = sum(i.risk_score for i in items) / len(items)
        else:
            overall_score = 0.0

        if overall_score >= 3.5:
            overall_risk = "CRITICAL"
        elif overall_score >= 2.5:
            overall_risk = "HIGH"
        elif overall_score >= 1.5:
            overall_risk = "MEDIUM"
        else:
            overall_risk = "LOW"

        summary_lines = [f"Overall Risk: {overall_risk} (score: {overall_score:.2f})"]
        for item in items:
            summary_lines.append(
                f"  [{item.risk_level}] {item.component_name}: {', '.join(item.reasons)}"
            )

        return RiskResult(
            items=items,
            overall_risk=overall_risk,
            overall_score=round(overall_score, 2),
            summary="\n".join(summary_lines),
        )

    def _assess_algorithm(self, comp: CryptoComponent, blast_radius: int) -> RiskItem:
        reasons: list[str] = []
        score = 1  # LOW by default

        name = comp.name
        category = config.classify_algorithm(name)
        if category == "deprecated":
            reasons.append(f"{name} is deprecated/broken")
            score = max(score, 4)

        if category == "quantum_vulnerable":
            reasons.append(f"{name} is quantum-vulnerable")
            score = max(score, 3)

        if comp.algorithm_props and comp.algorithm_props.parameter_set:
            try:
                key_size = int(comp.algorithm_props.parameter_set)
                if "RSA" in name.upper() and key_size < 2048:
                    reasons.append(f"RSA key size {key_size} is below minimum")
                    score = max(score, 4)
            except ValueError:
                pass

        if blast_radius > 2:
            reasons.append(f"High blast radius ({blast_radius})")
            score = min(score + 1, 4)

        if not reasons:
            reasons.append("Algorithm meets current standards")

        recommendation = config.recommend_migration(name) or "No migration needed"

        level = {4: "CRITICAL", 3: "HIGH", 2: "MEDIUM", 1: "LOW"}[score]
        return RiskItem(
            component_name=name,
            bom_ref=comp.bom_ref,
            risk_level=level,
            risk_score=score,
            reasons=reasons,
            recommendation=recommendation,
        )

    def _assess_protocol(self, comp: CryptoComponent) -> RiskItem:
        reasons: list[str] = []
        score = 1

        if comp.protocol_props:
            version = comp.protocol_props.version
            if version in ("1.0", "1.1"):
                reasons.append(f"TLS {version} is deprecated (RFC 8996)")
                score = 4
            elif version == "1.2":
                reasons.append("TLS 1.2 acceptable but TLS 1.3 recommended")
                score = 2
            elif version == "1.3":
                reasons.append("TLS 1.3 is current best practice")
                score = 1
            else:
                reasons.append(f"Unknown protocol version {version}")
                score = 3

        if not reasons:
            reasons.append("Protocol configuration not fully assessed")

        return RiskItem(
            component_name=comp.name,
            bom_ref=comp.bom_ref,
            risk_level={4: "CRITICAL", 3: "HIGH", 2: "MEDIUM", 1: "LOW"}[score],
            risk_score=score,
            reasons=reasons,
            recommendation="Upgrade to TLS 1.3" if score > 1 else "No action needed",
        )

    def _assess_certificate(self, comp: CryptoComponent) -> RiskItem:
        reasons: list[str] = []
        score = 1

        if comp.certificate_props:
            from datetime import datetime, timezone
            cp = comp.certificate_props
            try:
                not_after = datetime.fromisoformat(cp.not_valid_after.replace("Z", "+00:00"))
                now = datetime.now(timezone.utc)
                days_left = (not_after - now).days
                if days_left < 0:
                    reasons.append(f"Certificate EXPIRED ({abs(days_left)} days ago)")
                    score = 4
                elif days_left < 30:
                    reasons.append(f"Certificate expires in {days_left} days")
                    score = 3
                elif days_left < 90:
                    reasons.append(f"Certificate expires in {days_left} days")
                    score = 2
                else:
                    reasons.append(f"Certificate valid for {days_left} more days")
            except (ValueError, TypeError):
                reasons.append("Could not parse certificate validity dates")
                score = 2

        if not reasons:
            reasons.append("Certificate properties not available")

        return RiskItem(
            component_name=comp.name,
            bom_ref=comp.bom_ref,
            risk_level={4: "CRITICAL", 3: "HIGH", 2: "MEDIUM", 1: "LOW"}[score],
            risk_score=score,
            reasons=reasons,
            recommendation="Renew certificate" if score >= 3 else "Monitor expiration",
        )


# ── 5. Migration Planning Agent ───────────────────────────────────────

MIGRATION_PROMPT = PromptTemplate(
    input_variables=["risk_summary", "dependency_summary", "policy_summary",
                     "standards_summaries", "context"],
    template="""You are a PQC Migration Planning Advisor for enterprise systems.

Using ONLY the analysis data and reference material below, create an actionable migration roadmap.
Do NOT invent information. If evidence is insufficient for a recommendation, state that explicitly.

## System Analysis Data

### Risk Assessment
{risk_summary}

### Dependency Graph
{dependency_summary}

### Policy Compliance
{policy_summary}

### Standards Analysis (per algorithm)
{standards_summaries}

## Reference Material (retrieved from knowledge base)
{context}

## Your Response

Provide a structured migration roadmap with:

1. EXECUTIVE SUMMARY: 2-3 sentences on the overall cryptographic posture and urgency.

2. PRIORITY ACTIONS (ordered by risk):
   For each action, specify:
   - Component and current algorithm
   - Recommended replacement (with NIST standard reference)
   - Migration urgency and timeline
   - Effort estimate (LOW/MEDIUM/HIGH)
   - Affected dependencies (blast radius)

3. TIMELINE RECOMMENDATION: Overall migration schedule.

4. KEY RISKS: What happens if migration is delayed.

Be specific. Cite CBOM component names and standard references.""",
)


class MigrationPlanningAgent:
    """Combines all agent outputs to produce a final explainable migration roadmap."""

    def __init__(self):
        self.llm = get_llm(temperature=0.2)

    def plan(
        self,
        report: CBOMReport,
        risk_result: RiskResult,
        dep_result: DependencyResult,
        policy_result: PolicyResult,
        standards_results: list[StandardsResult],
    ) -> MigrationPlan:
        # Build deterministic migration steps from risk items
        steps: list[MigrationStep] = []
        priority = 0

        for item in risk_result.items:
            if item.risk_score >= 2:  # MEDIUM or above
                priority += 1
                comp = report.component_by_ref(item.bom_ref)
                deps_affected = report.dependents_of(item.bom_ref)
                dep_names = []
                for d in deps_affected:
                    c = report.component_by_ref(d)
                    dep_names.append(c.name if c else d)

                effort = "HIGH" if item.risk_score >= 4 else ("MEDIUM" if item.risk_score >= 3 else "LOW")
                steps.append(MigrationStep(
                    priority=priority,
                    component_name=item.component_name,
                    bom_ref=item.bom_ref,
                    current_algorithm=item.component_name,
                    recommended_replacement=item.recommendation,
                    effort=effort,
                    rationale="; ".join(item.reasons),
                    dependencies_affected=dep_names,
                ))

        # Use LLM to generate an overall summary
        standards_text = "\n".join(
            f"- {sr.algorithm_name}: {sr.llm_analysis[:200]}" for sr in standards_results
        )

        from knowledge_base import query_knowledge_base, compress_context
        query = "PQC migration roadmap best practices and timeline CNSA 2.0 deadline"
        retrieved = query_knowledge_base(query, top_k=5)
        context = compress_context(retrieved, max_tokens=1500)

        chain = MIGRATION_PROMPT | self.llm
        llm_summary = chain.invoke({
            "risk_summary": risk_result.summary,
            "dependency_summary": dep_result.summary,
            "policy_summary": policy_result.summary,
            "standards_summaries": standards_text,
            "context": context,
        })

        return MigrationPlan(
            steps=steps,
            summary=llm_summary.strip() if isinstance(llm_summary, str) else str(llm_summary),
            timeline_recommendation=self._timeline(risk_result),
        )

    def _timeline(self, risk: RiskResult) -> str:
        critical = sum(1 for i in risk.items if i.risk_level == "CRITICAL")
        high = sum(1 for i in risk.items if i.risk_level == "HIGH")
        if critical > 0:
            return "IMMEDIATE: Critical vulnerabilities require action within 30 days."
        if high > 0:
            return "SHORT-TERM: High-risk items should be addressed within 6 months."
        return "MEDIUM-TERM: Plan migration within 1-2 years."


# ── Orchestrator ───────────────────────────────────────────────────────

@dataclass
class AnalysisResult:
    """Complete analysis output combining all agent results."""
    report: CBOMReport
    standards: list[StandardsResult]
    dependencies: DependencyResult
    policy: PolicyResult
    risk: RiskResult
    migration_plan: MigrationPlan


class Orchestrator:
    """Coordinates all agents to produce a complete CBOM analysis."""

    def __init__(self, policy: dict[str, Any] | None = None):
        self.standards_agent = StandardsRetrievalAgent()
        self.dependency_agent = DependencyAnalysisAgent()
        self.policy_agent = PolicyEvaluationAgent(policy)
        self.risk_agent = RiskAssessmentAgent()
        self.migration_agent = MigrationPlanningAgent()

    def analyse(self, report: CBOMReport, skip_llm: bool = False) -> AnalysisResult:
        """Run all agents and return the complete analysis.

        Set skip_llm=True for fast rule-based-only analysis (no Ollama required).
        """
        # Dependency analysis (rule-based, always fast)
        dep_result = self.dependency_agent.analyse(report)

        # Policy evaluation (rule-based)
        policy_result = self.policy_agent.evaluate(report)

        # Risk assessment (rule-based + dependency info)
        risk_result = self.risk_agent.assess(report, dep_result)

        if skip_llm:
            # Build standards results without LLM
            standards_results = []
            for comp in report.algorithms():
                sr = StandardsResult(
                    algorithm_name=comp.name,
                    retrieved_context=[],
                    llm_analysis=self._rule_based_status(comp.name),
                )
                standards_results.append(sr)

            migration_plan = MigrationPlan(
                steps=[],
                summary="LLM analysis skipped. See risk assessment for details.",
                timeline_recommendation=self.migration_agent._timeline(risk_result),
            )
            # Build migration steps from risk
            priority = 0
            for item in risk_result.items:
                if item.risk_score >= 2:
                    priority += 1
                    deps_affected = report.dependents_of(item.bom_ref)
                    dep_names = []
                    for d in deps_affected:
                        c = report.component_by_ref(d)
                        dep_names.append(c.name if c else d)
                    effort = "HIGH" if item.risk_score >= 4 else ("MEDIUM" if item.risk_score >= 3 else "LOW")
                    migration_plan.steps.append(MigrationStep(
                        priority=priority,
                        component_name=item.component_name,
                        bom_ref=item.bom_ref,
                        current_algorithm=item.component_name,
                        recommended_replacement=item.recommendation,
                        effort=effort,
                        rationale="; ".join(item.reasons),
                        dependencies_affected=dep_names,
                    ))
        else:
            # ── SINGLE LLM CALL ARCHITECTURE ──
            # All tools run deterministically first, then ONE LLM call
            # explains the findings like a security expert.

            # 1. Build deterministic standards results (no LLM needed)
            standards_results = []
            for comp in report.algorithms():
                sr = StandardsResult(
                    algorithm_name=comp.name,
                    retrieved_context=[],
                    llm_analysis=self._rule_based_status(comp.name),
                )
                standards_results.append(sr)

            # 2. Build migration steps deterministically
            migration_plan = MigrationPlan(
                steps=[],
                summary="",
                timeline_recommendation=self.migration_agent._timeline(risk_result),
            )
            priority = 0
            for item in risk_result.items:
                if item.risk_score >= 2:
                    priority += 1
                    deps_affected = report.dependents_of(item.bom_ref)
                    dep_names = []
                    for d in deps_affected:
                        c = report.component_by_ref(d)
                        dep_names.append(c.name if c else d)
                    effort = "HIGH" if item.risk_score >= 4 else ("MEDIUM" if item.risk_score >= 3 else "LOW")
                    migration_plan.steps.append(MigrationStep(
                        priority=priority,
                        component_name=item.component_name,
                        bom_ref=item.bom_ref,
                        current_algorithm=item.component_name,
                        recommended_replacement=item.recommendation,
                        effort=effort,
                        rationale="; ".join(item.reasons),
                        dependencies_affected=dep_names,
                    ))

            # 3. Retrieve evidence from RAG (deterministic — no LLM)
            from knowledge_base import query_knowledge_base, compress_context

            # Get evidence for the top risk items
            risk_algos = [item.component_name for item in risk_result.items if item.risk_score >= 3]
            query = f"PQC migration for {', '.join(risk_algos[:5])}. Urgency, replacement, timeline, CNSA 2.0 deadline."
            retrieved_evidence = query_knowledge_base(query, top_k=8)
            rag_context = compress_context(retrieved_evidence, max_tokens=2000)

            # Store retrieved context in standards results (dedupe by name — several
            # components often share an identical algorithm name — and skip the LLM
            # rerank pass here: this evidence only feeds the report's "Sources" citation
            # list, not any LLM reasoning, so hybrid+authority ranking alone is enough).
            evidence_cache: dict[str, list[dict]] = {}
            for sr in standards_results:
                if sr.algorithm_name not in evidence_cache:
                    evidence_cache[sr.algorithm_name] = query_knowledge_base(
                        f"{sr.algorithm_name} security status replacement",
                        top_k=2,
                        use_llm_rerank=False,
                    )
                sr.retrieved_context = evidence_cache[sr.algorithm_name]

            # 4. ONE LLM CALL — consolidate everything and explain
            consolidated_findings = self._build_consolidated_findings(
                report, risk_result, dep_result, policy_result, standards_results
            )

            FINAL_PROMPT = PromptTemplate(
                input_variables=["app_name", "findings", "evidence"],
                template="""You are a cryptographic security advisor writing a report for two audiences at once:
a non-expert stakeholder (e.g. a manager or auditor with no crypto background) who needs
to understand what's wrong and why it matters, and an engineer who has to actually fix it.

## Application Under Analysis
{app_name}

## DETERMINISTIC ANALYSIS RESULTS (computed by tools — DO NOT contradict these facts)
{findings}

## RETRIEVED EVIDENCE FROM AUTHORITATIVE SOURCES
{evidence}

## YOUR TASK

Using only the facts above, write the report in this exact structure:

1. PLAIN-LANGUAGE SUMMARY (for a non-expert — avoid jargon, or define it inline):
   - One sentence stating the overall score/grade and what it means in practice.
   - 2-4 bullet points, each naming a REAL problem from the findings above in plain
     English (e.g. "Your SSH login uses SHA-1, an outdated method that can be forged")
     rather than abstract algorithm talk.

2. STEP-BY-STEP IMPLEMENTATION PLAN (for the engineer who will do the work):
   Group concrete, ordered steps into three phases. Every step must name the actual
   component(s) it applies to (cite the CBOM component name) and its replacement,
   pulled from the findings above:
   - PHASE 1 - IMMEDIATE (this week, low risk, no compatibility concerns): fix
     deprecated/banned algorithms (policy violations, risk_score 4).
   - PHASE 2 - SHORT-TERM (next 1-3 months, needs a maintenance window): the
     highest-blast-radius quantum-vulnerable items (risk_score 3), grouped by where
     they're used (e.g. all TLS cipher suites together, all SSH key-exchange
     algorithms together).
   - PHASE 3 - LONGER-TERM (aligned to the CNSA 2.0 / regulatory deadline in the
     evidence): remaining quantum-vulnerable items and hybrid PQC rollout, citing the
     specific replacement standard (ML-KEM/ML-DSA FIPS number) for each.

3. SAFE COMPONENTS: One line confirming which algorithms need no action.

4. KEY RISKS OF DELAY: 2-3 bullets on what happens if this plan is postponed 12 months.

Be specific and reference real component names, scores, and standard references from the
findings above. Do NOT invent facts not present in the analysis results above. If evidence
is insufficient for a claim, say "insufficient evidence" rather than guessing.""",
            )

            # This single generation call dominates --llm runtime (minutes on CPU-only
            # Ollama) since it writes a full narrative report; num_predict bounds the
            # worst case (raised slightly to fit both the plain-language summary and
            # the phased implementation plan the prompt now asks for).
            llm = OllamaLLM(
                model=config.LLM_MODEL,
                base_url=config.OLLAMA_BASE_URL,
                temperature=0.2,
                num_predict=900,
            )
            chain = FINAL_PROMPT | llm
            llm_explanation = chain.invoke({
                "app_name": f"{report.metadata.app_name} v{report.metadata.app_version}",
                "findings": consolidated_findings,
                "evidence": rag_context,
            })

            migration_plan.summary = llm_explanation.strip() if isinstance(llm_explanation, str) else str(llm_explanation)

            # Update standards results with LLM context
            for sr in standards_results:
                if not sr.llm_analysis or sr.llm_analysis.startswith(("DEPRECATED", "QUANTUM", "SECURE", "UNKNOWN")):
                    # Keep the rule-based status as-is (it's correct)
                    pass

        return AnalysisResult(
            report=report,
            standards=standards_results,
            dependencies=dep_result,
            policy=policy_result,
            risk=risk_result,
            migration_plan=migration_plan,
        )

    def _build_consolidated_findings(
        self,
        report: CBOMReport,
        risk: RiskResult,
        deps: DependencyResult,
        policy: PolicyResult,
        standards: list[StandardsResult],
    ) -> str:
        """Consolidate all deterministic tool outputs into a single text block for the LLM."""
        lines = []

        # Application overview
        lines.append(f"### Application: {report.metadata.app_name} v{report.metadata.app_version}")
        lines.append(f"Total crypto components: {len(report.components)}")
        lines.append(f"Algorithms: {len(report.algorithms())}, Certificates: {len(report.certificates())}, "
                     f"Protocols: {len(report.protocols())}, Libraries: {len(report.libraries())}")
        lines.append("")

        # Risk assessment
        lines.append(f"### Overall Risk: {risk.overall_risk} (score: {risk.overall_score}/4.0)")
        lines.append("")
        for item in risk.items:
            blast = next((n.blast_radius for n in deps.nodes if n.bom_ref == item.bom_ref), 0)
            lines.append(f"- **{item.component_name}** [{item.risk_level}, score {item.risk_score}/4]")
            lines.append(f"  Reasons: {'; '.join(item.reasons)}")
            lines.append(f"  Blast radius: {blast}")
            lines.append(f"  Recommendation: {item.recommendation}")
            lines.append(f"  BOM-ref: {item.bom_ref}")
        lines.append("")

        # Policy violations
        lines.append(f"### Policy Compliance: {'COMPLIANT' if policy.compliant else 'NON-COMPLIANT'}")
        lines.append(f"Violations: {len(policy.violations)}")
        for v in policy.violations:
            lines.append(f"- [{v.severity}] {v.component_name}: {v.violation}")
        lines.append("")

        # Dependency analysis
        lines.append("### Dependency Graph (components with blast radius > 0):")
        for node in deps.nodes:
            if node.blast_radius > 0:
                lines.append(f"- {node.name}: blast_radius={node.blast_radius}, "
                             f"dependents={node.dependents}")
        lines.append("")

        # Standards status
        lines.append("### Algorithm Status (deterministic classification):")
        for sr in standards:
            lines.append(f"- {sr.algorithm_name}: {sr.llm_analysis}")

        return "\n".join(lines)

    def _rule_based_status(self, name: str) -> str:
        category = config.classify_algorithm(name)
        if category == "deprecated":
            replacement = config.recommend_migration(name) or "modern alternative"
            return f"DEPRECATED: {name} is broken/deprecated. Replace with {replacement}."
        if category == "quantum_vulnerable":
            replacement = config.recommend_migration(name) or "PQC alternative"
            return f"QUANTUM-VULNERABLE: {name} will be broken by quantum computers. Migrate to {replacement}."
        if category == "pqc_safe":
            return f"SECURE: {name} is considered quantum-safe. No migration needed."
        return f"UNKNOWN: {name} requires manual review."
