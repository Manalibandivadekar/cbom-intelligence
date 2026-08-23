"""Streamlit frontend for CBOM Intelligence."""

import json
from pathlib import Path

import streamlit as st
import httpx

API_URL = "http://localhost:8000"

st.set_page_config(
    page_title="CBOM Intelligence",
    page_icon="🔐",
    layout="wide",
)

st.title("🔐 CBOM Intelligence")
st.markdown("**Agentic AI Framework for Explainable Cryptographic Modernization**")

# ── Sidebar ────────────────────────────────────────────────────────────
st.sidebar.header("Settings")
use_llm = st.sidebar.checkbox(
    "Enable LLM Analysis (Ollama)",
    value=False,
    help="Requires Ollama running locally with the configured model",
)

analysis_mode = st.sidebar.radio(
    "Input Mode",
    ["Sample CBOM", "Upload CBOM"],
)


def display_results(data: dict):
    """Display analysis results in the Streamlit UI."""

    # ── Executive Summary ──
    st.header("Executive Summary")
    ms = data.get("modernization_score", {})
    col1, col2, col3, col4 = st.columns(4)

    with col1:
        score = ms.get("overall", 0)
        grade = ms.get("grade", "?")
        st.metric("Modernization Score", f"{score}/100", grade)

    with col2:
        st.metric("Quantum Readiness", f"{ms.get('quantum_readiness_pct', 0)}%")

    with col3:
        inv = data.get("inventory", {})
        st.metric("Algorithms", inv.get("algorithms", 0))

    with col4:
        risk = data.get("risk_assessment", {})
        st.metric("Overall Risk", risk.get("overall_risk", "N/A"))

    # ── Score Breakdown ──
    st.header("Score Breakdown")
    breakdown = ms.get("breakdown", [])
    if breakdown:
        for b in breakdown:
            col_a, col_b = st.columns([1, 3])
            with col_a:
                st.metric(b["category"], f"{b['score']:.0f}/100")
            with col_b:
                st.progress(b["score"] / 100)
                st.caption(b["details"])

    # ── Risk Assessment ──
    st.header("Risk Assessment")
    risk_items = risk.get("items", [])
    if risk_items:
        for item in risk_items:
            severity = item["risk_level"]
            if severity == "CRITICAL":
                icon = "🔴"
            elif severity == "HIGH":
                icon = "🟠"
            elif severity == "MEDIUM":
                icon = "🟡"
            else:
                icon = "🟢"

            with st.expander(f"{icon} {item['component']} — {severity} ({item['risk_score']}/4)"):
                st.write("**Reasons:**", "; ".join(item["reasons"]))
                st.write("**Recommendation:**", item["recommendation"])

    # ── Policy Compliance ──
    st.header("Policy Compliance")
    policy = data.get("policy_compliance", {})
    if policy.get("compliant"):
        st.success("All components comply with organisational policy.")
    else:
        violations = policy.get("violations", [])
        for v in violations:
            severity = v["severity"]
            if severity == "CRITICAL":
                st.error(f"**{v['component']}**: {v['violation']}")
            elif severity == "HIGH":
                st.warning(f"**{v['component']}**: {v['violation']}")
            else:
                st.info(f"**{v['component']}**: {v['violation']}")

    # ── Migration Roadmap ──
    st.header("Migration Roadmap")
    plan = data.get("migration_plan", {})
    st.info(f"**Timeline:** {plan.get('timeline', 'N/A')}")

    steps = plan.get("steps", [])
    if steps:
        for step in steps:
            with st.expander(
                f"Priority {step['priority']}: {step['component']} "
                f"({step['effort']} effort)"
            ):
                st.write(f"**Current:** {step['current']}")
                st.write(f"**Replacement:** {step['replacement']}")
                st.write(f"**Rationale:** {step['rationale']}")
                if step.get("dependencies_affected"):
                    st.write(f"**Affected Dependencies:** {', '.join(step['dependencies_affected'])}")

    if plan.get("summary"):
        st.subheader("Detailed Plan")
        st.markdown(plan["summary"])

    # ── Download ──
    app_info = data.get("application", {})
    file_stub = app_info.get("name", "cbom").replace(" ", "_").lower()
    st.download_button(
        "⬇️ Download JSON Report",
        data=json.dumps(data, indent=2),
        file_name=f"report_{file_stub}.json",
        mime="application/json",
    )

    # ── Raw JSON ──
    with st.expander("Raw JSON Report"):
        st.json(data)


# ── Main Content ───────────────────────────────────────────────────────

if analysis_mode == "Sample CBOM":
    try:
        resp = httpx.get(f"{API_URL}/samples", timeout=5)
        samples = resp.json().get("samples", [])
    except httpx.ConnectError:
        st.error("Cannot connect to API server. Please start it with: `python api.py`")
        st.stop()

    if not samples:
        st.warning("No sample CBOM files found.")
        st.stop()

    selected = st.selectbox(
        "Select a sample CBOM",
        options=[s["filename"] for s in samples],
    )

    if st.button("Analyse", type="primary"):
        spinner_msg = (
            "Analysing CBOM... (LLM analysis runs one Ollama call per algorithm on "
            "CPU, this can take several minutes)"
            if use_llm
            else "Analysing CBOM..."
        )
        with st.spinner(spinner_msg):
            resp = httpx.get(
                f"{API_URL}/analyse/sample/{selected}",
                params={"use_llm": use_llm},
                timeout=None,  # CPU-only Ollama generation can run well past 20 min
            )
            if resp.status_code == 200:
                display_results(resp.json())
            else:
                st.error(f"Error: {resp.text}")

else:
    uploaded = st.file_uploader(
        "Upload a CycloneDX CBOM file",
        type=["json", "xml"],
    )

    if uploaded and st.button("Analyse", type="primary"):
        spinner_msg = (
            "Analysing CBOM... (LLM analysis runs one Ollama call per algorithm on "
            "CPU, this can take several minutes)"
            if use_llm
            else "Analysing CBOM..."
        )
        with st.spinner(spinner_msg):
            files = {"file": (uploaded.name, uploaded.getvalue())}
            resp = httpx.post(
                f"{API_URL}/analyse/upload",
                files=files,
                params={"use_llm": use_llm},
                timeout=None,  # CPU-only Ollama generation can run well past 20 min
            )
            if resp.status_code == 200:
                display_results(resp.json())
            else:
                st.error(f"Error: {resp.text}")

# ── Knowledge Base Query ──
st.sidebar.markdown("---")
st.sidebar.header("Knowledge Base Query")
kb_question = st.sidebar.text_input("Ask about cryptographic standards:")
if kb_question and st.sidebar.button("Search"):
    try:
        resp = httpx.post(
            f"{API_URL}/query",
            params={"question": kb_question},
            timeout=30,
        )
        if resp.status_code == 200:
            results = resp.json().get("results", [])
            st.sidebar.markdown("### Results")
            for r in results:
                st.sidebar.markdown(f"**Score:** {r['relevance_score']}")
                st.sidebar.markdown(r["content"][:300])
                st.sidebar.markdown("---")
    except httpx.ConnectError:
        st.sidebar.error("API server not available")
