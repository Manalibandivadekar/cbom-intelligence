"""FastAPI backend for CBOM Intelligence web interface."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from fastapi import FastAPI, File, UploadFile, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse

from cbom_parser import parse_cbom, CBOMReport
from agents import Orchestrator, AnalysisResult
from scoring import ScoringEngine, ModernizationScore
from report_generator import generate_markdown_report, generate_json_report
import config

app = FastAPI(
    title="CBOM Intelligence",
    description="Agentic AI Framework for Explainable Cryptographic Modernization",
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


def _parse_uploaded(file: UploadFile) -> CBOMReport:
    """Save uploaded file to a temp path and parse it."""
    suffix = Path(file.filename or "cbom.json").suffix
    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
        content = file.file.read()
        tmp.write(content)
        tmp.flush()
        return parse_cbom(tmp.name)


def _run_analysis(report: CBOMReport, use_llm: bool) -> tuple[AnalysisResult, ModernizationScore]:
    orchestrator = Orchestrator()
    analysis = orchestrator.analyse(report, skip_llm=not use_llm)
    scorer = ScoringEngine()
    score = scorer.score(report, analysis.risk, analysis.policy, analysis.dependencies)
    return analysis, score


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/samples")
def list_samples():
    """List available sample CBOM files."""
    samples = []
    for p in config.CBOM_SAMPLES_DIR.glob("*"):
        if p.suffix in (".json", ".xml"):
            samples.append({"filename": p.name, "path": str(p)})
    return {"samples": samples}


@app.get("/analyse/sample/{filename}")
def analyse_sample(
    filename: str,
    use_llm: bool = Query(False, description="Use Ollama LLM for RAG analysis"),
):
    """Analyse a sample CBOM file by filename."""
    path = config.CBOM_SAMPLES_DIR / filename
    if not path.exists():
        raise HTTPException(404, f"Sample '{filename}' not found")

    report = parse_cbom(path)
    analysis, score = _run_analysis(report, use_llm)

    return generate_json_report(analysis, score)


@app.post("/analyse/upload")
async def analyse_upload(
    file: UploadFile = File(...),
    use_llm: bool = Query(False, description="Use Ollama LLM for RAG analysis"),
):
    """Upload and analyse a CBOM file."""
    if not file.filename:
        raise HTTPException(400, "No file provided")

    report = _parse_uploaded(file)
    analysis, score = _run_analysis(report, use_llm)

    return generate_json_report(analysis, score)


@app.post("/analyse/upload/markdown")
async def analyse_upload_markdown(
    file: UploadFile = File(...),
    use_llm: bool = Query(False, description="Use Ollama LLM for RAG analysis"),
):
    """Upload a CBOM and return the Markdown report."""
    if not file.filename:
        raise HTTPException(400, "No file provided")

    report = _parse_uploaded(file)
    analysis, score = _run_analysis(report, use_llm)

    md = generate_markdown_report(analysis, score)
    return PlainTextResponse(md, media_type="text/markdown")


@app.get("/analyse/sample/{filename}/markdown")
def analyse_sample_markdown(
    filename: str,
    use_llm: bool = Query(False, description="Use Ollama LLM for RAG analysis"),
):
    """Analyse a sample CBOM and return Markdown report."""
    path = config.CBOM_SAMPLES_DIR / filename
    if not path.exists():
        raise HTTPException(404, f"Sample '{filename}' not found")

    report = parse_cbom(path)
    analysis, score = _run_analysis(report, use_llm)

    md = generate_markdown_report(analysis, score)
    return PlainTextResponse(md, media_type="text/markdown")


@app.post("/query")
async def query_knowledge(
    question: str = Query(..., description="Question about cryptographic standards"),
):
    """Query the RAG knowledge base directly."""
    from knowledge_base import query_knowledge_base
    results = query_knowledge_base(question)
    return {"question": question, "results": results}


@app.get("/diff/sample/{old_filename}/{new_filename}")
def diff_samples(old_filename: str, new_filename: str):
    """Compare two sample CBOM files by filename to track cryptographic drift."""
    from cbom_diff import compute_diff
    from report_generator import generate_diff_json

    old_path = config.CBOM_SAMPLES_DIR / old_filename
    new_path = config.CBOM_SAMPLES_DIR / new_filename
    if not old_path.exists():
        raise HTTPException(404, f"Sample '{old_filename}' not found")
    if not new_path.exists():
        raise HTTPException(404, f"Sample '{new_filename}' not found")

    old_report = parse_cbom(old_path)
    new_report = parse_cbom(new_path)
    diff = compute_diff(old_report, new_report)

    return generate_diff_json(diff)


@app.post("/diff/upload")
async def diff_upload(
    old_file: UploadFile = File(...),
    new_file: UploadFile = File(...),
):
    """Upload two CBOM files (baseline + compared) and return a drift report."""
    from cbom_diff import compute_diff
    from report_generator import generate_diff_json

    old_report = _parse_uploaded(old_file)
    new_report = _parse_uploaded(new_file)
    diff = compute_diff(old_report, new_report)

    return generate_diff_json(diff)


if __name__ == "__main__":
    import uvicorn
    # exclude app.py so editing the Streamlit frontend doesn't restart the API
    # mid-request (it's watched by default since reload watches the whole cwd)
    uvicorn.run("api:app", host="0.0.0.0", port=8000, reload=True, reload_excludes=["app.py"])
