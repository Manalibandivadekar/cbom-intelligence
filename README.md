# CBOM Intelligence: An Agentic AI Framework for Explainable Cryptographic Modernization

**An enterprise decision-support system that transforms static Cryptography Bills of Materials (CBOMs) into explainable, actionable PQC migration recommendations.**

> Course: LLMs – A Hands-on Approach (May–July 2026), CCE IISc Bangalore  
> Author: Manali Mahesh Bandivadekar

---

## What This Project Does

Unlike generic RAG chatbots that simply answer questions about PQC standards, this system is a **cryptographic decision engine** that:

1. **Parses** CycloneDX CBOM files (JSON/XML) to extract cryptographic assets
2. **Evaluates** each asset against compliance policies (deterministic rules)
3. **Scores** modernization readiness (0–100 weighted score)
4. **Retrieves** evidence from authoritative sources using hybrid RAG
5. **Explains** every recommendation with citations, confidence scores, and CBOM component references
6. **Generates** a structured migration roadmap prioritized by risk and blast radius

The LLM is **one component** — not the entire system. Everything else is deterministic cryptographic reasoning.

---

## Architecture

```
                         CBOM File (JSON/XML)
                              │
                    ┌─────────▼─────────┐
                    │   CBOM Parser      │  Deterministic extraction
                    │   (cbom_parser.py) │  Algorithms, Certs, Protocols, Libraries
                    └─────────┬─────────┘
                              │
              ┌───────────────┼───────────────┐
              │               │               │
    ┌─────────▼──────┐ ┌─────▼─────┐ ┌──────▼──────────┐
    │  Dependency    │ │  Policy   │ │ Risk Assessment │
    │  Analysis      │ │ Evaluation│ │    Engine       │
    │  (blast radius)│ │ (rules)   │ │  (scoring)      │
    └─────────┬──────┘ └─────┬─────┘ └──────┬──────────┘
              │               │               │
              └───────────────┼───────────────┘
                              │
                    ┌─────────▼─────────┐
                    │  Scoring Engine    │  Quantitative 0-100
                    │  (scoring.py)      │  Grade: A/B/C/D/F
                    └─────────┬─────────┘
                              │
                    ┌─────────▼─────────┐
                    │  RAG Evidence      │  Hybrid Retrieval
                    │  Retrieval         │  Metadata Filter + Vector Search
                    │  (knowledge_base)  │  Authority Re-ranking
                    └─────────┬─────────┘
                              │
                    ┌─────────▼─────────┐
                    │  LLM Explainability│  Llama 3.2 3B via Ollama
                    │  Layer             │  Structured output with
                    │  (agents.py)       │  STATUS, CONFIDENCE, EVIDENCE
                    └─────────┬─────────┘
                              │
                    ┌─────────▼─────────┐
                    │  Report Generator  │  Markdown + JSON
                    │  (report_gen.py)   │  Enterprise Migration Report
                    └───────────────────┘
```

---

## RAG System Design

### Two-Tier Knowledge Base

| Knowledge Base            | Purpose                     | Contents                                                                               |
| ------------------------- | --------------------------- | -------------------------------------------------------------------------------------- |
| **KB-B: Reference Docs**  | Standards & guidance        | NIST PQC, CNSA 2.0, TNO Handbook, Palo Alto Guide, CycloneDX Spec, Algorithm Reference |
| **KB-A: CBOM Components** | Application-specific crypto | Parsed components with metadata (key_size, primitive, dependents)                      |

### Hybrid Retrieval Pipeline

```
Query → Metadata Filter → Dense (embeddings) + Sparse (BM25) → RRF Fusion → Authority Re-ranking → LLM Rerank → Context Compression → LLM
```

1. **Metadata Tagging** (at index time): category, source_org, topic, algorithms_mentioned
2. **Metadata Filtering** (at query time): narrow search to relevant category/topic
3. **Dense retrieval**: nomic-embed-text embeddings via ChromaDB (cosine similarity)
4. **Sparse retrieval**: BM25 keyword search over the same collection (`rank_bm25`) — catches exact algorithm/identifier matches (e.g. `ML-KEM-768`) that embeddings can blur
5. **Reciprocal Rank Fusion**: combines the dense and sparse rankings into one hybrid score
6. **Authority Re-ranking**: `final_score = 0.7 × hybrid_score + 0.3 × authority_score`
7. **LLM Reranking**: a single batched call asks the local LLM to score query-passage relevance (cross-encoder-style), refining the final shortlist
8. **Context Compression**: Max 1500 tokens sent to LLM (not raw chunks)

### Authority Scoring

| Source             | Score | Rationale                                 |
| ------------------ | :---: | ----------------------------------------- |
| NIST               | 0.95  | Federal standards body, highest authority |
| NSA (CNSA 2.0)     | 0.90  | Mandatory for NSS, enforcement deadlines  |
| BSI                | 0.90  | German national cybersecurity authority   |
| OWASP              | 0.85  | Industry standard for security            |
| TNO                | 0.85  | EU research org, peer-reviewed guidance   |
| Palo Alto Networks | 0.85  | Enterprise migration expertise            |
| ETSI               | 0.85  | European standards body, hybrid migration guidance |
| Reference tables   | 0.70  | Compiled from multiple sources            |
| Unknown            | 0.50  | Unverified sources                        |

---

## Multi-Agent Framework

| Agent                   | Type       | Input               | Output                                                        |
| ----------------------- | ---------- | ------------------- | ------------------------------------------------------------- |
| **Standards Retrieval** | RAG + LLM  | Algorithm name      | STATUS, STANDARD, REPLACEMENT, URGENCY, CONFIDENCE, REASONING |
| **Dependency Analysis** | Rule-based | CBOM graph          | Blast radius, depth, dependency chains                        |
| **Policy Evaluation**   | Rule-based | CBOM + policy rules | Violations (CRITICAL/HIGH/MEDIUM/LOW)                         |
| **Risk Assessment**     | Rule-based | CBOM + dependencies | Per-component risk score (1-4)                                |
| **Migration Planning**  | RAG + LLM  | All agent outputs   | Prioritized roadmap with evidence                             |

### Orchestrator Flow

```python
Orchestrator.analyse(cbom_report)
    ├── DependencyAnalysisAgent.analyse()      # Rule-based, instant
    ├── PolicyEvaluationAgent.evaluate()       # Rule-based, instant
    ├── RiskAssessmentAgent.assess()           # Rule-based, instant
    ├── ScoringEngine.score()                  # Rule-based, instant
    ├── StandardsRetrievalAgent.analyse_all()  # RAG + LLM (per algorithm)
    └── MigrationPlanningAgent.plan()          # RAG + LLM (synthesis)
```

---

## Scoring Engine

Weighted 0–100 score with 5 categories:

| Category           | Weight | What It Measures                         |
| ------------------ | :----: | ---------------------------------------- |
| Algorithm Security |  35%   | Deprecated/broken algorithms penalty     |
| Quantum Readiness  |  25%   | % of algorithms that are PQC-safe        |
| Policy Compliance  |  20%   | Violations against organizational policy |
| Certificate Health |  10%   | Expired/expiring certificates            |
| Dependency Risk    |  10%   | High blast radius + critical-risk items  |

Grades: A (≥90), B (≥75), C (≥60), D (≥40), F (<40)

---

## Quick Start

### Prerequisites

- Python 3.10+
- [Ollama](https://ollama.com/) (for LLM + embeddings)
- 16GB RAM recommended

### Installation

```powershell
cd cbom-intelligence

# Create virtual environment (short path avoids Windows long-path issues)
python -m venv C:\cbom-venv
C:\cbom-venv\Scripts\Activate.ps1

# Install dependencies
pip install -r requirements.txt
pip install langchain-text-splitters chromadb langchain-community langchain-ollama langchain-core
```

### Pull Ollama Models

```powershell
ollama pull nomic-embed-text          # Embedding model (~270MB)
ollama pull llama3.2:3b-instruct-q8_0 # Reasoning model (~3.4GB)
```

---

## Commands Reference

### Build Knowledge Base (required first time)

```powershell
python main.py build-kb --force
```

Indexes all documents in `data/knowledge/` into ChromaDB with metadata tagging.

### Analyse a CBOM (rule-based, no Ollama needed)

```powershell
python main.py analyse data/cbom_samples/cbom_wordpress.json -o reports
python main.py analyse data/cbom_samples/legacy_erp_cbom.json -o reports
python main.py analyse data/cbom_samples/ecommerce_app_cbom.xml -o reports
```

### Analyse with LLM Explainability (requires Ollama)

```powershell
python main.py analyse data/cbom_samples/cbom_wordpress.json --llm -o reports
```

### Add New Knowledge Source (incremental, no rebuild)

```powershell
python main.py add-knowledge data/knowledge/new_doc.md --source-org NIST --category standard
python main.py add-knowledge data/knowledge/vendor_guide.md --source-org Vendor --category migration_guide
```

Valid `--source-org`: NIST, NSA, TNO, PaloAlto, OWASP, ETSI, OpenSSL, Internal, etc.  
Valid `--category`: standard, policy, migration_guide, reference, specification

### Compare Two CBOMs (track crypto debt over time)

```powershell
python main.py diff data/cbom_samples/legacy_erp_cbom.json data/cbom_samples/banking_api_cbom.json -o reports
```

Matches components by bom-ref (falling back to name+type), reports added/removed/changed
components, per-component risk-level drift, and the modernization score delta between the
two scans.

### Run Evaluation

```powershell
python main.py evaluate
```

### Launch Web Interface

```powershell
# Terminal 1: API server
python api.py

# Terminal 2: Streamlit frontend
streamlit run app.py
```

Open http://localhost:8501

### Run Tests

```powershell
pytest tests/ -v
```

---

## API Endpoints

| Method | Endpoint                              | Description                       |
| ------ | ------------------------------------- | --------------------------------- |
| GET    | `/health`                             | Health check                      |
| GET    | `/samples`                            | List sample CBOM files            |
| GET    | `/analyse/sample/{filename}`          | Analyse sample (JSON)             |
| GET    | `/analyse/sample/{filename}/markdown` | Analyse sample (Markdown)         |
| POST   | `/analyse/upload`                     | Upload and analyse CBOM           |
| POST   | `/analyse/upload/markdown`            | Upload, get Markdown report       |
| POST   | `/query`                              | Query RAG knowledge base directly |
| GET    | `/diff/sample/{old_filename}/{new_filename}` | Compare two sample CBOMs (crypto drift) |
| POST   | `/diff/upload`                        | Upload two CBOMs (`old_file`, `new_file`) and compare |

Query parameters: `use_llm=true` enables LLM-enhanced analysis.

---

## Project Structure

```
cbom-intelligence/
├── config.py                 # Configuration: models, thresholds, algorithm mappings
├── cbom_parser.py            # CycloneDX CBOM parser (JSON + XML + HPE Armor format)
├── knowledge_base.py         # Two-tier RAG: metadata filtering + authority re-ranking
├── agents.py                 # 5 agents + Orchestrator (multi-agent framework)
├── scoring.py                # Modernization scoring engine (0-100)
├── cbom_diff.py              # CBOM diff engine (crypto debt tracking across scans)
├── report_generator.py       # Report generation (Markdown + JSON + Diff)
├── api.py                    # FastAPI REST backend
├── app.py                    # Streamlit web frontend
├── main.py                   # CLI entry point
├── evaluate.py               # Evaluation & benchmarking framework
├── generate_cboms.py         # CBOM generation script (nmap-based)
├── generate_full_cboms.sh    # Full CBOM generation pipeline (cbomkit-theia)
├── docker-compose.yml        # Docker apps for CBOM scanning
│
├── data/
│   ├── cbom_samples/         # CBOM files (real + synthetic)
│   │   ├── cbom_wordpress.json
│   │   ├── cbom_media_wiki.json
│   │   ├── cbom_report_Postman_webGoat.json
│   │   ├── keycloak-cbom.json
│   │   ├── banking_api_cbom.json
│   │   ├── legacy_erp_cbom.json
│   │   └── ecommerce_app_cbom.xml
│   └── knowledge/            # RAG knowledge base documents
│       ├── nist_pqc_standards.md
│       ├── cnsa_2_0_requirements.md
│       ├── tno_pqc_migration.md
│       ├── paloalto_pqc_migration_guide.md
│       ├── etsi_quantum_safe_cryptography.md
│       ├── bsi_pqc_migration.md
│       ├── cyclonedx_cbom_spec.md
│       └── crypto_algorithm_reference.md
│
├── cbom/                     # HPE Armor CBOM generator (reference)
│   ├── controller.py
│   ├── methods.py
│   ├── service.py
│   └── constants.py
│
├── tests/
│   └── test_core.py          # Unit tests (parser, agents, scoring)
│
├── chroma_db/                # ChromaDB vector store (auto-generated)
├── reports/                  # Generated reports (auto-created)
├── requirements.txt
└── pyproject.toml
```

---

## Technology Stack

| Component       | Technology                     | Purpose                                     |
| --------------- | ------------------------------ | ------------------------------------------- |
| LLM             | Llama 3.2 3B Instruct (Ollama) | Explainability layer                        |
| Embeddings      | nomic-embed-text (Ollama)      | Semantic search                             |
| Vector Store    | ChromaDB                       | Knowledge storage + metadata filtering      |
| Framework       | LangChain Core                 | Prompt templates + chain composition        |
| API             | FastAPI                        | REST backend                                |
| Frontend        | Streamlit                      | Interactive web UI                          |
| Parser          | Custom (Python)                | CycloneDX 1.6 JSON + XML + HPE Armor format |
| CBOM Generation | HPE Armor / cbomkit-theia      | Runtime + static scanning                   |

---

## Knowledge Sources

| Document                     | Source                    | Coverage                                                |
| ---------------------------- | ------------------------- | -------------------------------------------------------- |
| NIST PQC Standards           | NIST FIPS 203/204/205/206 | Algorithm specs, parameter sets, security levels        |
| CNSA 2.0 Requirements        | NSA                       | Mandated algorithms, timelines, enforcement (2027 gate) |
| TNO PQC Migration            | TNO Netherlands           | 5-phase framework, risk classification, HNDL            |
| Palo Alto Migration Guide    | Palo Alto Networks        | 8-step enterprise playbook, vendor alignment            |
| ETSI Quantum-Safe Cryptography | ETSI                    | Migration strategy framework, hybrid key exchange       |
| BSI PQC Migration Guidance   | BSI (Germany)             | Conservative algorithm picks, hash-based signature guidance |
| CycloneDX CBOM Spec          | OWASP                     | CBOM format, component types, dependency tracking       |
| Crypto Algorithm Reference   | Compiled                  | Algorithm security tables, deprecated/PQC-safe lists    |

---

## Evaluation Metrics

| Metric                     | Baseline           | Target                                      | Method                                          |
| -------------------------- | ------------------ | ------------------------------------------- | ----------------------------------------------- |
| Recommendation Correctness | Rule-based mapping | ≥85% agreement with expert ground truth     | Compare against predefined expected risk levels |
| Migration Planning Time    | Manual analysis    | <60 seconds                                 | Measure end-to-end processing time              |
| Explainability             | Static reports     | Evidence-backed with citations + confidence | Verify presence of source references            |
| Inventory Coverage         | N/A                | 100% components parsed                      | Compare parsed vs raw component count           |

---

## Example Output

For a legacy application with weak crypto:

```
┌──────────────────────────────────────────────────────┐
│ Application: Legacy ERP System v2.8.5                │
│ Modernization Score: 12/100 (Grade: F)              │
│ Quantum Readiness: 0%                               │
│ Policy Violations: 9 (5 CRITICAL, 4 HIGH)           │
│ Migration Timeline: IMMEDIATE                       │
├──────────────────────────────────────────────────────┤
│ Priority 1: RSA-1024 → ML-KEM-768 + ML-DSA-65      │
│   Reason: Key size below 2048 minimum; quantum-     │
│   vulnerable. Blast radius: 3 dependents.           │
│   Evidence: NIST FIPS 203, CNSA 2.0 (2027 gate)    │
│   Confidence: 0.95                                  │
│                                                      │
│ Priority 2: DES → AES-256                           │
│   Reason: 56-bit key brute-forceable since 1999.    │
│   Evidence: NIST SP 800-131A Rev 2                  │
│   Confidence: 0.98                                  │
│                                                      │
│ Priority 3: TLS 1.0 → TLS 1.3                      │
│   Reason: Deprecated per RFC 8996. POODLE, BEAST.   │
│   Evidence: CNSA 2.0 banned protocols list          │
│   Confidence: 0.97                                  │
└──────────────────────────────────────────────────────┘
```

---

## What Makes This Different from a Generic RAG Chatbot

|      Generic RAG Chatbot | This System                                           |
| -----------------------: | :---------------------------------------------------- |
|     User asks a question | System automatically analyzes per-component           |
| Returns free-text answer | Structured: STATUS, CONFIDENCE, EVIDENCE              |
|  No quantitative scoring | 0-100 weighted modernization score                    |
|           Flat retrieval | Dense+BM25 hybrid retrieval, authority + LLM re-ranked |
|             One LLM call | LLM is final layer after deterministic reasoning      |
|     Answers in isolation | Dependency graph + policy + risk + standards combined |
|        No CBOM awareness | Parses CycloneDX 1.6, maps components to standards    |
| Same answer for all apps | Per-application, per-component analysis               |

---

## Future Work

- Dedicated cross-encoder model (e.g. bge-reranker-base) as a lower-latency alternative to the current LLM-based reranking pass
- CI/CD integration for automated CBOM monitoring
- Multi-application portfolio view (aggregate enterprise scores)
- Streaming report generation for real-time UI updates

---

## License

Academic project — CCE IISc Bangalore, 2026.
