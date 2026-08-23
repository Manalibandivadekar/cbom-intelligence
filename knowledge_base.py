"""RAG Knowledge Base – Two-tier retrieval system.

Knowledge Base A: CBOM components (structured crypto asset metadata)
Knowledge Base B: Reference documents (NIST, CNSA, TNO, etc.)

Uses ChromaDB for vector storage with metadata filtering + Ollama embeddings.
"""

from __future__ import annotations

import re
import shutil
from pathlib import Path
from typing import Any

from langchain_text_splitters import RecursiveCharacterTextSplitter
from langchain_community.document_loaders import DirectoryLoader, TextLoader
from langchain_community.vectorstores import Chroma
from langchain_community.embeddings import OllamaEmbeddings
from rank_bm25 import BM25Okapi

import config

# Reciprocal Rank Fusion constant (standard default used in hybrid search literature)
_RRF_K = 60
_TOKEN_RE = re.compile(r"[a-z0-9]+")


def _tokenize(text: str) -> list[str]:
    return _TOKEN_RE.findall(text.lower())


def get_embeddings() -> OllamaEmbeddings:
    return OllamaEmbeddings(
        model=config.EMBEDDING_MODEL,
        base_url=config.OLLAMA_BASE_URL,
    )


# Process-level caches so a long-lived process (e.g. the Streamlit app, or a single
# `analyse()` run that queries the KB many times) doesn't reopen the Chroma DB or
# re-fetch+re-tokenize the whole collection for BM25 on every single query.
_VECTORSTORE_CACHE: dict[str, Chroma] = {}
_BM25_CACHE: dict[tuple, tuple] = {}


# ── Knowledge Base B: Reference Documents ──────────────────────────────

def build_knowledge_base(
    knowledge_dir: str | Path | None = None,
    persist_dir: str | Path | None = None,
    force_rebuild: bool = False,
) -> Chroma:
    """Load Markdown docs, chunk them intelligently, embed, and persist to ChromaDB."""
    knowledge_dir = Path(knowledge_dir or config.KNOWLEDGE_DIR)
    persist_dir = Path(persist_dir or config.CHROMA_PERSIST_DIR)
    cache_key = str(persist_dir)

    # Return existing DB if present and not forcing rebuild
    if persist_dir.exists() and not force_rebuild:
        if cache_key not in _VECTORSTORE_CACHE:
            _VECTORSTORE_CACHE[cache_key] = Chroma(
                collection_name=config.CHROMA_COLLECTION,
                persist_directory=str(persist_dir),
                embedding_function=get_embeddings(),
                collection_metadata={"hnsw:space": "cosine"},
            )
        return _VECTORSTORE_CACHE[cache_key]

    # Chroma won't update metadata (e.g. hnsw:space) or clear docs on an already-existing
    # collection, so a force rebuild must wipe the persisted dir first or it's a no-op.
    if force_rebuild and persist_dir.exists():
        shutil.rmtree(persist_dir)
    _VECTORSTORE_CACHE.pop(cache_key, None)
    _BM25_CACHE.clear()

    # Load documents
    loader = DirectoryLoader(
        str(knowledge_dir),
        glob="**/*.md",
        loader_cls=TextLoader,
        loader_kwargs={"encoding": "utf-8"},
    )
    docs = loader.load()

    if not docs:
        raise ValueError(f"No Markdown documents found in {knowledge_dir}")

    # Intelligent chunking: split by headings to keep context coherent
    splitter = RecursiveCharacterTextSplitter(
        chunk_size=config.CHUNK_SIZE,
        chunk_overlap=config.CHUNK_OVERLAP,
        separators=["\n## ", "\n### ", "\n\n", "\n", " "],
    )
    chunks = splitter.split_documents(docs)

    # Enrich metadata for each chunk
    for chunk in chunks:
        content_lower = chunk.page_content.lower()
        # Tag with document category
        source = chunk.metadata.get("source", "")
        if "nist" in source.lower():
            chunk.metadata["category"] = "standard"
            chunk.metadata["source_org"] = "NIST"
        elif "cnsa" in source.lower():
            chunk.metadata["category"] = "policy"
            chunk.metadata["source_org"] = "NSA"
        elif "tno" in source.lower():
            chunk.metadata["category"] = "migration_guide"
            chunk.metadata["source_org"] = "TNO"
        elif "paloalto" in source.lower():
            chunk.metadata["category"] = "migration_guide"
            chunk.metadata["source_org"] = "PaloAlto"
        elif "etsi" in source.lower():
            chunk.metadata["category"] = "migration_guide"
            chunk.metadata["source_org"] = "ETSI"
        elif "bsi" in source.lower():
            chunk.metadata["category"] = "standard"
            chunk.metadata["source_org"] = "BSI"
        elif "algorithm" in source.lower() or "crypto" in source.lower():
            chunk.metadata["category"] = "reference"
            chunk.metadata["source_org"] = "reference"
        elif "cyclonedx" in source.lower():
            chunk.metadata["category"] = "specification"
            chunk.metadata["source_org"] = "OWASP"
        else:
            chunk.metadata["category"] = "general"
            chunk.metadata["source_org"] = "unknown"

        # Tag with relevant algorithms mentioned
        algo_tags = []
        for algo in ("RSA", "ECDSA", "ECDH", "AES", "SHA", "MD5", "DES", "ML-KEM",
                     "ML-DSA", "SLH-DSA", "Ed25519", "ChaCha20", "TLS"):
            if algo.lower() in content_lower:
                algo_tags.append(algo)
        chunk.metadata["algorithms_mentioned"] = ",".join(algo_tags)

        # Tag with topic
        if any(w in content_lower for w in ("timeline", "deadline", "2027", "2030", "2035")):
            chunk.metadata["topic"] = "timeline"
        elif any(w in content_lower for w in ("migrate", "migration", "replace", "upgrade")):
            chunk.metadata["topic"] = "migration"
        elif any(w in content_lower for w in ("risk", "critical", "vulnerable", "deprecated")):
            chunk.metadata["topic"] = "risk"
        elif any(w in content_lower for w in ("quantum", "pqc", "post-quantum", "shor")):
            chunk.metadata["topic"] = "quantum_threat"
        else:
            chunk.metadata["topic"] = "general"

    # Create vector store
    vectorstore = Chroma.from_documents(
        documents=chunks,
        embedding=get_embeddings(),
        collection_name=config.CHROMA_COLLECTION,
        persist_directory=str(persist_dir),
        collection_metadata={"hnsw:space": "cosine"},
    )

    _VECTORSTORE_CACHE[cache_key] = vectorstore
    return vectorstore


def add_document_to_kb(
    file_path: str | Path,
    source_org: str = "unknown",
    category: str = "general",
) -> int:
    """Add a new document to the existing knowledge base WITHOUT rebuilding.

    Usage:
        from knowledge_base import add_document_to_kb
        add_document_to_kb("data/knowledge/new_doc.md", source_org="NIST", category="standard")

    Args:
        file_path: Path to a Markdown file
        source_org: Organization name (NIST, NSA, TNO, PaloAlto, OWASP, etc.)
        category: Document category (standard, policy, migration_guide, reference, specification)

    Returns:
        Number of chunks added
    """
    from langchain_community.document_loaders import TextLoader

    persist_dir = Path(config.CHROMA_PERSIST_DIR)
    file_path = Path(file_path)

    if not file_path.exists():
        raise FileNotFoundError(f"Document not found: {file_path}")

    # Load existing vectorstore
    vectorstore = Chroma(
        collection_name=config.CHROMA_COLLECTION,
        persist_directory=str(persist_dir),
        embedding_function=get_embeddings(),
        collection_metadata={"hnsw:space": "cosine"},
    )

    # Load and chunk new document
    loader = TextLoader(str(file_path), encoding="utf-8")
    docs = loader.load()

    splitter = RecursiveCharacterTextSplitter(
        chunk_size=config.CHUNK_SIZE,
        chunk_overlap=config.CHUNK_OVERLAP,
        separators=["\n## ", "\n### ", "\n\n", "\n", " "],
    )
    chunks = splitter.split_documents(docs)

    # Tag metadata
    for chunk in chunks:
        chunk.metadata["source_org"] = source_org
        chunk.metadata["category"] = category
        content_lower = chunk.page_content.lower()

        # Auto-detect topic
        if any(w in content_lower for w in ("timeline", "deadline", "2027", "2030")):
            chunk.metadata["topic"] = "timeline"
        elif any(w in content_lower for w in ("migrate", "migration", "replace")):
            chunk.metadata["topic"] = "migration"
        elif any(w in content_lower for w in ("risk", "critical", "vulnerable")):
            chunk.metadata["topic"] = "risk"
        elif any(w in content_lower for w in ("quantum", "pqc", "post-quantum")):
            chunk.metadata["topic"] = "quantum_threat"
        else:
            chunk.metadata["topic"] = "general"

        # Tag algorithms mentioned
        algo_tags = []
        for algo in ("RSA", "ECDSA", "ECDH", "AES", "SHA", "MD5", "DES",
                     "ML-KEM", "ML-DSA", "SLH-DSA", "Ed25519", "ChaCha20", "TLS"):
            if algo.lower() in content_lower:
                algo_tags.append(algo)
        chunk.metadata["algorithms_mentioned"] = ",".join(algo_tags)

    # Add to existing collection (incremental, no rebuild)
    vectorstore.add_documents(chunks)
    _BM25_CACHE.clear()  # corpus changed - stale BM25 index would miss the new chunks

    return len(chunks)


# ── Knowledge Base A: CBOM Components ──────────────────────────────────

def index_cbom_components(report, persist_dir: str | Path | None = None) -> Chroma:
    """Index parsed CBOM components as searchable knowledge.

    Each crypto component becomes one chunk with rich metadata.
    This allows hybrid retrieval: metadata filter + semantic search.
    """
    from langchain_core.documents import Document

    persist_dir = Path(persist_dir or config.CHROMA_PERSIST_DIR)
    collection_name = "cbom_components"

    documents = []
    for comp in report.components:
        # Build a natural language description of the component
        text_parts = [f"Cryptographic component: {comp.name}"]
        text_parts.append(f"Type: {comp.asset_type or comp.component_type}")

        metadata: dict[str, Any] = {
            "bom_ref": comp.bom_ref,
            "name": comp.name,
            "asset_type": comp.asset_type or comp.component_type,
            "application": report.metadata.app_name,
        }

        if comp.algorithm_props:
            ap = comp.algorithm_props
            text_parts.append(f"Primitive: {ap.primitive}")
            if ap.parameter_set:
                text_parts.append(f"Key/parameter size: {ap.parameter_set} bits")
                metadata["key_size"] = ap.parameter_set
            if ap.mode:
                text_parts.append(f"Mode: {ap.mode}")
            if ap.curve:
                text_parts.append(f"Curve: {ap.curve}")
            if ap.crypto_functions:
                text_parts.append(f"Functions: {', '.join(ap.crypto_functions)}")
            metadata["primitive"] = ap.primitive

        if comp.certificate_props:
            cp = comp.certificate_props
            text_parts.append(f"Subject: {cp.subject_name}")
            text_parts.append(f"Issuer: {cp.issuer_name}")
            text_parts.append(f"Valid until: {cp.not_valid_after}")
            metadata["subject"] = cp.subject_name

        if comp.protocol_props:
            pp = comp.protocol_props
            text_parts.append(f"Protocol: {pp.protocol_type} {pp.version}")
            if pp.cipher_suites:
                text_parts.append(f"Cipher suites: {', '.join(pp.cipher_suites[:5])}")
            metadata["protocol_version"] = pp.version

        if comp.description:
            text_parts.append(f"Description: {comp.description}")

        # Dependents (what relies on this component)
        dependents = report.dependents_of(comp.bom_ref)
        if dependents:
            dep_names = []
            for d in dependents:
                c = report.component_by_ref(d)
                dep_names.append(c.name if c else d)
            text_parts.append(f"Used by: {', '.join(dep_names)}")
            metadata["dependent_count"] = len(dependents)

        doc = Document(
            page_content="\n".join(text_parts),
            metadata=metadata,
        )
        documents.append(doc)

    if not documents:
        return None

    vectorstore = Chroma.from_documents(
        documents=documents,
        embedding=get_embeddings(),
        collection_name=collection_name,
        persist_directory=str(persist_dir),
        collection_metadata={"hnsw:space": "cosine"},
    )
    return vectorstore


# ── Hybrid Retrieval ───────────────────────────────────────────────────

def get_retriever(top_k: int | None = None):
    """Return a retriever from the persisted knowledge base."""
    vectorstore = build_knowledge_base()
    return vectorstore.as_retriever(
        search_type="similarity",
        search_kwargs={"k": top_k or config.RETRIEVAL_TOP_K},
    )


# Authority scores per source (from the article's framework)
AUTHORITY_SCORES = {
    "NIST": 0.95,
    "NSA": 0.90,
    "BSI": 0.90,
    "OWASP": 0.85,
    "TNO": 0.85,
    "PaloAlto": 0.85,
    "ETSI": 0.85,
    "reference": 0.70,
    "unknown": 0.50,
}


def _bm25_candidates(
    vectorstore: Chroma,
    question: str,
    top_k: int,
    filter_metadata: dict[str, Any] | None = None,
) -> list[tuple[str, dict[str, Any], float]]:
    """Sparse keyword retrieval (BM25) over the same collection as the dense search.

    The tokenized corpus + BM25 index are cached per (vectorstore, filter) so repeated
    queries against the same collection don't re-fetch and re-tokenize it every time.
    """
    filter_key = tuple(sorted(filter_metadata.items())) if filter_metadata else None
    cache_key = (id(vectorstore), filter_key)

    cached = _BM25_CACHE.get(cache_key)
    if cached is None:
        raw = vectorstore.get(where=filter_metadata or None, include=["documents", "metadatas"])
        documents, metadatas = raw["documents"], raw["metadatas"]
        if not documents:
            return []
        bm25 = BM25Okapi([_tokenize(doc) for doc in documents])
        cached = (documents, metadatas, bm25)
        _BM25_CACHE[cache_key] = cached

    documents, metadatas, bm25 = cached
    scores = bm25.get_scores(_tokenize(question))
    ranked = sorted(range(len(documents)), key=lambda i: scores[i], reverse=True)[:top_k]
    return [(documents[i], metadatas[i], float(scores[i])) for i in ranked if scores[i] > 0]


def _llm_rerank(question: str, candidates: list[dict]) -> list[dict]:
    """Approximate cross-encoder reranking: one batched LLM call scores query-vs-passage relevance."""
    if not candidates:
        return candidates

    from langchain_ollama import OllamaLLM

    numbered = "\n\n".join(f"[{i}] {c['content'][:400]}" for i, c in enumerate(candidates))
    prompt = (
        "Score how relevant each numbered passage is to the question, from 0 (irrelevant) "
        "to 10 (directly answers it). Respond with exactly one line per passage, formatted "
        "as 'index: score', and nothing else.\n\n"
        f"Question: {question}\n\nPassages:\n{numbered}"
    )

    try:
        llm = OllamaLLM(model=config.LLM_MODEL, base_url=config.OLLAMA_BASE_URL, temperature=0)
        response = llm.invoke(prompt)
    except Exception:
        return candidates  # Ollama unavailable - keep hybrid+authority ordering

    scores: dict[int, float] = {}
    for line in response.splitlines():
        match = re.match(r"\s*\[?(\d+)\]?\s*[:\-]\s*([0-9]+(?:\.[0-9]+)?)", line)
        if match:
            idx = int(match.group(1))
            if 0 <= idx < len(candidates):
                scores[idx] = float(match.group(2))

    if not scores:
        return candidates  # unparsable LLM output - keep hybrid+authority ordering

    for i, c in enumerate(candidates):
        c["llm_relevance"] = scores.get(i, 0.0) / 10.0

    candidates.sort(key=lambda c: c.get("llm_relevance", 0.0), reverse=True)
    return candidates


def query_knowledge_base(
    question: str,
    top_k: int | None = None,
    filter_metadata: dict | None = None,
    use_llm_rerank: bool = True,
) -> list[dict]:
    """Hybrid retrieval: dense (embeddings) + sparse (BM25) fused via reciprocal rank fusion,
    authority re-ranked, then optionally reranked by the LLM (cross-encoder-style).

    Args:
        question: Natural language query
        top_k: Number of results
        filter_metadata: Optional ChromaDB where filter (e.g., {"category": "standard"})
        use_llm_rerank: Whether to run the final LLM relevance-scoring pass
    """
    k = top_k or config.RETRIEVAL_TOP_K
    fetch_k = k * 4  # over-fetch from each retriever before fusing/re-ranking

    vectorstore = build_knowledge_base()

    search_kwargs: dict[str, Any] = {"k": fetch_k}
    if filter_metadata:
        search_kwargs["filter"] = filter_metadata

    dense_results = vectorstore.similarity_search_with_relevance_scores(question, **search_kwargs)
    bm25_results = _bm25_candidates(vectorstore, question, fetch_k, filter_metadata)

    # Reciprocal Rank Fusion: combine the two ranked lists, keyed by chunk content
    fused: dict[str, dict[str, Any]] = {}
    for rank, (doc, sim_score) in enumerate(dense_results):
        entry = fused.setdefault(
            doc.page_content, {"metadata": doc.metadata, "dense_score": 0.0, "bm25_score": 0.0, "rrf": 0.0}
        )
        entry["dense_score"] = round(sim_score, 4)
        entry["rrf"] += 1.0 / (_RRF_K + rank + 1)

    for rank, (content, metadata, bm25_score) in enumerate(bm25_results):
        entry = fused.setdefault(
            content, {"metadata": metadata, "dense_score": 0.0, "bm25_score": 0.0, "rrf": 0.0}
        )
        entry["bm25_score"] = round(bm25_score, 4)
        entry["rrf"] += 1.0 / (_RRF_K + rank + 1)

    if not fused:
        return []

    max_rrf = max(entry["rrf"] for entry in fused.values()) or 1.0

    # Re-rank: combine hybrid relevance (0.7) + authority score (0.3)
    candidates = []
    for content, entry in fused.items():
        source_org = entry["metadata"].get("source_org", "unknown")
        authority = AUTHORITY_SCORES.get(source_org, 0.5)
        hybrid_score = entry["rrf"] / max_rrf
        final_score = 0.7 * hybrid_score + 0.3 * authority

        candidates.append({
            "content": content,
            "source": entry["metadata"].get("source", "unknown"),
            "category": entry["metadata"].get("category", "general"),
            "source_org": source_org,
            "topic": entry["metadata"].get("topic", "general"),
            "authority_score": authority,
            "dense_score": entry["dense_score"],
            "bm25_score": entry["bm25_score"],
            "hybrid_score": round(hybrid_score, 4),
            "relevance_score": round(final_score, 4),
        })

    candidates.sort(key=lambda x: x["relevance_score"], reverse=True)
    candidates = candidates[: max(k * 2, k)]  # shortlist passed on to the reranker

    if use_llm_rerank:
        candidates = _llm_rerank(question, candidates)

    return candidates[:k]


def query_cbom_components(
    question: str,
    top_k: int = 5,
    persist_dir: str | Path | None = None,
    filter_metadata: dict[str, Any] | None = None,
    use_llm_rerank: bool = True,
) -> list[dict]:
    """Hybrid retrieval over KB-A: components indexed by index_cbom_components().

    Same dense + BM25 + RRF (+ optional LLM rerank) pipeline as query_knowledge_base(),
    but over the per-application component collection instead of the reference docs.
    Use filter_metadata={"application": app_name} to scope to one indexed CBOM.
    """
    persist_dir = Path(persist_dir or config.CHROMA_PERSIST_DIR)

    vectorstore = Chroma(
        collection_name="cbom_components",
        persist_directory=str(persist_dir),
        embedding_function=get_embeddings(),
        collection_metadata={"hnsw:space": "cosine"},
    )
    if vectorstore._collection.count() == 0:
        return []

    fetch_k = top_k * 4
    search_kwargs: dict[str, Any] = {"k": fetch_k}
    if filter_metadata:
        search_kwargs["filter"] = filter_metadata

    dense_results = vectorstore.similarity_search_with_relevance_scores(question, **search_kwargs)
    bm25_results = _bm25_candidates(vectorstore, question, fetch_k, filter_metadata)

    # Same RRF fusion as query_knowledge_base(), minus authority weighting (not applicable here)
    fused: dict[str, dict[str, Any]] = {}
    for rank, (doc, sim_score) in enumerate(dense_results):
        entry = fused.setdefault(
            doc.page_content, {"metadata": doc.metadata, "dense_score": 0.0, "bm25_score": 0.0, "rrf": 0.0}
        )
        entry["dense_score"] = round(sim_score, 4)
        entry["rrf"] += 1.0 / (_RRF_K + rank + 1)

    for rank, (content, metadata, bm25_score) in enumerate(bm25_results):
        entry = fused.setdefault(
            content, {"metadata": metadata, "dense_score": 0.0, "bm25_score": 0.0, "rrf": 0.0}
        )
        entry["bm25_score"] = round(bm25_score, 4)
        entry["rrf"] += 1.0 / (_RRF_K + rank + 1)

    if not fused:
        return []

    max_rrf = max(entry["rrf"] for entry in fused.values()) or 1.0

    candidates = []
    for content, entry in fused.items():
        hybrid_score = entry["rrf"] / max_rrf
        candidates.append({
            "content": content,
            "bom_ref": entry["metadata"].get("bom_ref", "unknown"),
            "name": entry["metadata"].get("name", "unknown"),
            "asset_type": entry["metadata"].get("asset_type", "unknown"),
            "application": entry["metadata"].get("application", "unknown"),
            "dense_score": entry["dense_score"],
            "bm25_score": entry["bm25_score"],
            "hybrid_score": round(hybrid_score, 4),
            "relevance_score": round(hybrid_score, 4),
        })

    candidates.sort(key=lambda x: x["relevance_score"], reverse=True)
    candidates = candidates[: max(top_k * 2, top_k)]

    if use_llm_rerank:
        candidates = _llm_rerank(question, candidates)

    return candidates[:top_k]


def query_for_algorithm(algo_name: str, top_k: int = 5) -> list[dict]:
    """Retrieve knowledge specifically about an algorithm with metadata filtering."""
    # First try filtered search
    results = query_knowledge_base(
        f"What is the security status, PQC replacement, and migration urgency for {algo_name}?",
        top_k=top_k,
    )

    # If we got few results, broaden the search
    if len(results) < 3:
        broader = query_knowledge_base(
            f"{algo_name} quantum vulnerable deprecated replacement migration",
            top_k=top_k,
        )
        # Merge without duplicates
        seen_content = {r["content"][:100] for r in results}
        for r in broader:
            if r["content"][:100] not in seen_content:
                results.append(r)
                seen_content.add(r["content"][:100])

    return results[:top_k]


def compress_context(results: list[dict], max_tokens: int = 1500) -> str:
    """Compress retrieved context to fit within token budget.

    Instead of sending all chunks verbatim, extract key facts.
    """
    compressed_parts = []
    total_chars = 0
    char_limit = max_tokens * 4  # rough chars-to-tokens estimate

    for r in results:
        content = r["content"]
        source = Path(r.get("source", "")).stem if r.get("source") else r.get("source_org", "")

        # Truncate individual chunks if needed
        if total_chars + len(content) > char_limit:
            remaining = char_limit - total_chars
            if remaining > 200:
                content = content[:remaining] + "..."
            else:
                break

        compressed_parts.append(f"[Source: {source}]\n{content}")
        total_chars += len(content)

    return "\n\n---\n\n".join(compressed_parts)
