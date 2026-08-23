"""Central configuration for the CBOM Intelligence framework."""

from pathlib import Path

# ── Paths ──────────────────────────────────────────────────────────────
PROJECT_ROOT = Path(__file__).resolve().parent
DATA_DIR = PROJECT_ROOT / "data"
KNOWLEDGE_DIR = DATA_DIR / "knowledge"
CBOM_SAMPLES_DIR = DATA_DIR / "cbom_samples"
CHROMA_PERSIST_DIR = PROJECT_ROOT / "chroma_db"
TEMPLATES_DIR = PROJECT_ROOT / "templates"

# ── Ollama ─────────────────────────────────────────────────────────────
OLLAMA_BASE_URL = "http://localhost:11434"
LLM_MODEL = "llama3.2:3b-instruct-q8_0"   # change to match your pulled model tag
EMBEDDING_MODEL = "nomic-embed-text"        # lightweight local embedding model

# ── ChromaDB ───────────────────────────────────────────────────────────
CHROMA_COLLECTION = "cbom_knowledge"

# ── RAG parameters ─────────────────────────────────────────────────────
CHUNK_SIZE = 1000
CHUNK_OVERLAP = 200
RETRIEVAL_TOP_K = 5

# ── Risk thresholds ────────────────────────────────────────────────────
RISK_LEVELS = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
}

# ── Deprecated / vulnerable algorithms ─────────────────────────────────
DEPRECATED_ALGORITHMS = {
    "MD5", "SHA-1", "SHA1", "DES", "3DES", "Triple-DES", "RC4", "RC2",
    "Blowfish", "IDEA",
}

QUANTUM_VULNERABLE_ALGORITHMS = {
    "RSA", "DSA", "ECDSA", "ECDH", "DH", "Diffie-Hellman",
    "Ed25519", "Ed448", "X25519", "X448", "Curve25519",
    "secp256r1", "secp384r1", "secp521r1", "prime256v1",
}

PQC_SAFE_ALGORITHMS = {
    "ML-KEM", "ML-DSA", "SLH-DSA", "FN-DSA",
    "CRYSTALS-Kyber", "CRYSTALS-Dilithium", "SPHINCS+", "FALCON",
    "NTRU", "SNTRUP",
    "AES-256", "AES-192", "SHA-256", "SHA-384", "SHA-512", "SHA-3",
    "HMAC-SHA256", "HMAC-SHA384", "HMAC-SHA512",
}

# ── PQC Migration mappings ─────────────────────────────────────────────
PQC_MIGRATION_MAP = {
    "RSA": "ML-KEM-768 + ML-DSA-65 (hybrid recommended during transition)",
    "ECDSA": "ML-DSA-65 (FIPS 204)",
    "ECDH": "ML-KEM-768 (FIPS 203)",
    "DSA": "ML-DSA-65 (FIPS 204)",
    "DH": "ML-KEM-768 (FIPS 203)",
    "Diffie-Hellman": "ML-KEM-768 (FIPS 203)",
    "Ed25519": "ML-DSA-44 (FIPS 204)",
    "Ed448": "ML-DSA-87 (FIPS 204)",
    "X25519": "ML-KEM-512 (FIPS 203)",
    "X448": "ML-KEM-768 (FIPS 203)",
    "Curve25519": "ML-KEM-512 (FIPS 203)",
    "SHA-1": "SHA-256 or SHA-3-256",
    "MD5": "SHA-256 or SHA-3-256",
    "DES": "AES-256",
    "3DES": "AES-256",
    "Triple-DES": "AES-256",
    "RC4": "AES-256-GCM or ChaCha20-Poly1305",
    "Blowfish": "AES-256",
}

# ── Algorithm classification (shared by scoring.py, agents.py, report_generator.py) ────
# Real-world CBOM component names (e.g. raw SSH kex/cipher strings like
# 'ecdh-sha2-nistp256' or 'hmac-sha1-etm@openssh.com') rarely match the
# canonical, vendor-neutral names above exactly, so matching below is
# case-insensitive and separator-agnostic instead of exact/case-sensitive.
import re as _re


def _normalize_algo(name: str) -> str:
    return "".join(ch for ch in name.upper() if ch.isalnum())


def _algo_tokens(name: str) -> set:
    return {t for t in _re.split(r"[^A-Za-z0-9]+", name.upper()) if t}


_DEPRECATED_KEYWORDS = {_normalize_algo(a) for a in DEPRECATED_ALGORITHMS}
# True post-quantum schemes only (excludes AES/SHA/HMAC entries in PQC_SAFE_ALGORITHMS,
# which are handled by _SYMMETRIC_SAFE_KEYWORDS at lower priority) so a hash suffix like
# '-sha256' on a classical KEX name (e.g. 'diffie-hellman-group-exchange-sha256') can't
# mask the vulnerable key-exchange primitive.
_TRUE_PQC_KEYWORDS = {
    kw for kw in (_normalize_algo(a) for a in PQC_SAFE_ALGORITHMS)
    if not any(sub in kw for sub in ("AES", "SHA", "HMAC"))
}
_SYMMETRIC_SAFE_KEYWORDS = (
    "AES", "SHA256", "SHA384", "SHA512", "SHA3", "HMAC", "CHACHA20", "POLY1305", "UMAC",
)
# "DH" is matched as a standalone token (not substring) to avoid false positives.
_QUANTUM_VULNERABLE_KEYWORDS = {_normalize_algo(a) for a in QUANTUM_VULNERABLE_ALGORITHMS if a != "DH"}


def classify_algorithm(name: str) -> str:
    """Classify an algorithm name as 'deprecated', 'quantum_vulnerable', 'pqc_safe' or 'unknown'."""
    normalized = _normalize_algo(name)
    if any(kw in normalized for kw in _DEPRECATED_KEYWORDS):
        return "deprecated"
    if any(kw in normalized for kw in _TRUE_PQC_KEYWORDS):
        return "pqc_safe"
    if "DH" in _algo_tokens(name) or any(kw in normalized for kw in _QUANTUM_VULNERABLE_KEYWORDS):
        return "quantum_vulnerable"
    if any(kw in normalized for kw in _SYMMETRIC_SAFE_KEYWORDS):
        return "pqc_safe"
    return "unknown"


def recommend_migration(name: str) -> str | None:
    """Best-effort lookup of a PQC replacement, matching case/separator-insensitively."""
    normalized = _normalize_algo(name)
    tokens = _algo_tokens(name)
    matches = []
    for key in PQC_MIGRATION_MAP:
        key_norm = _normalize_algo(key)
        if key_norm == "DH":
            if "DH" in tokens:
                matches.append(key)
        elif key_norm in normalized:
            matches.append(key)
    if not matches:
        return None
    return PQC_MIGRATION_MAP[max(matches, key=len)]
