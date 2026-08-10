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
    "Ed25519", "Ed448", "X25519", "X448",
    "secp256r1", "secp384r1", "secp521r1", "prime256v1",
}

PQC_SAFE_ALGORITHMS = {
    "ML-KEM", "ML-DSA", "SLH-DSA", "FN-DSA",
    "CRYSTALS-Kyber", "CRYSTALS-Dilithium", "SPHINCS+", "FALCON",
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
    "SHA-1": "SHA-256 or SHA-3-256",
    "MD5": "SHA-256 or SHA-3-256",
    "DES": "AES-256",
    "3DES": "AES-256",
    "Triple-DES": "AES-256",
    "RC4": "AES-256-GCM or ChaCha20-Poly1305",
    "Blowfish": "AES-256",
}
