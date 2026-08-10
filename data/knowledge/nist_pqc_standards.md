# NIST Post-Quantum Cryptography Standards Summary

## Overview

The National Institute of Standards and Technology (NIST) has finalized the first set of
post-quantum cryptographic (PQC) standards to protect against quantum computer attacks.
These standards were published in August 2024 after an 8-year evaluation process.

## Finalized Standards

### FIPS 203: ML-KEM (Module-Lattice-Based Key-Encapsulation Mechanism)

- **Based on**: CRYSTALS-Kyber algorithm
- **Purpose**: Key encapsulation / key exchange
- **Replaces**: RSA key exchange, ECDH, DH, X25519, X448
- **Parameter Sets**:
  - ML-KEM-512: NIST Security Level 1 (equivalent to AES-128)
  - ML-KEM-768: NIST Security Level 3 (equivalent to AES-192) — RECOMMENDED
  - ML-KEM-1024: NIST Security Level 5 (equivalent to AES-256)
- **Key Sizes**: Public key 800–1568 bytes, Ciphertext 768–1568 bytes
- **Performance**: Very fast encapsulation and decapsulation

### FIPS 204: ML-DSA (Module-Lattice-Based Digital Signature Algorithm)

- **Based on**: CRYSTALS-Dilithium algorithm
- **Purpose**: Digital signatures
- **Replaces**: RSA signatures, ECDSA, DSA, Ed25519, Ed448
- **Parameter Sets**:
  - ML-DSA-44: NIST Security Level 2 (equivalent to SHA-256/AES-128 collision)
  - ML-DSA-65: NIST Security Level 3 — RECOMMENDED
  - ML-DSA-87: NIST Security Level 5
- **Signature Sizes**: 2420–4627 bytes
- **Performance**: Fast signing and verification

### FIPS 205: SLH-DSA (Stateless Hash-Based Digital Signature Algorithm)

- **Based on**: SPHINCS+ algorithm
- **Purpose**: Digital signatures (hash-based, conservative choice)
- **Use case**: Backup/alternative to ML-DSA with different mathematical assumptions
- **Parameter Sets**: Multiple parameter sets with different speed/size tradeoffs
- **Advantage**: Security based only on hash function security (most conservative)
- **Disadvantage**: Larger signatures than ML-DSA

### FIPS 206: FN-DSA (FFT over NTRU-Lattice-Based Digital Signature Algorithm)

- **Based on**: FALCON algorithm
- **Purpose**: Digital signatures (compact signatures)
- **Status**: Expected finalization in 2025
- **Advantage**: Smaller signatures than ML-DSA
- **Disadvantage**: More complex implementation

## Migration Timeline Recommendations

### Immediate Actions (2024-2025)

1. Inventory all cryptographic assets using CBOM
2. Identify quantum-vulnerable algorithms (RSA, ECDSA, ECDH, DSA, DH)
3. Begin planning hybrid deployments
4. Update procurement policies to require PQC readiness

### Short-Term (2025-2027)

1. Deploy hybrid key exchange (classical + PQC) in TLS
2. Migrate digital signatures to ML-DSA or hybrid schemes
3. Update certificate infrastructure for PQC
4. Test PQC algorithms in non-production environments

### Medium-Term (2027-2030)

1. Complete migration of key exchange to ML-KEM
2. Complete migration of signatures to ML-DSA/SLH-DSA
3. Phase out classical-only cryptographic configurations
4. Achieve full PQC compliance

### Long-Term (2030-2035)

1. Remove all quantum-vulnerable algorithms
2. NIST target: Deprecate RSA/ECDSA by 2035
3. Full quantum-resistant infrastructure

## Symmetric Cryptography Guidance

- AES-256 is considered quantum-safe (Grover's algorithm reduces effective security to 128-bit)
- SHA-256 and SHA-3 are considered quantum-safe
- HMAC constructions remain secure
- No migration needed for symmetric algorithms with sufficient key sizes

## Key Sizes and Quantum Impact

| Classical Algorithm | Key Size  | Quantum Security            | Action Required              |
| ------------------- | --------- | --------------------------- | ---------------------------- |
| RSA-2048            | 2048 bits | Broken by Shor's algorithm  | Replace with ML-KEM + ML-DSA |
| RSA-4096            | 4096 bits | Broken by Shor's algorithm  | Replace with ML-KEM + ML-DSA |
| ECDSA P-256         | 256 bits  | Broken by Shor's algorithm  | Replace with ML-DSA-65       |
| ECDH P-256          | 256 bits  | Broken by Shor's algorithm  | Replace with ML-KEM-768      |
| AES-128             | 128 bits  | Reduced to 64-bit (Grover)  | Upgrade to AES-256           |
| AES-256             | 256 bits  | Reduced to 128-bit (Grover) | Safe, no action needed       |
| SHA-256             | 256 bits  | Reduced to 128-bit (Grover) | Safe, no action needed       |
