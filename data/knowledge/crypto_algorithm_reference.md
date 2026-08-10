# Cryptographic Algorithm Security Reference

## Hash Functions

### Secure Hash Functions

| Algorithm | Output Size  | Quantum Safe               | Status      | Notes      |
| --------- | ------------ | -------------------------- | ----------- | ---------- |
| SHA-256   | 256 bits     | Yes (128-bit post-quantum) | Recommended | FIPS 180-4 |
| SHA-384   | 384 bits     | Yes (192-bit post-quantum) | Recommended | FIPS 180-4 |
| SHA-512   | 512 bits     | Yes (256-bit post-quantum) | Recommended | FIPS 180-4 |
| SHA-3-256 | 256 bits     | Yes                        | Recommended | FIPS 202   |
| SHA-3-512 | 512 bits     | Yes                        | Recommended | FIPS 202   |
| BLAKE2    | 256/512 bits | Yes                        | Acceptable  | Non-NIST   |

### Deprecated Hash Functions

| Algorithm  | Output Size | Vulnerability                                    | Recommendation       |
| ---------- | ----------- | ------------------------------------------------ | -------------------- |
| MD5        | 128 bits    | Collision attacks practical since 2004           | Replace with SHA-256 |
| SHA-1      | 160 bits    | Collision attacks demonstrated (SHAttered, 2017) | Replace with SHA-256 |
| MD4        | 128 bits    | Completely broken                                | Remove immediately   |
| RIPEMD-128 | 128 bits    | Insufficient security margin                     | Replace with SHA-256 |

## Symmetric Encryption

### Recommended

| Algorithm         | Key Sizes | Mode          | Quantum Safe               | Notes    |
| ----------------- | --------- | ------------- | -------------------------- | -------- |
| AES-256           | 256 bits  | GCM, CCM, CTR | Yes (128-bit post-quantum) | FIPS 197 |
| AES-192           | 192 bits  | GCM, CCM, CTR | Yes (96-bit post-quantum)  | FIPS 197 |
| ChaCha20-Poly1305 | 256 bits  | AEAD          | Yes                        | RFC 8439 |

### Deprecated Symmetric Algorithms

| Algorithm       | Key Size    | Vulnerability                              | Recommendation           |
| --------------- | ----------- | ------------------------------------------ | ------------------------ |
| DES             | 56 bits     | Brute force feasible                       | Replace with AES-256     |
| 3DES/Triple-DES | 168 bits    | Sweet32 attack, slow                       | Replace with AES-256     |
| RC4             | 40-256 bits | Multiple biases, RFC 7465 prohibits in TLS | Replace with AES-256-GCM |
| Blowfish        | 32-448 bits | 64-bit block size vulnerable               | Replace with AES-256     |
| IDEA            | 128 bits    | Patent expired, limited review             | Replace with AES-256     |
| RC2             | 8-1024 bits | Weak, export-grade                         | Remove immediately       |

## Asymmetric / Public-Key Algorithms

### Quantum-Vulnerable (Requires PQC Migration)

| Algorithm | Key Sizes           | Use                      | PQC Replacement           |
| --------- | ------------------- | ------------------------ | ------------------------- |
| RSA       | 1024-8192           | Signatures, Key Exchange | ML-DSA (sig), ML-KEM (KE) |
| DSA       | 1024-3072           | Signatures               | ML-DSA                    |
| ECDSA     | P-256, P-384, P-521 | Signatures               | ML-DSA                    |
| ECDH      | P-256, P-384, P-521 | Key Exchange             | ML-KEM                    |
| DH        | Various             | Key Exchange             | ML-KEM                    |
| Ed25519   | 256 bits            | Signatures               | ML-DSA-44                 |
| Ed448     | 448 bits            | Signatures               | ML-DSA-87                 |
| X25519    | 256 bits            | Key Exchange             | ML-KEM-512                |
| X448      | 448 bits            | Key Exchange             | ML-KEM-768                |

### PQC Algorithms (Quantum Safe)

| Algorithm          | Standard | Use                | Status         |
| ------------------ | -------- | ------------------ | -------------- |
| ML-KEM (Kyber)     | FIPS 203 | Key Encapsulation  | Finalized 2024 |
| ML-DSA (Dilithium) | FIPS 204 | Digital Signatures | Finalized 2024 |
| SLH-DSA (SPHINCS+) | FIPS 205 | Digital Signatures | Finalized 2024 |
| FN-DSA (FALCON)    | FIPS 206 | Digital Signatures | Expected 2025  |

## TLS Protocol Versions

| Version | Status                | Action                       |
| ------- | --------------------- | ---------------------------- |
| SSL 2.0 | Prohibited            | Remove immediately           |
| SSL 3.0 | Prohibited (POODLE)   | Remove immediately           |
| TLS 1.0 | Deprecated (RFC 8996) | Disable, migrate to TLS 1.2+ |
| TLS 1.1 | Deprecated (RFC 8996) | Disable, migrate to TLS 1.2+ |
| TLS 1.2 | Acceptable            | Ensure strong cipher suites  |
| TLS 1.3 | Recommended           | Deploy where possible        |

## Key Size Minimums (NIST SP 800-131A Rev 2)

- RSA: Minimum 2048 bits (3072+ recommended)
- DSA: Minimum 2048-bit key with 224-bit subgroup
- ECDSA: Minimum P-256 curve
- AES: Minimum 128 bits (256 recommended for quantum safety)
- Hash for signatures: Minimum SHA-256
