# TNO PQC Migration Handbook - Summary

## Source

TNO (Netherlands Organisation for Applied Scientific Research) - PQC Migration Handbook (2024)

## Migration Framework

### Phase 1: Discovery and Inventory

- Conduct a complete cryptographic inventory (CBOM generation)
- Identify all cryptographic algorithms, protocols, libraries, and certificates
- Map cryptographic dependencies between components
- Classify assets by type: key exchange, digital signatures, symmetric encryption, hashing

### Phase 2: Risk Assessment

- Evaluate each cryptographic asset against quantum threat timeline
- Consider "harvest now, decrypt later" (HNDL) attacks for data confidentiality
- Prioritize based on:
  - Data sensitivity and classification
  - Regulatory requirements
  - Asset lifetime vs. quantum computer timeline
  - Dependency depth and blast radius

### Phase 3: Strategy Development

- Select appropriate PQC algorithms for each use case
- Plan hybrid deployment strategies (classical + PQC)
- Consider performance impact and key size changes
- Evaluate library and framework support
- Plan certificate infrastructure updates

### Phase 4: Implementation

- Begin with key exchange migration (highest HNDL risk)
- Deploy hybrid TLS configurations
- Update digital signature schemes
- Migrate certificate authorities and PKI
- Update application-layer cryptography

### Phase 5: Validation and Monitoring

- Verify PQC deployments with interoperability testing
- Monitor for cryptographic agility
- Establish ongoing CBOM maintenance
- Continuous compliance monitoring

## Risk Classification Matrix

### Critical Risk (Immediate Action Required)

- RSA with key size < 2048 bits
- DES, 3DES in production
- MD5 for integrity or authentication
- SHA-1 for digital signatures
- RC4 in any context
- SSL 2.0/3.0 or TLS 1.0/1.1
- Expired or self-signed certificates in production

### High Risk (Plan Migration within 1 year)

- RSA-2048 for key exchange (HNDL vulnerable)
- ECDH for key exchange (HNDL vulnerable)
- Any quantum-vulnerable algorithm protecting data with >10 year confidentiality requirement

### Medium Risk (Plan Migration within 2-3 years)

- RSA-2048/4096 for digital signatures only
- ECDSA for digital signatures
- Quantum-vulnerable algorithms with short-lived data

### Low Risk (Monitor and Plan)

- AES-128 (upgrade to AES-256 recommended)
- Algorithms with PQC alternatives available but not yet mandated

## Harvest Now, Decrypt Later (HNDL) Threat

The HNDL attack model assumes adversaries are collecting encrypted communications today
to decrypt them once quantum computers become available. This makes key exchange and
data confidentiality the highest priority for PQC migration, even before quantum computers
exist.

### HNDL Risk Factors

- Data confidentiality period: How long must the data remain secret?
- Data value: Financial, health, national security data at higher risk
- Exposure: Internet-facing vs. internal-only systems
- Volume: High-volume data collection is more likely targeted

## Cryptographic Agility Principles

1. Abstract cryptographic operations behind well-defined interfaces
2. Support algorithm negotiation in protocols
3. Enable runtime algorithm selection without code changes
4. Maintain CBOM as a living document
5. Implement automated cryptographic compliance checking

## Library and Framework Readiness

| Library       | PQC Support                     | Status                   |
| ------------- | ------------------------------- | ------------------------ |
| OpenSSL 3.x   | ML-KEM, ML-DSA via oqs-provider | Available                |
| BouncyCastle  | ML-KEM, ML-DSA                  | Available (Java/C#)      |
| AWS-LC        | ML-KEM                          | Available                |
| liboqs        | All NIST PQC                    | Reference implementation |
| wolfSSL       | ML-KEM, ML-DSA                  | Available                |
| NSS (Mozilla) | ML-KEM                          | In development           |
