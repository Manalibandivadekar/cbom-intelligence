# CBOM Intelligence – Cryptographic Modernization Report

**Generated:** 2026-07-26 11:09 UTC
**Application:** wordpress vlatest
**Source CBOM:** data\cbom_samples\cbom_wordpress.json

---
## Executive Summary

| Metric | Value |
|--------|-------|
| **Modernization Score** | **48.0/100 (Grade: D)** |
| Quantum Readiness | 50.0% |
| Total Algorithms | 6 |
| PQC-Safe | 3 |
| Quantum-Vulnerable | 1 |
| Deprecated | 2 |
| Overall Risk | HIGH |
| Policy Compliant | No |

## Score Breakdown

| Category | Score | Weight | Weighted | Details |
|----------|-------|--------|----------|---------|
| Algorithm Security | 40 | 35% | 14.0 | 3/6 algorithms are currently secure. 2 deprecated, 1 quantum-vulnerable. |
| Quantum Readiness | 50 | 25% | 12.5 | 3/6 algorithms are quantum-safe. |
| Policy Compliance | 30 | 20% | 6.0 | 4 violations: 3 critical, 1 high, 0 medium. |
| Certificate Health | 100 | 10% | 10.0 | No certificates to assess. |
| Dependency Risk | 55 | 10% | 5.5 | 0 components with high blast radius, 3 critical-risk items. |

## Cryptographic Inventory

Application: wordpress vlatest
Total components: 8
  Algorithms: 6
  Certificates: 0
  Protocols: 1
  Libraries: 1

### Algorithms

| Name | Primitive | Key/Param Size | Functions | Status |
|------|-----------|----------------|-----------|--------|
| MD5 | hash | 128 | digest | DEPRECATED |
| SHA-1 | hash | 160 | digest | DEPRECATED |
| SHA-256 | hash | 256 | digest | SECURE |
| AES-256-CBC | block-cipher | 256 | encrypt, decrypt | SECURE |
| RSA | pke | 2048 | encapsulate, decapsulate | QUANTUM-VULNERABLE |
| HMAC-SHA256 | mac | 256 | tag | SECURE |

### Protocols

| Name | Type | Version | Cipher Suites |
|------|------|---------|---------------|
| HTTP 1.1 (No TLS) | HTTP | 1.1 |  |

## Risk Assessment

**Overall Risk Level:** HIGH (score: 2.57)

| Component | Risk Level | Score | Reasons | Recommendation |
|-----------|-----------|-------|---------|----------------|
| MD5 | CRITICAL | 4/4 | MD5 is deprecated/broken | SHA-256 or SHA-3-256 |
| SHA-1 | CRITICAL | 4/4 | SHA-1 is deprecated/broken | SHA-256 or SHA-3-256 |
| HTTP 1.1 (No TLS) | CRITICAL | 4/4 | TLS 1.1 is deprecated (RFC 8996) | Upgrade to TLS 1.3 |
| RSA | HIGH | 3/4 | RSA is quantum-vulnerable | ML-KEM-768 + ML-DSA-65 (hybrid recommended during transition) |
| SHA-256 | LOW | 1/4 | Algorithm meets current standards | No migration needed |
| AES-256-CBC | LOW | 1/4 | Algorithm meets current standards | No migration needed |
| HMAC-SHA256 | LOW | 1/4 | Algorithm meets current standards | No migration needed |

## Policy Compliance

**4 violation(s) found:**

| Component | Severity | Violation |
|-----------|----------|-----------|
| MD5 | CRITICAL | Algorithm MD5 is banned by policy |
| SHA-1 | CRITICAL | Algorithm SHA-1 is banned by policy |
| SHA-1 | CRITICAL | Algorithm SHA-1 is banned by policy |
| RSA | HIGH | Algorithm RSA is quantum-vulnerable; PQC migration required |

## Dependency Analysis

| Component | Blast Radius | Depth | Dependents |
|-----------|-------------|-------|------------|
| OpenSSL | 1 | 1 | app-wordpress |
| MD5 | 1 | 1 | app-wordpress |
| SHA-1 | 1 | 1 | app-wordpress |
| SHA-256 | 1 | 1 | app-wordpress |
| AES-256-CBC | 1 | 1 | app-wordpress |
| RSA | 1 | 1 | app-wordpress |
| HMAC-SHA256 | 1 | 1 | app-wordpress |
| HTTP 1.1 (No TLS) | 1 | 1 | app-wordpress |

## Migration Roadmap

**Timeline:** IMMEDIATE: Critical vulnerabilities require action within 30 days.

| Priority | Component | Current | Replacement | Effort | Rationale |
|----------|-----------|---------|-------------|--------|-----------|
| 1 | MD5 | MD5 | SHA-256 or SHA-3-256 | HIGH | MD5 is deprecated/broken |
| 2 | SHA-1 | SHA-1 | SHA-256 or SHA-3-256 | HIGH | SHA-1 is deprecated/broken |
| 3 | HTTP 1.1 (No TLS) | HTTP 1.1 (No TLS) | Upgrade to TLS 1.3 | HIGH | TLS 1.1 is deprecated (RFC 8996) |
| 4 | RSA | RSA | ML-KEM-768 + ML-DSA-65 (hybrid recommended during transition) | MEDIUM | RSA is quantum-vulnerable |

### Detailed Plan

**Executive Summary**

The WordPress application has a high overall risk score of 2.57/4.0 due to the presence of critical cryptographic components that are deprecated or broken. The application uses MD5 and SHA-1, which are banned by policy, and RSA, which is quantum-vulnerable. A PQC (Post-Quantum Cryptography) migration is urgently required to ensure the security of the application.

**Critical Findings**

1. **MD5**: Algorithm MD5 is banned by policy. It's used in the WordPress application for hashing passwords. WHY it's dangerous: MD5 is vulnerable to collision attacks, which can compromise password security. What to replace it with: SHA-256 (cite NIST FIPS 180-4). Migration timeline: Immediate action required as part of Phase 1 of the TNO PQC migration framework. Dependencies/blockers: None.

2. **SHA-1**: Algorithm SHA-1 is banned by policy and used in the WordPress application for hashing passwords. WHY it's dangerous: SHA-1 is vulnerable to collision attacks, which can compromise password security. What to replace it with: SHA-256 (cite NIST FIPS 180-4). Migration timeline: Immediate action required as part of Phase 1 of the TNO PQC migration framework. Dependencies/blockers: None.

3. **RSA**: Algorithm RSA is quantum-vulnerable and used in the WordPress application for key exchange. WHY it's dangerous: RSA will be broken by quantum computers, compromising the security of the application. What to replace it with: ML-KEM-768 + ML-DSA-65 (hybrid recommended during transition) (cite NIST PQC migration guide). Migration timeline: Short-term (2025-2027) as part of Phase 2 of the TNO PQC migration framework. Dependencies/blockers: None.

4. **HTTP 1.1 (No TLS)**: The WordPress application uses HTTP 1.1 without TLS, which is deprecated (RFC 8996). WHY it's dangerous: This configuration exposes the application to man-in-the-middle attacks and eavesdropping. What to replace it with: TLS 1.3 (cite NIST PQC migration guide). Migration timeline: Immediate action required as part of Phase 2 of the TNO PQC migration framework. Dependencies/blockers: None.

**Safe Components**

The following algorithms are quantum-safe and do not require immediate action:

* SHA-256
* AES-256-CBC
* HMAC-SHA256

**Recommended Migration Order**

Prioritize by blast radius > HNDL exposure > regulatory deadline > effort:

1. MD5 (blast radius = 1, HNDL exposure = high)
2. SHA-1 (blast radius = 1, HNDL exposure = high)
3. RSA (blast radius = 1, HNDL exposure = medium)
4. HTTP 1.1 (No TLS) (blast radius = 1, HNDL exposure = low)

**Key Risks of Delay**

If the migration is postponed by 12 months:

* The WordPress application will remain vulnerable to MD5 and SHA-1 collision attacks.
* RSA will continue to be vulnerable to quantum computer attacks.
* The application's security posture will not improve, increasing the risk of data breaches.

In conclusion, a PQC migration is urgently required to ensure the security of the WordPress application. Immediate action is needed to address the critical findings, and a phased migration plan should be developed to prioritize the most critical components.

## Standards Analysis (RAG-Retrieved)

### MD5

DEPRECATED: MD5 is broken/deprecated. Replace with SHA-256 or SHA-3-256.

**Sources:**
- crypto_algorithm_reference.md
- tno_pqc_migration.md

### SHA-1

DEPRECATED: SHA-1 is broken/deprecated. Replace with SHA-256 or SHA-3-256.

**Sources:**
- cnsa_2_0_requirements.md
- nist_pqc_standards.md

### SHA-256

SECURE: SHA-256 is considered quantum-safe. No migration needed.

**Sources:**
- nist_pqc_standards.md
- crypto_algorithm_reference.md

### AES-256-CBC

SECURE: AES-256-CBC is considered quantum-safe. No migration needed.

**Sources:**
- cnsa_2_0_requirements.md
- nist_pqc_standards.md

### RSA

QUANTUM-VULNERABLE: RSA will be broken by quantum computers. Migrate to ML-KEM-768 + ML-DSA-65 (hybrid recommended during transition).

**Sources:**
- paloalto_pqc_migration_guide.md
- tno_pqc_migration.md

### HMAC-SHA256

SECURE: HMAC-SHA256 is considered quantum-safe. No migration needed.

**Sources:**
- cnsa_2_0_requirements.md
- nist_pqc_standards.md


---
*Report generated by CBOM Intelligence Framework*