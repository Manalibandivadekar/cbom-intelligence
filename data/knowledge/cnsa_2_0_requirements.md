# CNSA 2.0: NSA's Post-Quantum Cryptography Requirements

## Source

NSA Commercial National Security Algorithm Suite 2.0 (CNSA 2.0)
Summary based on: postquantum.com/cnsa-2-0/complete-guide/ by Marin Ivezic, May 2026

## Overview

CNSA 2.0 is the NSA's mandatory algorithm suite for all National Security Systems (NSS).
Unlike NIST guidance which provides options, CNSA 2.0 specifies exact algorithms, exact
parameter levels, and hard deadlines with enforcement mechanisms tied to procurement
eligibility, NIAP validation, and the Risk Management Framework.

Starting **January 1, 2027**, every new acquisition for a National Security System must
support CNSA 2.0 algorithms or it cannot be deployed.

## Policy Stack

- **NSM-10 (May 2022)**: Directs entire federal government to migrate to quantum-resistant crypto by 2035
- **OMB M-23-02 (Nov 2022)**: Civilian agencies must inventory crypto systems and identify vulnerable algorithms
- **CNSA 2.0 (Sep 2022)**: Governs national security side — exact algorithms for all NSS
- **CNSSP 15 (updated 2025)**: Formally incorporates CNSA 2.0, deprecates CNSA 1.0
- **EO 14144 (Jan 2025)**: Reinforced timeline, required CISA/NSA to publish quantum-safe product categories

## Approved Algorithm Suite

### General-Purpose Algorithms (Required)

| Function             | Algorithm          | Standard   | Parameter Level | Replaces                            |
| -------------------- | ------------------ | ---------- | --------------- | ----------------------------------- |
| Symmetric Encryption | AES-256            | FIPS 197   | 256-bit only    | Unchanged from CNSA 1.0             |
| Key Establishment    | ML-KEM-1024        | FIPS 203   | Level 5 only    | RSA, DH, ECDH, X25519, X448         |
| Digital Signatures   | ML-DSA-87          | FIPS 204   | Level 5 only    | RSA signatures, ECDSA, DSA, Ed25519 |
| Hashing              | SHA-384 or SHA-512 | FIPS 180-4 | —               | SHA-384 was CNSA 1.0; SHA-512 added |

**Important**: Only the highest parameter sets are approved:

- ML-KEM-512 and ML-KEM-768 are NOT approved for NSS
- ML-DSA-44 and ML-DSA-65 are NOT approved for NSS

### Algorithms for Specific Use Cases

| Function                  | Algorithm            | Standard        | Use Case                               |
| ------------------------- | -------------------- | --------------- | -------------------------------------- |
| Firmware/Software Signing | LMS (preferred)      | NIST SP 800-208 | Stateful hash-based signatures         |
| Firmware/Software Signing | XMSS                 | NIST SP 800-208 | Stateful hash-based signatures         |
| Firmware/Software Signing | ML-DSA-87            | FIPS 204        | Also approved for any use case         |
| Internal HW Integrity     | SHA3-384 or SHA3-512 | FIPS 202        | Boot-up checks only, vendor discretion |

### Excluded Algorithms (NOT Approved)

| Algorithm          | Standard               | Reason for Exclusion                                                      |
| ------------------ | ---------------------- | ------------------------------------------------------------------------- |
| SLH-DSA (SPHINCS+) | FIPS 205               | Large signatures, added interop burden; NSA confident in lattice security |
| FN-DSA (FALCON)    | FIPS 206               | More susceptible to implementation errors                                 |
| HashML-DSA         | FIPS 204 pre-hash mode | Fragments implementation ecosystem without security value                 |
| HSS, XMSS^MT       | Multi-tree variants    | Added complexity to state management                                      |
| SHA-3 / SHAKE      | FIPS 202               | Not approved as general-purpose hash; SHA-2 sufficient                    |

## Transition Timeline

### Software and Firmware Signing

- **Support and prefer by**: 2025
- **Exclusively use by**: 2030
- Earliest deadline — firmware roots of trust hardest to update after deployment

### Web Browsers, Servers, and Cloud Services

- **Support and prefer by**: 2025
- **Exclusively use by**: 2033
- Hybrid key exchange using ML-KEM already shipping in major browsers

### Traditional Networking Equipment (VPNs, Routers)

- **Support and prefer by**: 2026
- **Exclusively use by**: 2030
- Network traffic especially vulnerable to HNDL collection
- IKEv2/IPsec hybrid approaches may continue during transition

### Operating Systems

- **Support and prefer by**: 2027
- **Exclusively use by**: 2033
- Aligns with January 2027 acquisition gate

### Niche Equipment (Constrained devices, large PKI)

- **Support and prefer by**: 2030
- **Exclusively use by**: 2033
- Most generous timeline due to hardware redesign challenges

### Custom Applications and Legacy Equipment

- **Update or replace by**: 2033
- No grandfather clause — systems that cannot update must be replaced

## Enforcement Mechanisms

### January 2027 Acquisition Gate

All new acquisitions for NSS must support CNSA 2.0 algorithms starting January 1, 2027.
Defense acquisition programs run 18-36 months, so engineering decisions in 2025 determine
2027 eligibility. No catch-up period allowed.

### NIAP Validation

Products for NSS require NIAP validation against updated Protection Profiles (released 2026).

- Signature verification only: CAVP testing suffices
- Full cryptographic lifecycle: CMVP validation required (12-18 month process)

### CNSA 1.0 Compliance Trap

Systems not currently CNSA 1.0 compliant must leapfrog directly to CNSA 2.0 within
6 months of updated CNSSP 15 publication. Cannot use CNSA 1.0 as a waystation.

### RMF Integration

Approving Officials must measure CNSA 2.0 compliance through Risk Management Framework
for Security Control SC-12. Solutions must be "NSA-approved" (higher bar than "FIPS-validated").

### Waivers

Using non-approved algorithms requires individual waiver for each algorithm, implementation,
and use case. Waivers carry administrative cost and audit exposure.

## CNSA 2.0 vs NIST PQC

CNSA 2.0 narrows NIST's menu to a single option per function:

- Key establishment: ML-KEM-1024 only (NIST offers 512, 768, 1024)
- Digital signatures: ML-DSA-87 only (NIST offers 44, 65, 87)
- Hashing: SHA-384 or SHA-512 only
- Symmetric: AES-256 only

This narrowing serves interoperability but creates a gap:

- No SLH-DSA fallback (NIST standardized it for algorithm diversity)
- No FN-DSA option (even after FIPS 206 finalization)
- Civilian agencies (OMB M-26-15) CAN use SLH-DSA; NSS under CNSA 2.0 cannot

## Beyond NSS: Wider Impact

1. **Defense supply chain**: Any vendor whose products touch NSS must meet CNSA 2.0
2. **Commercial benchmark**: Banks referencing CNSA 2.0 in procurement language
3. **Allied nations**: Australia's ASD recommends ML-DSA-87; NATO interoperability likely converges on CNSA 2.0
4. **Insurance**: Underwriters beginning to ask about post-quantum readiness

## Key Signals from NSA's Choices

1. **NSA is confident in lattice cryptography** — excluding SLH-DSA and ruling out future additions
2. **Firmware signing is most urgent** — earliest deadlines, strongest language
3. **Managed transition, not panic** — staggered timeline, hybrid deployments allowed during transition

## Crypto-Agility Requirement

CNSA 2.0 represents NSA's current assessment, not a permanent endpoint. Organizations should:

1. Build systems with the ability to swap algorithms without re-architecting
2. Design for crypto-agility as insurance against future algorithm changes
3. Maintain CBOMs as living documents for ongoing compliance monitoring
