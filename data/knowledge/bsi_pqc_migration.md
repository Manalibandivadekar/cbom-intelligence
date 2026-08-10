# BSI Post-Quantum Cryptography Migration Guidance - Summary

## Source

BSI (Bundesamt für Sicherheit in der Informationstechnik - German Federal Office for
Information Security). Summary based on:

- BSI TR-02102-1 "Cryptographic Mechanisms: Recommendations and Key Lengths"
- BSI "Migration to Post-Quantum Cryptography" guidance documents
- BSI recommendations to the CEN/CENELEC and EU cybersecurity coordination groups

## Overview

BSI is Germany's national cybersecurity authority and one of the most conservative national
bodies with respect to post-quantum algorithm selection. Where NIST FIPS 203/204/205 defines
a menu of approved algorithms, BSI's TR-02102-1 recommendations are narrower and favour
primitives with a longer security track record, reflecting a "belt and braces" approach to
migration risk.

BSI guidance is widely followed by German federal agencies, EU-regulated critical
infrastructure, and vendors selling into the German public sector.

## Algorithm Recommendations

### Key Encapsulation / Key Exchange

| Algorithm | BSI Position |
|---|---|
| ML-KEM (CRYSTALS-Kyber) | Recommended, aligned with NIST FIPS 203 |
| Classic McEliece | Recommended as a **conservative alternative** to ML-KEM — code-based cryptography has a multi-decade security track record, at the cost of much larger public keys |
| FrodoKEM | Recommended for use cases where a conservative, "plain" lattice construction (no algebraic structure/ring) is preferred over structured lattices |
| Classical ECDH / RSA | Only acceptable in **hybrid** combination with a quantum-safe KEM during the transition period |

### Digital Signatures

| Algorithm | BSI Position |
|---|---|
| ML-DSA (CRYSTALS-Dilithium) | Recommended, aligned with NIST FIPS 204 |
| XMSS / LMS | Recommended and preferred for firmware/software signing and other applications that can manage stateful key usage, per BSI TR-02102-1 and NIST SP 800-208 |
| SLH-DSA (SPHINCS+) | Acceptable as a stateless hash-based alternative where state management for XMSS/LMS is impractical |
| Classical RSA / ECDSA signatures | Permitted only as part of a hybrid signature scheme during transition |

### Symmetric Cryptography and Hashing

- AES-256 remains BSI's recommended symmetric cipher (BSI has recommended 256-bit keys for
  new systems for longer than most bodies, anticipating Grover's algorithm's quadratic
  speedup against symmetric search).
- SHA-256/SHA-384/SHA-512 remain acceptable; BSI does not currently mandate SHA-3 migration.

## Distinguishing Features vs. NIST / CNSA 2.0

- **Code-based cryptography endorsement**: BSI is notable for actively recommending Classic
  McEliece (a NIST PQC alternate-round candidate, not a primary FIPS selection) as a
  conservative option, reflecting a preference for algorithmic diversity alongside
  lattice-based schemes.
- **Stateful hash-based signatures preferred over stateless**: BSI recommends XMSS/LMS ahead
  of SLH-DSA where operationally feasible, valuing the smaller signature sizes and longer
  analysis history of hash-based signatures, provided state management is implemented
  correctly (a live risk BSI explicitly calls out).
- **No hard deadline comparable to CNSA 2.0's 2027 acquisition gate**: BSI guidance is
  advisory and updated periodically (TR-02102-1 is revised roughly annually) rather than
  tied to a fixed enforcement date, but it consistently urges organisations to begin hybrid
  deployment immediately rather than wait for a mandate.

## Migration Recommendations for Enterprises

1. **Prefer hybrid constructions during transition** — combine a classical algorithm with a
   quantum-safe one for both key exchange and signatures, consistent with ETSI's hybrid-first
   posture.
2. **Consider algorithmic diversity for high-assurance systems** — where a single point of
   cryptanalytic failure is unacceptable (e.g., long-term state or infrastructure secrets),
   BSI's guidance supports pairing a structured-lattice scheme (ML-KEM/ML-DSA) with a
   conservative alternative (Classic McEliece, FrodoKEM, or a hash-based signature) rather
   than relying on lattice constructions alone.
3. **Prioritise firmware and software signing migration early** — BSI aligns with CNSA 2.0 in
   treating firmware/software signing as the most urgent migration category, recommending
   XMSS/LMS specifically for this use case.
4. **Do not wait for a hard deadline** — because BSI guidance has no fixed enforcement date,
   organisations should treat the absence of a legal mandate as a risk-management decision,
   not a reason to delay migration planning.
