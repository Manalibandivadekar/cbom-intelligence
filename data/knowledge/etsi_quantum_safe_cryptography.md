# ETSI Quantum-Safe Cryptography Guidance - Summary

## Source

ETSI (European Telecommunications Standards Institute), Quantum-Safe Cryptography (QSC)
Industry Specification Group. Summary based on:

- ETSI TR 103 619 "CYBER; Migration strategies and recommendations to Quantum Safe schemes" (2020)
- ETSI TS 103 744 "CYBER; Quantum-safe Hybrid Key Exchange"
- ETSI TR 103 823 "CYBER; Quantum-Safe Public-Key Encryption and Key Encapsulation"
- ETSI GR QSC 001 "Quantum-Safe Cryptography (QSC); Quantum-safe algorithmic framework"

## Overview

ETSI's QSC group was one of the earliest standards bodies to publish migration guidance for
quantum-safe cryptography (work began in 2015), predating the NIST PQC competition's final
selections. ETSI guidance is widely referenced by European telecom operators, equipment
vendors, and critical-infrastructure providers as a complement to NIST FIPS 203/204/205.

ETSI does not mandate specific algorithms the way CNSA 2.0 does; instead it defines a
**migration strategy framework** and recommends **hybrid key exchange** as the default
posture during the transition period.

## Migration Strategy Framework (TR 103 619)

1. **Inventory** — catalogue all cryptographic assets and their dependencies (equivalent to
   CBOM generation in this framework).
2. **Risk triage** — classify assets by exposure to "harvest now, decrypt later" (HNDL) and
   by remaining useful life of the protected data.
3. **Algorithm selection** — choose quantum-safe primitives appropriate to the protocol and
   performance constraints (e.g., message-size-sensitive protocols may prefer smaller
   lattice-based parameter sets).
4. **Hybrid deployment** — combine a classical algorithm with a quantum-safe algorithm so
   that security is retained even if either component is later broken.
5. **Crypto-agility** — design systems so algorithms can be swapped without protocol
   redesign, to accommodate future standard revisions.

## Hybrid Key Exchange (TS 103 744)

ETSI recommends **hybrid key exchange** — combining a classical key-establishment mechanism
(e.g., ECDH) with a quantum-safe KEM (e.g., ML-KEM) — as the preferred transition mechanism
for TLS, IKE/IPsec, and similar protocols. Rationale:

- Protects against HNDL attacks immediately, without waiting for full classical deprecation.
- Provides defense-in-depth: an implementation flaw in the new PQC algorithm does not
  immediately compromise confidentiality, because the classical component still holds.
- Aligns with early hybrid deployments already shipping in major TLS 1.3 implementations
  (X25519+ML-KEM-768 hybrid groups).

ETSI treats hybrid schemes as an **interim** measure — full transition to quantum-safe-only
key exchange is expected once quantum-safe algorithms have sufficient deployment history and
regulatory mandates (e.g., CNSA 2.0's 2030/2033 deadlines) take effect.

## Risk Classification Guidance

ETSI TR 103 619 emphasises prioritising migration by:

- **Confidentiality duration** — data that must remain secret for 10+ years (health records,
  state secrets, long-lived commercial contracts) should migrate key-exchange mechanisms
  first, since HNDL attacks target ciphertext captured today.
- **Signature longevity** — code-signing and long-lived certificate chains (e.g., root CAs)
  are lower HNDL risk but still require timely migration because forgery becomes possible
  once a large-scale quantum computer exists, not just decryption of past traffic.
- **Protocol replaceability** — protocols with in-band algorithm negotiation (TLS, IKEv2) are
  easier to migrate incrementally than protocols with hard-coded algorithm identifiers.

## Relationship to NIST and CNSA 2.0

| Aspect | ETSI Guidance | NIST FIPS 203/204/205 | CNSA 2.0 |
|---|---|---|---|
| Scope | Migration strategy + hybrid deployment | Algorithm specifications | Mandatory algorithm suite for US NSS |
| Mandated algorithms | None — technology-neutral | Defines ML-KEM, ML-DSA, SLH-DSA | ML-KEM-1024, ML-DSA-87 only |
| Hybrid deployment | Recommended as default transition posture | Permitted, not specified | Permitted during transition |
| Enforcement | Advisory / operator-driven | Advisory (US federal agencies via OMB) | Mandatory with 2027 acquisition gate |

European critical-infrastructure operators frequently combine ETSI's hybrid-first migration
strategy with NIST's algorithm specifications, since ETSI does not itself define competing
cryptographic primitives.

## Practical Recommendations for Enterprises

- Treat ETSI TR 103 619's five-step framework as complementary to (not a replacement for)
  a CBOM-driven inventory process — it maps directly onto Discovery → Risk Triage →
  Selection → Hybrid Deployment → Agility.
- Default to hybrid key exchange (classical + ML-KEM) for any new TLS/IPsec deployment,
  per ETSI TS 103 744, rather than waiting for classical algorithms to be fully banned.
- Track crypto-agility as an explicit non-functional requirement, not an afterthought —
  ETSI notes that inability to swap algorithms is itself a migration risk.
