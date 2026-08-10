# CycloneDX Cryptography Bill of Materials (CBOM) Specification

## Overview

CycloneDX is an OWASP standard for Software Bill of Materials (SBOM). Starting with
version 1.6, CycloneDX supports Cryptography Bill of Materials (CBOM), enabling
organizations to inventory their cryptographic assets.

## CBOM Component Types

### Algorithm

Represents a cryptographic algorithm used in the system.

- **Properties**: primitive, mode, padding, cryptoFunctions, parameterSetIdentifier, curve
- **Primitives**: pke (public-key encryption), ae (authenticated encryption), signature,
  hash, mac, key-agree, key-derive, block-cipher, stream-cipher, kdf, xof, drbg, other
- **Crypto Functions**: generate, sign, verify, encrypt, decrypt, digest, tag,
  encapsulate, decapsulate, derive, wrap, unwrap, other

### Certificate

Represents an X.509 certificate or similar credential.

- **Properties**: subjectName, issuerName, notValidBefore, notValidAfter,
  signatureAlgorithmRef, subjectPublicKeyRef, certificateFormat, certificateExtension

### Protocol

Represents a cryptographic protocol (e.g., TLS, SSH, IPsec).

- **Properties**: type, version, cipherSuites

### Related Crypto Material

Represents keys, IVs, nonces, seeds, and other cryptographic materials.

- **Properties**: type (private-key, public-key, key-pair, secret-key, etc.), size,
  format, activationDate, expirationDate

## Dependency Tracking

CycloneDX CBOM uses the `dependencies` element to track relationships:

- Application → depends on → Protocols, Libraries
- Protocol → depends on → Algorithms
- Library → depends on → Algorithms
- Certificate → references → Algorithm (for signature), Key Material

## Use Cases for CBOM

1. **Cryptographic Inventory**: Complete visibility into all crypto assets
2. **Compliance Auditing**: Verify adherence to cryptographic policies
3. **Quantum Readiness Assessment**: Identify quantum-vulnerable algorithms
4. **Vulnerability Management**: Detect deprecated or weak algorithms
5. **Migration Planning**: Plan transitions to newer algorithms

## Best Practices

1. Generate CBOMs as part of CI/CD pipelines
2. Include both direct and transitive cryptographic dependencies
3. Track certificate expiration dates
4. Map algorithms to NIST security levels
5. Maintain version history of CBOMs for change tracking
