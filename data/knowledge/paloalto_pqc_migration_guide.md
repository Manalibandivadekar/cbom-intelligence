# NIST PQC Migration Strategies: Enterprise Practical Guide

## Source

Palo Alto Networks Cyberpedia - NIST PQC Migration Strategies, Steps, Standards & Tips

## Overview

NIST-PQC migration is the process of preparing enterprise systems, applications, identities,
certificates, and encrypted communications for post-quantum cryptography standards. It requires
enterprise-wide planning across security, IT, engineering, compliance, procurement, vendor
management, and executive leadership.

## Why Organizations Must Prepare Now

### Harvest Now, Decrypt Later (HNDL) Threat

Adversaries are currently recording encrypted traffic from high-value targets with the intent
to decrypt it once a quantum computer is available. The exposure begins when encrypted data
is captured, not when quantum computers become available.

### Risks of Delaying

- Sensitive data may be harvested now and decrypted later
- Legacy systems become more difficult and expensive to upgrade
- Vendors may not be ready when migration pressure increases
- Compliance expectations may outpace internal readiness
- Organizations may lack the required inventory to prioritize risk
- Critical systems may experience performance or interoperability issues during rushed migration

### Unit 42 Research Finding

AI has compressed the attack lifecycle, allowing threat actors to move from initial access
to data exfiltration in as little as 72 minutes. 23% of incidents involve attackers abusing
trusted SaaS integrations.

## NIST PQC Standards for Migration

### FIPS 203: ML-KEM (Key Exchange)

- Module-Lattice-Based Key-Encapsulation Mechanism
- Replaces: RSA key exchange, Diffie-Hellman, ECDH
- Use in: TLS, VPNs, secure session establishment

### FIPS 204: ML-DSA (Digital Signatures)

- Module-Lattice-Based Digital Signature Algorithm
- Replaces: RSA signatures, ECDSA, DSA
- Use in: Identity, software signing, certificates, secure boot, supply chain validation

### FIPS 205: SLH-DSA (High-Assurance Signatures)

- Stateless Hash-Based Digital Signature Algorithm
- Conservative fallback for long-term assurance
- Larger signatures acceptable where long-term integrity matters

## 8-Step PQC Migration Framework

### Step 1: Build a Cryptographic Inventory

Document all cryptographic usage across the enterprise:

- **Algorithms**: RSA, ECC, Diffie-Hellman, AES, SHA, TLS versions, custom cryptography
- **Certificates**: Issuers, expiration dates, key sizes, certificate chains, renewal processes
- **Keys**: Key type, length, location, rotation schedule, ownership
- **Protocols**: TLS, SSH, IPsec, S/MIME, VPN, mTLS, application-layer encryption
- **Libraries**: OpenSSL, BoringSSL, Java crypto libraries, vendor-provided libraries
- **Applications**: Internal apps, SaaS integrations, APIs, customer-facing services
- **Infrastructure**: Firewalls, load balancers, proxies, VPN gateways, network appliances
- **Devices**: IoT, OT, mobile, embedded systems, unmanaged devices
- **Vendors**: Third-party products, SaaS platforms, managed services, software dependencies

Also identify: business owners, technical owners, data sensitivity, system criticality,
and migration complexity.

### Step 2: Identify Data at Risk from HNDL Attacks

Prioritize data based on confidentiality lifetime. High-risk data includes:

- National security information
- Trade secrets and intellectual property
- Medical records and financial records
- Legal communications
- PII and critical infrastructure data
- Long-term customer or citizen records

**Key question**: If this encrypted data were stolen today and decrypted in 5, 10, or 15 years,
would it still cause harm? If yes, prioritize for migration.

### Step 3: Prioritize Systems for Migration

Rank systems by risk and business impact. Priority goes to systems that:

- Transmit or store long-lived sensitive data
- Use RSA, ECC, or Diffie-Hellman for key exchange
- Support identity, authentication, or trust decisions
- Rely on digital signatures for software integrity
- Connect to critical infrastructure
- Support regulated workloads
- Have long procurement or replacement cycles
- Are difficult to patch or update

**High-priority systems**:
| System | Reason |
|--------|--------|
| PKI and certificate authorities | Trust foundation for identity, auth, encryption |
| VPN and remote access | Protect sensitive network traffic |
| TLS-enabled applications | Secure web, API, and app communications |
| Identity providers | Authentication and access decisions |
| Code-signing systems | Software supply chain integrity |
| Secure boot systems | Trusted device and workload startup |
| Critical infrastructure | Long lifecycles, limited upgrade paths |
| IoT and OT devices | Constrained, difficult to patch, vendor-dependent |

### Step 4: Create a PQC Governance Program

Establish a cross-functional PQC working group with representatives from:
Security, IT, Network Engineering, Cloud Engineering, Application Development,
IAM, Legal, Compliance, Procurement, Vendor Management, Risk Management, Executive Leadership.

Governance group owns: cryptographic inventory standards, risk prioritization,
migration roadmap, vendor requirements, procurement language, testing requirements,
compliance alignment, budget planning, executive reporting.

### Step 5: Build Crypto-Agility

Crypto-agility is the ability to replace algorithms, keys, libraries, and protocols
without redesigning major systems. Improve crypto-agility by:

- Centralizing cryptographic libraries
- Avoiding hardcoded algorithms
- Using configurable cryptographic policies
- Standardizing certificate and key management
- Maintaining accurate cryptographic asset ownership
- Building algorithm replacement into development practices
- Requiring vendors to support cryptographic updates
- Testing fallback and rollback procedures

### Step 6: Evaluate Hybrid Cryptography

Hybrid approaches combine classical (e.g., ECDH) with post-quantum (e.g., ML-KEM).
Benefits: maintains current security while adding quantum resistance.
Consider for: TLS, VPNs, mTLS, API communications, secure remote access,
cloud-to-cloud communications, critical business applications.
Caution: can increase handshake size, affect latency, create interoperability issues.

### Step 7: Test Performance and Interoperability

PQC keys, ciphertexts, and signatures are larger than classical equivalents. Test:

- TLS handshake size and latency
- Packet fragmentation
- Load balancer and firewall behavior
- VPN negotiation
- Certificate chain size
- Memory and CPU consumption
- IoT and mobile device constraints
- Application compatibility
- Failure and rollback behavior

### Step 8: Align Vendors, Procurement, and Contracts

Require vendors to answer:

- Do you support NIST PQC standards (ML-KEM, ML-DSA, SLH-DSA)?
- Do you support hybrid cryptography?
- What is your PQC roadmap?
- Can your product support crypto-agility?
- Which cryptographic libraries do you use?
- What performance impacts should we expect?
- What is the migration timeline?

New purchases should include PQC readiness and crypto-agility requirements.

## Common Migration Challenges

### Limited Cryptographic Visibility

Biggest blocker — organizations don't know where cryptography is used.
Without visibility, cannot prioritize, estimate cost, or understand risk.

### Legacy and Embedded Systems

Older applications, IoT, OT, and embedded technologies may not support modern
cryptographic updates. May require compensating controls or vendor replacement.

### Vendor Dependencies

Many enterprise systems rely on vendor-managed cryptography. If vendors don't
support PQC or crypto-agility, internal migration plans stall.

### Performance and Compatibility Issues

PQC increases payload sizes and affects network behavior. Testing needed for
load balancers, firewalls, certificates, and latency-sensitive applications.

### Lack of Ownership

PQC touches security, IT, legal, compliance, engineering, and procurement.
Without clear ownership, teams assume someone else is handling it.

## Migration Checklist Summary

1. Build cryptographic inventory (algorithms, certificates, keys, protocols, libraries)
2. Identify RSA, ECC, DH usage — locate quantum-vulnerable cryptography
3. Map sensitive data flows and prioritize long-lived confidential data
4. Prioritize systems by quantum risk, business criticality, regulatory exposure
5. Create cross-functional PQC governance working group
6. Implement crypto-agility — remove hardcoded algorithms, centralize libraries
7. Evaluate hybrid cryptography deployment candidates
8. Test performance and interoperability before production rollout
9. Validate rollback and failure behavior
10. Assess vendor PQC readiness and update procurement language
11. Create phased migration roadmap
12. Report readiness, exposure, and budget needs to leadership
