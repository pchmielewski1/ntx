# NSA CSA Advisory PP-26-4956 — Immediate Actions to Push Toward Post-Quantum

> Zapis lokalny (2026-12-03) z tekstu pastowanego przez użytkownika.
> Źródło: https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF
> PP-26-4956 | December 2026 Ver 1.0 — National Security Agency | Cybersecurity Advisory

## Introduction

As organizations push [toward] post-quantum cryptography (PQC), various steps between planning and fully transitioned provide interim security boosts. The following actions ordered emphasize quick wins [with] broadest reach first: starting [with] gaining visibility, updating TLS and trust/signing dependencies, enabling needed capabilities through updates and upgrades, and containing [what] cannot yet [be] remediated.

[These] actions need [to be] part [of an] organization's planned, coordinated effort in accelerating PQC transition in line [with] Executive Order 14412.

## 1) Inventory where cryptography currently used

Prioritize completing identification [of] algorithms used [that] need replaced or hardened. This inventory gives every subsequent action [a] target list and helps prioritize broadest-reach systems first. [3]

- Enumerate internet-facing and internal systems [that] use cryptography, including TLS, IPsec, SSH, PKI/certificates, code signing, Wi-Fi, and identity credentials.
- Record algorithms each system uses [for] key establishment, signatures, and certificates, particularly checking algorithms not approved in CNSA 2.0 or CNSA 1.0 (e.g., DSA, elliptic curves other [than] P-384 or P-521 ECDH or ECDSA, EdDSA, deprecated Diffie-Hellman groups, pairing-based cryptography).
- Flag systems [with] data needing long term protection[,] mission critical, internet-facing, or widely depended [upon by] others.
- Produce simple list [of] products (make/model/patch level), owners, and algorithms operationally used.
- Use inventory [to] prioritize remediation [of] flagged systems first.

## 2) Move TLS services [to] TLS 1.3 [with] approved crypto profiles

Transport Layer Security (TLS) [is the] broadest-reach protocol in environments [;] many organizations [use it]. Updating TLS servers often delivers immediate risk reduction through configuration changes without waiting on major redesigns and without significant vendor dependencies.

- Identify all TLS-enabled servers and load balancers from inventory.
- Upgrade and configure them, [where] possible, [to] use TLS 1.3. [4] Includes:
  - Enabling PQC settings where available; otherwise configure strongest approved classical options. See Appendix [for] CNSA 1.0-approved algorithms.
  - If needing hybrid key exchange, configure according [to] IETF RFC 10024 specifications. [5]
  - Removing all weaker elliptic-curve and deprecated DH options (e.g., IKE groups 22-24) from cipher suite and key exchange preferences.
  - Validating resulting server configuration and documenting change.
- Where TLS 1.3 not possible, ensure use [of] TLS 1.2 and follow CNSA suite 1.0 guidelines.
- Record servers [that] cannot [be updated to] TLS 1.3 or TLS 1.2 and include in mitigation plan.

## 3) Stand up PQC Certificate Authorities and roots trust

To use PQC, organizations must [have] updated infrastructure in place [that] can process [the new] cryptography. [For] organizations [that] do not manage [their] own infrastructure, engage relevant provider on updated certificate authorities (CAs) and roots trust. Verify use [of] RSA 3K3 or P-384 base size roots when updating infrastructure.

> Note: TLS 1.3 selects algorithms differently [than] TLS 1.2. In particular, key establishment mechanism must [be] separately configured. (2K may be required [for] legacy support in certain instances.)

## 4) Replace or reconfigure certificates, PKI, and code signing

Certificates and signatures are [a] common dependency across many systems. Updating them reaches identity, TLS, software distribution, and trust chains all at once.

- Review all X.509 certificates, certificate authorities, trust chains, ICAM identities, and other credentials in use.
- Replace or reissue certificates that rely on deprecated algorithms [with] approved algorithms and PQC algorithms [if] new hardware allows.
- Re-sign software, firmware, and update packages using new algorithms. Install necessary software, firmware, and update packages [from] external vendors [to] ensure systems recognize future updates signed [with] new certificates.
- Update configurations [to] remove references [to] old certificate chains or trust anchors.
- Track which teams own each certificate or signing process so renewals and future updates stay aligned.
- Include any credentials [that] cannot [be] updated in mitigation plan.

## 5) Update and upgrade software and firmware [to] enable PQC

Many immediate implementations depend on features already available in vendor or product updates. Applying updates can unlock TLS, IPsec, certificate, and code-signing changes [with] minimal engineering.

- For each product, update software or firmware [to] enable PQC if available.
  - For products [with] no available updates, contact vendors [to] assess products' PQC readiness [and] assist in procurement and other decisions within mitigation plans. [6]
- Prioritize updates [of] widely deployed products, internet-facing systems, and shared infrastructure.
- Apply update in test environment where possible, prior [to] production.
- After upgrading, configure product exclusively [to] use approved cryptography profile. Do not leave non-PQC defaults in place.
- Record products [that] cannot [be] upgraded [as] risk and escalate them [to] mitigation plans.

## 6) Triage non-upgradable systems and add live detection for residual weak cryptography

Some systems cannot [be] remediated immediately. Teams can still make progress by isolating systems and monitoring for lingering weak algorithms in live traffic.

- Identify any remaining systems in inventory [that] cannot currently [be] appropriately configured or upgraded.
- Starting [with] highest-use, highest-impact systems, create simple mitigation plan includ[ing] product, affected algorithm, mission criticality, and proposed path forward (e.g., plan of action and milestones [POA&M], hardware refresh, or both).
  - An interim solution may [be] to update [to] use CNSA 1.0 algorithms. See Appendix [for] details.
- Apply isolation measures everywhere practical, segmenting [the] system or restricting traffic path.
- Deploy live traffic detection tuned [to] identify weak, legacy cryptography still in use.
- Use detection results [to] drive follow-on remediation and verify changes [are] having [the] intended effect.
- Use inventory and mitigation plans [to] prioritize future upgrades.

## Resources

1. Committee on National Security Systems. CNSS Policy 15: Use of Public Standards for Secure Information Sharing. March 2025. https://www.cnss.gov/CNSS/issuances/Policies.cfm
2. NSA. CNSA 2.0 and Quantum Computing FAQ. October 2026. https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF
3. CISA, NSA, NIST. Strategy for Migrating to Automated Post-Quantum Cryptography Discovery and Inventory Tools. 2023. https://www.cisa.gov/resources-tools/resources/quantum-readiness-migration-post-quantum-cryptography
4. IETF. Internet-Draft Commercial National Security Algorithm (CNSA) Suite 2.0 Profile for TLS 1.3. 2026. https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/
5. IETF. RFC 10024: Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3. https://datatracker.ietf.org/doc/rfc10024/
6. ASD's ACSC, CISA, NSA. Post-quantum questions to ask your vendors: Evaluating third-party readiness for post-quantum cryptography. 2026. https://www.cyber.gov.au/publication/post-quantum-questions-to-ask-your-vendors

## Appendix: CNSA 2.0 and CNSA 1.0 Algorithms

### Table I: CNSA 2.0 algorithms (CNSS Policy 15, March 2025)

General purpose algorithms:

| Algorithm | Function | Specification | Parameters |
|---|---|---|---|
| AES | Symmetric block cipher for information protection | FIPS PUB 197 | Use 256-bit keys for all classification levels |
| ML-KEM (previously CRYSTALS-Kyber) | Asymmetric algorithm for key establishment | FIPS PUB 203 | ML-KEM-1024 for all classification levels |
| ML-DSA (previously CRYSTALS-Dilithium) | Asymmetric algorithm for digital signatures in any use case, signing firmware and software | FIPS PUB 204 | ML-DSA-87 for all classification levels |
| SHA | Algorithm for computing condensed representation of information | FIPS PUB 180-4 | Use SHA-384 or SHA-512 for all classification levels |

Allowed in specific applications:

| Algorithm | Function | Specification | Parameters |
|---|---|---|---|
| LMS & XMSS | Asymmetric algorithm for digitally signing firmware and software | NIST SP 800-208 | All parameters approved for all classification levels; LMS SHA-256/192 recommended |
| SHA-3 | Algorithm used for computing condensed representation of information as part of hardware integrity | FIPS PUB 202 | SHA3-384 or SHA3-512 allowed for internal hardware functionality only (e.g., boot-up integrity checks) |

### Table II: CNSA 1.0 algorithms (CNSS Policy 15, October 2016)

| Algorithm | Function | Specification | Parameters |
|---|---|---|---|
| AES | Symmetric block cipher for information protection | FIPS PUB 197 | Use 256-bit keys for all classification levels |
| ECDH Key Exchange | Asymmetric algorithm for key establishment | NIST SP 800-56A | Use Curve P-384 for all classification levels |
| ECDSA | Asymmetric algorithm for digital signatures | FIPS PUB 186-4 | Use Curve P-384 for all classification levels |
| SHA | Algorithm for computing condensed representation of information | FIPS PUB 180-4 | Use SHA-384 for all classification levels |
| DH Key Exchange | Asymmetric algorithm for key establishment | IETF RFC 3526 | Minimum 3072-bit modulus for all classification levels |
| RSA (key establishment) | Asymmetric algorithm for key establishment | FIPS SP 800-56B | Minimum 3072-bit modulus for all classification levels |
| RSA (signatures) | Asymmetric algorithm for digital signatures | FIPS PUB 186-4 | Minimum 3072-bit modulus for all classification levels |

## Disclaimer / Purpose / Contact

Reference to any specific commercial products, process, or service by trade name, trademark, manufacturer, or otherwise, does not constitute or imply endorsement, recommendation, or favoring by the United States Government. This document is provided "as is" without warranties or guarantees.

Purpose: developed in furtherance of NSA's cybersecurity and signals intelligence (SI) missions.

Contact: CybersecurityReports@nsa.gov | DIB_Defense@cyber.nsa.gov | 443-634-0721, MediaRelations@nsa.gov
