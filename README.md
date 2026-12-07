<p align="center">
  <img src="assets/security-briefing.jpg" alt="An Immediate & Strategic Security Update: The Post-Quantum Security Transition" width="100%">
</p>

# An Immediate & Strategic Security Update

## The Post-Quantum Security Transition

**December 7, 2026 | Independent public cybersecurity briefing | Version 1.0**

**[Download the full technical briefing and immediate implementation roadmap (Word)](docs/Post_Quantum_Security_Public_Technical_Briefing.docx)**

Artificial intelligence and quantum computing are changing the timetable for securing our digital infrastructure. On December 2, 2026, the National Security Agency called for National Security Systems owners, operators and vendors to accelerate their transition to post-quantum cryptography (PQC). Nine leading technology companies publicly endorsed accelerated adoption of the NIST standards.

On December 5, OpenAI and Anthropic disclosed that researchers testing unreleased AI models had independently discovered mathematical weaknesses in some existing internet cryptography. The companies reported the findings to the government, confirmed that they do not affect NIST's PQC standards, and moved forward their own migration plans to the first half of 2027.

The published evidence establishes an urgent need to prepare and modernize. It does not establish a widespread immediate failure of encryption.

## Why this affects everyone

Cryptographic systems help protect financial transactions, private messages, medical records, digital identities, intellectual property, software updates and industrial equipment.

Quantum computing threatens widely used public-key mechanisms through the prospect of powerful new computational methods. Advanced AI is also accelerating mathematical discovery. The implications extend beyond how quickly a machine can calculate: a newly discovered approach can change the amount of computation required to solve a problem.

One of the most immediate concerns is **Harvest Now, Decrypt Later**. Adversaries can collect encrypted data now and attempt to decrypt it later when the means become available. Records requiring years or decades of confidentiality deserve particular attention today. Re-encrypting your own copy tomorrow cannot retrieve an intercepted copy from an adversary.

## What is changing

NIST finalized three post-quantum standards in August 2024:

- **FIPS 203 (ML-KEM):** Key establishment for secure communications.
- **FIPS 204 (ML-DSA):** Digital signatures.
- **FIPS 205 (SLH-DSA):** An alternative, hash-based digital signature mechanism.

These standards can be implemented on conventional computers. Confidentiality and authenticity must be addressed as separate but related workstreams. A connection using a hybrid post-quantum key exchange may still use a conventional authentication certificate.

On December 3, 2026, NIST reaffirmed its confidence in its PQC standards and announced a reassessment of the retirement timetable for quantum-vulnerable cryptography.

## What to do today

### Individuals

- Update computers, phones, browsers, routers and applications using official sources.
- Review primary email and identity accounts, authorized devices, sessions and recovery options.
- Enable phishing-resistant multifactor authentication, such as passkeys or supported security keys, and test a backup recovery method.
- Use strong, unique passwords and review third-party permissions.
- Enable supported device encryption, maintain an independent encrypted backup and actually test a restoration.
- Use updated, trusted end-to-end encrypted communications with documented PQC protection where supported; verify recipients and backup settings.
- Identify records requiring long-term confidentiality and protect new transfers through approved secure channels.
- Follow official advisories; avoid unverified products claiming instant quantum-proof security.

### Software engineers and AI researchers

- Inventory TLS, SSH, public-key algorithms, cryptographic libraries, certificates, authentication, signed artifacts, dependencies and key-management systems.
- Separate transport security, storage encryption, end-to-end protection and digital signatures.
- Verify negotiated algorithms in actual applications, including intermediate services and fallback behavior.
- Protect source repositories, build pipelines, model artifacts, datasets, logs and privileged agent tools.
- Use maintained implementations of standardized cryptography and design for controlled algorithm replacement, interoperability, testing and recovery.

### Executives and infrastructure operators

- Establish an accountable migration owner and executive sponsor.
- Develop a cryptographic bill of materials (CBOM) covering software, hardware, firmware, cloud services, identity systems and external suppliers.
- Prioritize long-lived sensitive information, fixed trust anchors, unsupported equipment and critical service dependencies.
- Require supplier documentation of PQC readiness, upgrade pathways, product support and interoperability.
- Stage changes, test recovery and rollback, and preserve operational continuity.
- Incorporate post-quantum requirements into procurement and engineering specifications, particularly for long-life industrial equipment.

## Recommended implementation roadmap

| Period | Immediate priorities |
| --- | --- |
| Today | Secure accounts, patch, verify backups, protect sensitive communications, assign ownership and identify priority data flows. |
| Days 1–7 | Inventory priority dependencies, request vendor readiness statements, verify representative connections and identify unsupported assets. |
| Days 8–30 | Complete initial risk assessment, initiate controlled pilots, document migration and procurement requirements. |
| Days 31–90 | Expand validated deployments, plan signature and identity modernization, test incident response and recovery. |
| First half of 2027 | Target technically supported high-priority migrations and formalize replacement or exception plans. |
| Continuing | Monitor disclosures, update software, verify cryptographic behavior, restore backups, review suppliers and retire legacy mechanisms in controlled stages. |

These are recommended operational milestones, not universal regulatory deadlines or a prediction of when cryptography will fail.

## Full technical briefing

The [complete paper](docs/Post_Quantum_Security_Public_Technical_Briefing.docx) includes the research chronology, mathematical context, standards, platform-specific procedures for individual devices, technical verification commands for authorized systems, enterprise migration controls, software and AI security, procurement requirements, maintenance schedules and incident response.

The objective is cryptographic agility: the ability to protect digital systems as the mathematics and technology evolve, without compromising operational continuity or recoverability.

**Protect information being generated today. Begin preparing now.**

## Primary sources

- [NSA advisory, December 2, 2026](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)
- [Joint government statement, December 2, 2026](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/)
- [Joint technology industry statement, December 2, 2026](https://openai.com/index/joint-statement-post-quantum-cryptography/)
- [NIST statement, December 3, 2026](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security)
- [OpenAI and Anthropic disclosures, December 5, 2026](https://openai.com/index/joint-statement-recent-advances-cryptography/)
- [NIST Post-Quantum Cryptography Resources](https://www.nist.gov/pqc)
- [Cloudflare: Project Quantum Leap](https://blog.cloudflare.com/project-quantum-leap/)

*Independent informational briefing. This is not an official government alert or a claim that a particular system has been compromised. Consult current vendor guidance and applicable requirements before production changes.*
