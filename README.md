![The Post-Quantum Security Transition · Sophy Laughing](assets/field-guides.jpg)

# The Post-Quantum Security Transition

*An Immediate & Strategic Security Update* · Independent public briefing, first published December 7, 2026

**Dr. Sophy M. Laughing** · [ORCID](https://orcid.org/0000-0002-9068-0497) · 25 December 2026 · [Original technical briefing](docs/Post-Quantum-Security-Transition-White-Paper-Laughing.pdf)

A laboratory report can reach your phone in seconds and influence your care for decades. The connection that delivered it, the copy stored by the clinic and the signature that identifies the laboratory each raise a different question.

## Choose your starting point

| If you need to… | Start here |
| --- | --- |
| Recover after a fraudulent payment or account takeover | [Immediate steps](https://github.com/sophlaugh/immediate-strategic-security-update/raw/refs/heads/main/citizens/12-recovery.pdf) · [Ten official reporting and privacy routes](https://github.com/sophlaugh/immediate-strategic-security-update/raw/refs/heads/main/citizens/regional-directory.pdf) |
| Protect your records and reduce public exposure | [Browse 13 household guides](citizens/) · [Citizens’ Post-Quantum Toolkit · 19 pages](https://github.com/sophlaugh/immediate-strategic-security-update/raw/refs/heads/main/citizens/Citizens-Post-Quantum-Toolkit.pdf) |
| Evaluate a supplier or approve a pilot | [Procurement & Migration · 10 pages](https://github.com/sophlaugh/immediate-strategic-security-update/raw/refs/heads/main/citizens/Procurement-and-Migration.pdf) · [Response form](https://github.com/sophlaugh/immediate-strategic-security-update/raw/refs/heads/main/citizens/supplier-response.pdf) |
| Plan an infrastructure migration | [Implementation roadmap](#recommended-implementation-roadmap) · [Evidence register](https://github.com/sophlaugh/immediate-strategic-security-update/raw/refs/heads/main/citizens/evidence-register.csv) · [Technical toolkit](toolkit/README.md) |
| Check the basis for a decision | [Sources and explanations](citizens/SOURCES.md) · [Editorial review](docs/FIELD-GUIDE-REVIEW.md) · [Independent review resources](docs/INDEPENDENT-REVIEW.md) |

**[Download the complete ZIP](https://github.com/sophlaugh/immediate-strategic-security-update/raw/refs/heads/main/citizens/Citizens-Toolkit.zip)** · [NSA updates](#nsa-updates) · [Project updates](#project-updates) · [Software releases](https://github.com/sophlaugh/immediate-strategic-security-update/releases/latest) · [Partnerships](https://sophylaughing.com/)

## Why this affects everyone

Post-quantum cryptography (PQC) uses new methods designed to withstand attacks by future quantum computers. Someone who records encrypted traffic today may be able to read it later. That possibility matters most when the information will still be sensitive years from now.

Key establishment lets two systems agree on a secret for protecting a connection. A digital signature helps establish who signed a record and whether it changed. A provider can upgrade one function while the other is still in transition. Ask about each separately.

You can decide what to share, who can recover an account and which copies you keep. Providers control the cryptography their services deploy. A credit freeze helps prevent new-account fraud. It cannot protect an intercepted message.

## What to do today

<a id="individuals"></a>

### What every citizen can do today

**If money moved without your permission**, call the bank immediately using a trusted number. Ask the fraud team to secure the account and request a stop or recall. Keep the case reference private.

For routine protection, start with your [primary email and phone](https://github.com/sophlaugh/immediate-strategic-security-update/raw/refs/heads/main/citizens/02-email-phone.pdf). Test how you would get back in if you lost the phone. Review [shared files and messages](https://github.com/sophlaugh/immediate-strategic-security-update/raw/refs/heads/main/citizens/03-messages.pdf), then check [public listings](https://github.com/sophlaugh/immediate-strategic-security-update/raw/refs/heads/main/citizens/04-digital-footprint.pdf). For a record you need to keep for years, [ask the provider about the actual service you use](https://github.com/sophlaugh/immediate-strategic-security-update/raw/refs/heads/main/citizens/13-provider-questions.pdf).

[All guides by category](citizens/) · [Official regional contacts](citizens/SOURCES.md#official-regional-contacts) · [Private action log](https://github.com/sophlaugh/immediate-strategic-security-update/raw/refs/heads/main/citizens/action-log.pdf)

### Software engineers and AI researchers

Follow one authorized workflow from client to gateway to downstream service. Record the actual version, endpoint, purpose and evidence for each connection. Check how the team verifies signed software, datasets and model artifacts after a restore. Keep secrets and private data out of logs.

### Executives and infrastructure operators

Ask which services carry information that must remain confidential for years and which devices cannot be upgraded in place. Put a named owner, budget decision and next test beside each dependency. Require suppliers to show the supported configuration and the exceptions.

## Recommended implementation roadmap

| Decision | Evidence needed to proceed |
| --- | --- |
| Define the scope | List the user journey, service owner, applicable policy, record lifetime and supported client versions. |
| Prioritize investment | Identify exposed transfers, long-lived records and hardware with long replacement lead times. Document any gaps in coverage. |
| Select a supplier | Request version-specific evidence, update commitments, interoperability results, full cost and exit terms. |
| Pilot the change | Agree on performance and availability limits. Test the older supported client, the partner route, a failed rollout and restoration. |
| Accept or hold | Match the replacement to its original function. Keep unobserved paths open. Record reviewer, exception expiry and a retest date. |
| Maintain coverage | Reassess after updates, configuration changes, renewals and restores. Report unknown paths alongside observed results. |

[Read the worked hospital example](citizens/SOURCES.md#02--follow-one-patient-report) · [Supplier response form](https://github.com/sophlaugh/immediate-strategic-security-update/raw/refs/heads/main/citizens/supplier-response.pdf) · [Evidence register](https://github.com/sophlaugh/immediate-strategic-security-update/raw/refs/heads/main/citizens/evidence-register.csv)

## International planning guidance

The [UK NCSC](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines) recommends discovery and initial planning by 2028, priority work by 2031 and migration by 2035. [Canada’s federal roadmap](https://www.cyber.gc.ca/en/guidance/roadmap-migration-post-quantum-cryptography-government-canada-itsm40001) covers non-classified Government of Canada IT. The [EU roadmap](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography) coordinates Member State planning. Identify the instrument that governs your particular service before quoting a deadline.

## What is changing

NIST finalized three standards in August 2024. Each addresses a particular job.

- **[FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final)** lets two parties establish a shared secret. A protocol can use it to derive keys for protecting a connection.
- **[FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final)** defines a post-quantum digital signature scheme.
- **[FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final)** defines a stateless hash-based alternative for digital signatures.

All three run on conventional computers. A connection can combine classical and post-quantum key establishment while continuing to use a conventional certificate for authentication. Verify each function separately.

On December 3, 2026, NIST reaffirmed its confidence in its PQC standards and announced a reassessment of the retirement timetable for quantum-vulnerable cryptography.

### National Security Systems: CNSA 2.0

The December 2 NSA advisory prescribes ML-KEM-1024 for key establishment, ML-DSA-87 for signatures, AES-256 for encryption, and SHA-384 or SHA-512 for hashing. LMS/XMSS are allowed for specified firmware and software signing, and SHA3-384/SHA3-512 for specified internal hardware integrity functions. General-purpose NIST parameter sets are not automatically CNSA 2.0 compliant.

| NSS milestone | Applicable requirement |
| --- | --- |
| January 1, 2027 | CNSA 2.0 requirements apply to new NSS acquisitions. |
| December 31, 2030 | Phase out equipment and services unable to support CNSA 2.0 unless an exception applies. |
| December 31, 2031 | Mandated operational use of CNSA 2.0 algorithms unless otherwise authorized. |

See [NSA advisory, Appendix Table I](docs/nsa/CSA_Immediate_Actions_Push_Toward_PQC.pdf) and [NSA CNSA 2.0 FAQ, Timeframe](docs/nsa/CSI_CNSA_2.0__FAQ_v2.2.pdf). These dates are not universal deadlines for private organizations. The [NIST IR 8547 transition framework](https://csrc.nist.gov/pubs/ir/8547/final) separately specifies deprecation after 2030 and disallowance after 2035 for relevant mechanisms, subject to its application-specific provisions and exceptions.

## NSA updates

**December 2026** · [PQC Resource Hub](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cryptography-Resource-Hub/) · [Cybersecurity advisories](https://www.nsa.gov/Cybersecurity/Cybersecurity-Advisories-Guidance/) · [Press releases and statements](https://www.nsa.gov/Press-Room/Press-Releases-Statements/)

**Agency guidance.** As of December 25, the latest technical advisory listed in NSA’s PQC Resource Hub is the [December 2 advisory](docs/nsa/CSA_Immediate_Actions_Push_Toward_PQC.pdf). The December changes below come from NSA Cyber’s public software projects. They document implementation work and leave the [National Security Systems deadlines](#national-security-systems-cnsa-20) unchanged.

### Engineering updates · post-quantum implementation

**December 10 · [HIRS added support for ML-DSA certificates](https://github.com/nsacyber/HIRS/pull/1381).** The Host Integrity at Runtime and Start-up project had already added [certificate generation](https://github.com/nsacyber/HIRS/pull/1374). The December change let its Attestation Certificate Authority use those certificates for signing and for TLS connections to its portal and database.

For migration reviews, record certificate generation, deployment and observed use separately. A team can generate a certificate before the application or database can use it. Keep evidence for each connection and assess key establishment separately from authentication.

### Related platform and firmware integrity work

| Date | NSA Cyber project | What changed |
| --- | --- | --- |
| Dec 22 | [paccor · Platform certificates](https://github.com/nsacyber/paccor/pull/168) | Added support for referencing endorsement keys across a set of platform certificates. |
| Dec 14 | [RIM Tool · Firmware evidence](https://github.com/nsacyber/RIM-Tool/pull/76) | Updated parsing and test cases for Concise Reference Integrity Manifests (CoRIMs) to improve compatibility with other tools. |
| Dec 9 | [HIRS · Manifest interoperability](https://github.com/nsacyber/HIRS/pull/1380) | Corrected how HIRS reads CoRIMs, a prerequisite for the RIM Tool change above. |

These projects help teams document platform identity and firmware integrity. Their presence alone does not establish that a system has completed its post-quantum transition.

## Project updates

[International field guides](citizens/) · [See what changed and why](docs/FIELD-GUIDE-REVIEW.md) · [First edition and original briefing index](https://github.com/sophlaugh/immediate-strategic-security-update/tree/ed887ebcf96e7bf806c365a1b45780328f5e2377)

| Date | What changed | What to do |
| --- | --- | --- |
| **Dec 25** | [PR #10](https://github.com/sophlaugh/immediate-strategic-security-update/pull/10) brought the **0.3.0rc1** migration tracker into `main`. A replacement counts only with evidence that it is acceptable, does the same job and is in use. Later evidence can reopen an accepted item, and the original acceptance record is kept. | [Read the verification record](docs/VERIFICATION-REPORT.md), including the 16 defects found and corrected. Independent acceptance is pending. |
| **Dec 25** | [PR #9](https://github.com/sophlaugh/immediate-strategic-security-update/pull/9) brought the **0.2.0rc1** source into `main`. It separates unconfirmed matches from documented evidence, flags incomplete inventories and retains the full priority register. | [Review the sample brief](toolkit/examples/sample-brief.png) and [policy rules](src/pqc_readiness/policy/cnsa.json). |
| **Dec 23** | [Trail of Bits introduced Cryptogrep](https://blog.trailofbits.com/2026/12/23/its-10-p.m.-do-you-know-what-your-crypto-is-doing/), a separate tool for building a cryptographic inventory from source code. | Ask the application owner which identified dependencies actually run in production. |
| **Dec 19** | [Microsoft updated its Edge and WebView2 guidance](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-post-quantum-cryptography). By March 15, 2027, Microsoft plans to stop trusting chains that include a publicly trusted CA with an ECDSA P-256 key. | Include internal apps that use public certificates. Privately installed enterprise roots fall outside this specific change. |
| **Dec 17** | [Version 0.1.2](https://github.com/sophlaugh/immediate-strategic-security-update/releases/tag/v0.1.2) corrected a macOS LibreSSL inventory reporting error. | Use the [published installation guide](docs/RELEASE-ACCEPTANCE.md) for this release. |
| **Dec 11** | [Cloudflare announced certificate reissuance](https://blog.cloudflare.com/pq-your-domain) for the visitor-to-Cloudflare connection by January 15, 2027. | Confirm who manages each certificate. Review the connection from Cloudflare to the origin separately. |

### Independent review resources

[atsec](https://atsec.com/what-niaps-latest-cavp-mapping-means-for-cnsa-compliance/), [Trail of Bits](https://trailofbits.com/services/software-assurance/) and [NCC Group](https://www.nccgroup.com/technical-assurance/cryptography-encryption/) offer relevant expertise. The [independent review guide](docs/INDEPENDENT-REVIEW.md) includes contact links, the 13 reference cases and criteria for accepting a migration. Listing these resources does not imply that any firm has reviewed or endorsed the toolkit.

## Published white paper | December 7, 2026

<table><tr>
<td width="25%" valign="top"><a href="docs/Post-Quantum-Security-Transition-White-Paper-Laughing.pdf"><img src="assets/white-paper-cover.jpg" width="180" alt="Cover of The Post-Quantum Security Transition white paper by Sophy M. Laughing"></a></td>
<td valign="top"><strong>The Post-Quantum Security Transition</strong><br>Public Technical Briefing and Immediate Implementation Roadmap<br><br><strong>Sophy M. Laughing, Ph.D., MBA</strong><br>Chief Executive Officer · Critical infrastructure master planner · Independent researcher<br>ORCID: <a href="https://orcid.org/0000-0002-9068-0497">0000-0002-9068-0497</a><br>December 7, 2026 · 20 pages · Author-approved publication<br><br><strong><a href="docs/Post-Quantum-Security-Transition-White-Paper-Laughing.pdf">Read the white paper</a> · <a href="https://github.com/sophlaugh/immediate-strategic-security-update/raw/refs/heads/main/docs/Post-Quantum-Security-Transition-White-Paper-Laughing.pdf">Download PDF</a></strong></td>
</tr></table>

The author's independent white paper examines the cryptographic transition, current public evidence, immediate actions, and a practical implementation roadmap. It is separate from the official NSA materials below.

**[Read and cite the published technical report on ResearchGate](https://www.researchgate.net/publication/418919540_The_Post-Quantum_Security_Transition_Public_Technical_Briefing_and_Immediate_Implementation_Roadmap)** · [Citation metadata (CFF)](CITATION.cff)

SHA-256: `510138e86caa86397072f91473765aa366fcc35cb5fd9444fbd0ec9c4f4c0ee3`

## Download the Post-Quantum Security Transition Toolkit

**[Latest published research preview](https://github.com/sophlaugh/immediate-strategic-security-update/releases/latest)** · [Release history](https://github.com/sophlaugh/immediate-strategic-security-update/releases)

**Contributing:** [Contribution guide](CONTRIBUTING.md).

**AI-assisted development:** Parts of this project were developed with AI coding tools. Dr. Sophy M. Laughing directed the work, reviewed the changes and is responsible for the published releases. Test results are public and can be reproduced.

**Developer and release QA:** [Installation, reproducible acceptance tests and known limitations](docs/RELEASE-ACCEPTANCE.md). Version 0.1.2 corrects the native LibreSSL inventory issue found in version 0.1.1 during independent Intel macOS testing. Earlier downloads remain unchanged in the release history.

**Version 0.1.2 downloads:** [Complete toolkit (ZIP)](https://github.com/sophlaugh/immediate-strategic-security-update/releases/download/v0.1.2/Post-Quantum-Security-Transition-Toolkit-v0.1.2.zip) · [Installable Python wheel](https://github.com/sophlaugh/immediate-strategic-security-update/releases/download/v0.1.2/pqc_readiness-0.1.2-py3-none-any.whl) · [Release SHA-256 checksums](https://github.com/sophlaugh/immediate-strategic-security-update/releases/download/v0.1.2/SHA256SUMS.txt) · [Install v0.1.2](docs/RELEASE-ACCEPTANCE.md#1-install-the-public-wheel)

### Container edition (GitHub Packages)

The versioned container includes Python, OpenSSL and OpenSSH with a non-root entrypoint. See [container installation and security guidance](toolkit/README.md#container-edition).

## PQC Readiness Toolkit | Source on main

**Research preview.** The Python tool supports inventory and planning. Independent acceptance of the policy register and reference cases remains open. The field guides are separate educational publications.

The following instructions describe the development source. The published v0.1.2 downloads predate the discovery and briefing commands.

- [Toolkit installation, operating instructions and limitations](toolkit/README.md)
- [Implementation checklists and assessment templates](toolkit/templates/)
- [Release development notes](toolkit/CHANGELOG.md)
- [Source code](src/pqc_readiness/) · [Automated tests](tests/)

With Python 3.10+ in a virtual environment, install from a checked-out repository with `python -m pip install .`; run `pqc-readiness --help`. The tool finds cryptography in an authorized folder, compares it with the CNSA tables, produces a one-page brief, inventories local client capabilities, processes explicit CBOM CSVs, prioritizes migration review, verifies checksums and performs bounded TLS/SSH probes only against authorized endpoints. It does not discover networks, collect credentials, change cryptography or certify compliance. A successful command is not equivalent to PQC security.

## Official NSA press release | December 2, 2026

<a href="https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/"><img src="assets/nsa/CSA_Immediate_Actions_Push_Toward_PQC-cover.jpg" width="220" alt="First page of the official NSA cybersecurity advisory"></a>

### [NSA Advises Immediate Transition to Post-Quantum Cryptography to Protect National Security Systems](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)

The NSA's December 2 announcement calls for faster post-quantum migration across National Security Systems, with special attention to sensitive data that adversaries may be collecting today and hardware or firmware trust mechanisms that are costly or difficult to replace.

The agency recommends determining which systems rely on vulnerable cryptography, evaluating the risk, prioritizing remediation, and confirming vendor readiness. Its requirements for National Security Systems should be distinguished from obligations applicable to other organizations.

**[Read the full original NSA press release](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)** · **[Download the official cybersecurity advisory (PDF)](https://github.com/sophlaugh/immediate-strategic-security-update/raw/refs/heads/main/docs/nsa/CSA_Immediate_Actions_Push_Toward_PQC.pdf)**

## Recommended reading | Official NSA Post-Quantum Cryptography Resource Hub

**[Visit the complete NSA Post-Quantum Cryptography Resource Hub](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cryptography-Resource-Hub/)**

The three recommended articles below are published by the National Security Agency. Select a graphic or article title to read the original source.

<table><tr>
  <td width="33%" valign="top"><a href="https://www.nsa.gov/Cybersecurity/Post-Quantum-Cryptography-Resource-Hub/Article-Display/Article/4616320/quantum-cryptographic-solutions-are-limited-compared-to-post-quantum-algorithms/"><img src="assets/nsa/pqc-resource-hub.jpg" width="100%" alt="NSA Post-Quantum Cryptography Resources Hub graphic"></a><br><strong><a href="https://www.nsa.gov/Cybersecurity/Post-Quantum-Cryptography-Resource-Hub/Article-Display/Article/4616320/quantum-cryptographic-solutions-are-limited-compared-to-post-quantum-algorithms/">Quantum Cryptographic Solutions are Limited Compared to Post-Quantum Algorithms</a></strong><br><br>Understand why the NSA distinguishes quantum-resistant software algorithms from specialized quantum key distribution and quantum cryptography.<br><br><a href="https://www.nsa.gov/Cybersecurity/Post-Quantum-Cryptography-Resource-Hub/Article-Display/Article/4616320/quantum-cryptographic-solutions-are-limited-compared-to-post-quantum-algorithms/">Read the official NSA article</a></td>
  <td width="33%" valign="top"><a href="https://www.nsa.gov/Cybersecurity/Post-Quantum-Cryptography-Resource-Hub/Article-Display/Article/4616307/post-quantum-cryptography-primer/"><img src="assets/nsa/pqc-resource-hub.jpg" width="100%" alt="NSA Post-Quantum Cryptography Resources Hub graphic"></a><br><strong><a href="https://www.nsa.gov/Cybersecurity/Post-Quantum-Cryptography-Resource-Hub/Article-Display/Article/4616307/post-quantum-cryptography-primer/">Post-Quantum Cryptography: Primer</a></strong><br><br>A technical introduction to conventional and quantum computers, lattice-based cryptography and hash-based signatures.<br><br><a href="https://www.nsa.gov/Cybersecurity/Post-Quantum-Cryptography-Resource-Hub/Article-Display/Article/4616307/post-quantum-cryptography-primer/">Read the official NSA article</a></td>
  <td width="33%" valign="top"><a href="https://www.nsa.gov/Cybersecurity/Post-Quantum-Cryptography-Resource-Hub/Article-Display/Article/4616296/post-quantum-cryptography-a-digital-armor/"><img src="assets/nsa/pqc-resource-hub.jpg" width="100%" alt="NSA Post-Quantum Cryptography Resources Hub graphic"></a><br><strong><a href="https://www.nsa.gov/Cybersecurity/Post-Quantum-Cryptography-Resource-Hub/Article-Display/Article/4616296/post-quantum-cryptography-a-digital-armor/">Post-Quantum Cryptography: A Digital Armor</a></strong><br><br>An overview of the transition, confidentiality, digital trust and the risk of encrypted information being collected for later decryption.<br><br><a href="https://www.nsa.gov/Cybersecurity/Post-Quantum-Cryptography-Resource-Hub/Article-Display/Article/4616296/post-quantum-cryptography-a-digital-armor/">Read the official NSA article</a></td>
</tr></table>

### NSA explanatory graphics

The original NSA illustrations are listed below with the official article and exact image URL exposed by the agency. The media host did not deliver the images during our verification; these are source links, not embedded thumbnails. The five publication covers and the recommended-reading artwork above are hosted locally, so they do not depend on that media host.

| Original NSA illustration | Official source |
| --- | --- |
| **Quantum vs. Classical Computing** | [Open NSA article](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cryptography-Resource-Hub/Article-Display/Article/4616307/post-quantum-cryptography-primer/) · [Original image file](https://media.defense.gov/2026/Sep/30/2004009163/1920/1080/0/260930-D-IM742-3333.PNG) |
| **Lattice in Cryptography** | [Open NSA article](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cryptography-Resource-Hub/Article-Display/Article/4616307/post-quantum-cryptography-primer/) · [Original image file](https://media.defense.gov/2026/Sep/30/2004009160/1920/1080/0/260930-D-IM742-4444.PNG) |
| **CNSA 2.0 Quantum Resistance Timeline** | [Open NSA article](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cryptography-Resource-Hub/Article-Display/Article/4616296/post-quantum-cryptography-a-digital-armor/) · [Original image file](https://media.defense.gov/2026/Sep/30/2004009169/1920/1080/0/260930-D-IM742-1111.PNG) |
| **Harvest Now, Decrypt Later** | [Open NSA article](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cryptography-Resource-Hub/Article-Display/Article/4616296/post-quantum-cryptography-a-digital-armor/) · [Original image file](https://media.defense.gov/2026/Sep/30/2004009170/1920/1080/0/260930-D-IM742-2222.PNG) |

The CNSA 2.0 timeline relates to National Security Systems and applicable requirements, not a universal legal deadline for all users or companies.

### Official NSA technical guidance and downloads

All five publications are available here as unmodified copies of the supplied NSA PDFs, with SHA-256 integrity checks. The government source URLs were confirmed against the NSA Resource Hub on December 7, 2026. Direct automated downloads from the government media host were not retrievable during the audit; use the local copies if that host is unavailable.

<table>
  <thead><tr><th>Official cover</th><th>Resource</th><th>Published</th></tr></thead>
  <tbody>
    <tr><td><a href="docs/nsa/CSA_Immediate_Actions_Push_Toward_PQC.pdf"><img src="assets/nsa/CSA_Immediate_Actions_Push_Toward_PQC-cover.jpg" width="150" alt="First page of Immediate Actions to Push Toward Post-Quantum"></a></td><td><strong><a href="docs/nsa/CSA_Immediate_Actions_Push_Toward_PQC.pdf">Immediate Actions to Push Toward Post-Quantum</a></strong><br><a href="https://github.com/sophlaugh/immediate-strategic-security-update/raw/refs/heads/main/docs/nsa/CSA_Immediate_Actions_Push_Toward_PQC.pdf"><strong>Download PDF</strong></a> · <a href="https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF">Official government source</a></td><td>December 2, 2026</td></tr>
    <tr><td><a href="docs/nsa/POST_QUANTUM_QUESTIONS_TO_ASK_YOUR_VENDORS.pdf"><img src="assets/nsa/POST_QUANTUM_QUESTIONS_TO_ASK_YOUR_VENDORS-cover.jpg" width="150" alt="First page of Post-quantum questions to ask your vendors"></a></td><td><strong><a href="docs/nsa/POST_QUANTUM_QUESTIONS_TO_ASK_YOUR_VENDORS.pdf">Post-quantum questions to ask your vendors</a></strong><br><a href="https://github.com/sophlaugh/immediate-strategic-security-update/raw/refs/heads/main/docs/nsa/POST_QUANTUM_QUESTIONS_TO_ASK_YOUR_VENDORS.pdf"><strong>Download PDF</strong></a> · <a href="https://media.defense.gov/2026/Nov/04/2004022835/-1/-1/0/POST_QUANTUM_QUESTIONS_TO_ASK_YOUR_VENDORS.PDF">Official government source</a></td><td>November 4, 2026</td></tr>
    <tr><td><a href="docs/nsa/POST_QUANTUM_QUESTIONS_QUICK_REFERENCE_LIST.pdf"><img src="assets/nsa/POST_QUANTUM_QUESTIONS_QUICK_REFERENCE_LIST-cover.jpg" width="150" alt="First page of Post-quantum questions to ask your vendors: quick-reference list"></a></td><td><strong><a href="docs/nsa/POST_QUANTUM_QUESTIONS_QUICK_REFERENCE_LIST.pdf">Post-quantum questions to ask your vendors: quick-reference list</a></strong><br><a href="https://github.com/sophlaugh/immediate-strategic-security-update/raw/refs/heads/main/docs/nsa/POST_QUANTUM_QUESTIONS_QUICK_REFERENCE_LIST.pdf"><strong>Download PDF</strong></a> · <a href="https://media.defense.gov/2026/Nov/04/2004022978/-1/-1/0/POST_QUANTUM_QUESTIONS_QUICK_REFERENCE_LIST.PDF">Official government source</a></td><td>November 4, 2026</td></tr>
    <tr><td><a href="docs/nsa/CSI_CNSA_2.0__FAQ_v2.2.pdf"><img src="assets/nsa/CSI_CNSA_2.0__FAQ_v2.2-cover.jpg" width="150" alt="First page of Commercial National Security Algorithm Suite 2.0 and Quantum Computing FAQ"></a></td><td><strong><a href="docs/nsa/CSI_CNSA_2.0__FAQ_v2.2.pdf">Commercial National Security Algorithm Suite 2.0 and Quantum Computing FAQ</a></strong><br><a href="https://github.com/sophlaugh/immediate-strategic-security-update/raw/refs/heads/main/docs/nsa/CSI_CNSA_2.0__FAQ_v2.2.pdf"><strong>Download PDF</strong></a> · <a href="https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF">Official government source</a></td><td>October 13, 2026 update</td></tr>
    <tr><td><a href="docs/nsa/CSI-QUANTUM-READINESS.pdf"><img src="assets/nsa/CSI-QUANTUM-READINESS-cover.jpg" width="150" alt="First page of Quantum-Readiness: Migration to Post-Quantum Cryptography"></a></td><td><strong><a href="docs/nsa/CSI-QUANTUM-READINESS.pdf">Quantum-Readiness: Migration to Post-Quantum Cryptography</a></strong><br><a href="https://github.com/sophlaugh/immediate-strategic-security-update/raw/refs/heads/main/docs/nsa/CSI-QUANTUM-READINESS.pdf"><strong>Download PDF</strong></a> · <a href="https://media.defense.gov/2023/Aug/21/2003284212/-1/-1/0/CSI-QUANTUM-READINESS.PDF">Official government source</a></td><td>August 21, 2023</td></tr>
  </tbody>
</table>

**[Browse all five official PDFs](docs/nsa/)** · **[SHA-256 checksums](docs/nsa/SHA256SUMS.txt)**

**Source and image credit:** National Security Agency / U.S. Department of Defense. The article thumbnail is cropped from the supplied screenshot of the official NSA Resource Hub; the publication covers are first-page previews rendered from the unmodified PDFs. All linked articles and publications are official source materials. This repository remains an independent public briefing.

---

## Security verification and maintenance

- [Security policy and reporting](SECURITY.md)
- [Technical verification procedures and limitations](docs/SECURITY-VERIFICATION.md)
- [Resource manifest with official source URLs and SHA-256 hashes](docs/nsa/sources.json)
- Run `python3 scripts/verify_resources.py` to validate local links, artwork, the five NSA PDF checksums, the white paper and field guide checksums, ZIP integrity and draft exclusion.
- Run `python3 scripts/verify_crypto.py` with OpenSSL 3.5+ to exercise ML-KEM-1024, ML-DSA-87 and a verified hybrid TLS 1.3 connection locally. This is a capability test, not a claim that GitHub or all applications use PQC.

## Primary sources

- [NSA advisory, December 2, 2026](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)
- [Joint government statement, December 2, 2026](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/)
- [Joint technology industry statement, December 2, 2026](https://openai.com/index/joint-statement-post-quantum-cryptography/)
- [NIST statement, December 3, 2026](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security)
- [OpenAI and Anthropic disclosures, December 5, 2026](https://openai.com/index/joint-statement-recent-advances-cryptography/)
- [NIST Post-Quantum Cryptography Resources](https://www.nist.gov/pqc)
- [Cloudflare: Project Quantum Leap](https://blog.cloudflare.com/project-quantum-leap/)

*Independent informational briefing. This is not an official government alert or a claim that a particular system has been compromised. Consult current vendor guidance and applicable requirements before production changes.*
