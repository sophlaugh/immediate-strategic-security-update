<p align="center">
  <img src="assets/security-briefing.jpg" alt="An Immediate & Strategic Security Update: The Post-Quantum Security Transition" width="100%">
</p>

# An Immediate & Strategic Security Update

## The Post-Quantum Security Transition

**Updated December 25, 2026** · Original independent briefing published December 7, 2026

**[Citizens’ Post-Quantum Toolkit · 13 downloadable guides](citizens/)**

**[What every citizen can do today](#what-every-citizen-can-do-today)** · [NSA updates](#nsa-updates) · [Project updates](#project-updates) · [Independent review resources](docs/INDEPENDENT-REVIEW.md) · [Published downloads](https://github.com/sophlaugh/immediate-strategic-security-update/releases/latest)

### At a glance

| | |
| :--- | :--- |
| **Mission** | Help operators of critical infrastructure and national security systems find where quantum-vulnerable cryptography lives, measure the risk and plan the migration. |
| **What is here** | A twenty-page technical briefing and roadmap, plus the **PQC Readiness Toolkit**: a read-only, open-source Python program that inventories cryptographic capabilities and produces migration evidence. It changes nothing and collects no secrets. |
| **Built toward** | National Institute of Standards and Technology FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA); National Security Agency Commercial National Security Algorithm Suite 2.0. |
| **Status** | **Published research preview** · [v0.1.2](https://github.com/sophlaugh/immediate-strategic-security-update/releases/tag/v0.1.2) · **Source on main** · [0.3.0rc1](toolkit/CHANGELOG.md) · Independent acceptance pending. |
| **Author** | Dr. Sophy M. Laughing, Chief Executive Officer and critical infrastructure master planner · [ORCID 0000-0002-9068-0497](https://orcid.org/0000-0002-9068-0497) |
| **Pilots and partnerships** | Defense, government and critical infrastructure teams interested in piloting this work are welcome to reach out through [sophylaughing.com](https://sophylaughing.com/). |

## NSA updates

**December 2026** · [PQC Resource Hub](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cryptography-Resource-Hub/) · [Cybersecurity advisories](https://www.nsa.gov/Cybersecurity/Cybersecurity-Advisories-Guidance/) · [Press releases and statements](https://www.nsa.gov/Press-Room/Press-Releases-Statements/)

**Agency guidance.** As of December 25, the latest technical advisory listed in NSA’s PQC Resource Hub is the [December 2 advisory](docs/nsa/CSA_Immediate_Actions_Push_Toward_PQC.pdf). The December changes below come from NSA Cyber’s public software projects. They document implementation work and leave the [National Security Systems deadlines](#national-security-systems-cnsa-20) unchanged.

### Post-quantum implementation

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

| Date | What changed | What to do |
| --- | --- | --- |
| **Dec 25** | [PR #10](https://github.com/sophlaugh/immediate-strategic-security-update/pull/10) brought the **0.3.0rc1** migration tracker into `main`. A replacement counts only with evidence that it is acceptable, does the same job and is in use. Later evidence can reopen an accepted item, and the original acceptance record is kept. | [Read the verification record](docs/VERIFICATION-REPORT.md), including the 16 defects found and corrected. It is not an independent review. |
| **Dec 25** | [PR #9](https://github.com/sophlaugh/immediate-strategic-security-update/pull/9) brought the **0.2.0rc1** source into `main`. It separates unconfirmed matches from documented evidence, flags incomplete inventories and retains the full priority register. | [Review the sample brief](toolkit/examples/sample-brief.png) and [policy rules](src/pqc_readiness/policy/cnsa.json). |
| **Dec 23** | [Trail of Bits introduced Cryptogrep](https://blog.trailofbits.com/2026/12/23/its-10-p.m.-do-you-know-what-your-crypto-is-doing/), a separate tool for building a cryptographic inventory from source code. | Ask the application owner which identified dependencies actually run in production. |
| **Dec 19** | [Microsoft updated its Edge and WebView2 guidance](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-post-quantum-cryptography). By March 15, 2027, Microsoft plans to stop trusting chains that include a publicly trusted CA with an ECDSA P-256 key. | Include internal apps that use public certificates. Privately installed enterprise roots fall outside this specific change. |
| **Dec 17** | [Version 0.1.2](https://github.com/sophlaugh/immediate-strategic-security-update/releases/tag/v0.1.2) corrected a macOS LibreSSL inventory reporting error. | Use the [published installation guide](docs/RELEASE-ACCEPTANCE.md) for this release. |
| **Dec 11** | [Cloudflare announced certificate reissuance](https://blog.cloudflare.com/pq-your-domain) for the visitor-to-Cloudflare connection by January 15, 2027. | Confirm who manages each certificate. Review the connection from Cloudflare to the origin separately. |

### Independent review resources

[atsec](https://atsec.com/what-niaps-latest-cavp-mapping-means-for-cnsa-compliance/), [Trail of Bits](https://trailofbits.com/services/software-assurance/) and [NCC Group](https://www.nccgroup.com/technical-assurance/cryptography-encryption/) offer relevant expertise. The [independent review guide](docs/INDEPENDENT-REVIEW.md) includes contact links, the 13 reference cases and criteria for accepting a migration. Listing these resources does not imply that any firm has reviewed or endorsed the toolkit.

## Official NSA press release | December 2, 2026

<a href="https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/"><img src="assets/nsa/CSA_Immediate_Actions_Push_Toward_PQC-cover.jpg" width="220" alt="First page of the official NSA cybersecurity advisory"></a>

### [NSA Advises Immediate Transition to Post-Quantum Cryptography to Protect National Security Systems](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)

The NSA's December 2 announcement calls for faster post-quantum migration across National Security Systems, with special attention to sensitive data that adversaries may be collecting today and hardware or firmware trust mechanisms that are costly or difficult to replace.

The agency recommends determining which systems rely on vulnerable cryptography, evaluating the risk, prioritizing remediation, and confirming vendor readiness. Its requirements for National Security Systems should be distinguished from obligations applicable to other organizations.

**[Read the full original NSA press release](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)** · **[Download the official cybersecurity advisory (PDF)](https://github.com/sophlaugh/immediate-strategic-security-update/raw/refs/heads/main/docs/nsa/CSA_Immediate_Actions_Push_Toward_PQC.pdf)**

## Download the Post-Quantum Security Transition Toolkit

**[Latest published research preview](https://github.com/sophlaugh/immediate-strategic-security-update/releases/latest)** · [Release history](https://github.com/sophlaugh/immediate-strategic-security-update/releases)

**Contributing:** [Contribution guide](CONTRIBUTING.md).

**AI-assisted development:** Parts of this project were developed with AI coding tools. Dr. Sophy M. Laughing directed the work, reviewed the changes and is responsible for the published releases. Test results are public and can be reproduced.

**Developer and release QA:** [Installation, reproducible acceptance tests and known limitations](docs/RELEASE-ACCEPTANCE.md). Version 0.1.2 corrects the native LibreSSL inventory issue found in version 0.1.1 during independent Intel macOS testing. Earlier downloads remain unchanged in the release history.

**Version 0.1.2 downloads:** [Complete toolkit (ZIP)](https://github.com/sophlaugh/immediate-strategic-security-update/releases/download/v0.1.2/Post-Quantum-Security-Transition-Toolkit-v0.1.2.zip) · [Installable Python wheel](https://github.com/sophlaugh/immediate-strategic-security-update/releases/download/v0.1.2/pqc_readiness-0.1.2-py3-none-any.whl) · [Release SHA-256 checksums](https://github.com/sophlaugh/immediate-strategic-security-update/releases/download/v0.1.2/SHA256SUMS.txt) · [Install v0.1.2](docs/RELEASE-ACCEPTANCE.md#1-install-the-public-wheel)

### Container edition (GitHub Packages)

The versioned container includes Python, OpenSSL and OpenSSH with a non-root entrypoint. See [container installation and security guidance](toolkit/README.md#container-edition).

## Published white paper | December 7, 2026

<table><tr>
<td width="25%" valign="top"><a href="docs/Post-Quantum-Security-Transition-White-Paper-Laughing.pdf"><img src="assets/white-paper-cover.jpg" width="180" alt="Cover of The Post-Quantum Security Transition white paper by Sophy M. Laughing"></a></td>
<td valign="top"><strong>The Post-Quantum Security Transition</strong><br>Public Technical Briefing and Immediate Implementation Roadmap<br><br><strong>Sophy M. Laughing, Ph.D., MBA</strong><br>Chief Executive Officer · Critical infrastructure master planner · Independent researcher<br>ORCID: <a href="https://orcid.org/0000-0002-9068-0497">0000-0002-9068-0497</a><br>December 7, 2026 · 20 pages · Author-approved publication<br><br><strong><a href="docs/Post-Quantum-Security-Transition-White-Paper-Laughing.pdf">Read the white paper</a> · <a href="https://github.com/sophlaugh/immediate-strategic-security-update/raw/refs/heads/main/docs/Post-Quantum-Security-Transition-White-Paper-Laughing.pdf">Download PDF</a></strong></td>
</tr></table>

The author's independent white paper examines the cryptographic transition, current public evidence, immediate actions, and a practical implementation roadmap. It is separate from the official NSA materials below.

**[Read and cite the published technical report on ResearchGate](https://www.researchgate.net/publication/418919540_The_Post-Quantum_Security_Transition_Public_Technical_Briefing_and_Immediate_Implementation_Roadmap)** · [Citation metadata (CFF)](CITATION.cff)

SHA-256: `510138e86caa86397072f91473765aa366fcc35cb5fd9444fbd0ec9c4f4c0ee3`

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

## Independent public security update and implementation roadmap

Artificial intelligence and quantum computing are changing the timetable for securing our digital infrastructure. On December 2, 2026, the National Security Agency called for National Security Systems owners, operators and vendors to accelerate their transition to post-quantum cryptography (PQC). Nine leading technology companies publicly endorsed accelerated adoption of the NIST standards.

On December 5, OpenAI and Anthropic disclosed that researchers testing unreleased AI models had independently discovered mathematical weaknesses in some existing internet cryptography. The companies reported the findings to the government, confirmed that they do not affect NIST's PQC standards, and moved forward their own migration plans to the first half of 2027.

The published evidence establishes an urgent need to prepare and modernize. It does not establish a widespread immediate failure of encryption.

## Why this affects everyone

Cryptographic systems help protect financial transactions, private messages, medical records, digital identities, intellectual property, software updates and industrial equipment.

Quantum computing threatens widely used public-key mechanisms through the prospect of powerful new computational methods. Advanced AI is also accelerating mathematical discovery. The implications extend beyond how quickly a machine can calculate: a newly discovered approach can change the amount of computation required to solve a problem.

One of the most immediate concerns is **Harvest Now, Decrypt Later**. Adversaries can collect encrypted data now and attempt to decrypt it later when the means become available. Records requiring years or decades of confidentiality deserve particular attention today. Re-encrypting your own copy tomorrow cannot retrieve an intercepted copy from an adversary.

## What is changing

NIST finalized three post-quantum standards in August 2024:

- **[FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final):** Key encapsulation produces a shared secret and ciphertext; the recipient decapsulates the valid ciphertext to obtain the corresponding secret. The protocol derives symmetric keys from that secret.
- **[FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final):** Digital signatures.
- **[FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final):** An alternative, stateless hash-based digital signature mechanism.

These standards can be implemented on conventional computers. Confidentiality and authenticity must be addressed as separate but related workstreams. A connection using a hybrid post-quantum key exchange may still use a conventional authentication certificate.

On December 3, 2026, NIST reaffirmed its confidence in its PQC standards and announced a reassessment of the retirement timetable for quantum-vulnerable cryptography.

### National Security Systems: CNSA 2.0

The December 2 NSA advisory prescribes ML-KEM-1024 for key establishment, ML-DSA-87 for signatures, AES-256 for encryption, and SHA-384 or SHA-512 for hashing. LMS/XMSS are allowed for specified firmware and software signing, and SHA3-384/SHA3-512 for specified internal hardware integrity functions. General-purpose NIST parameter sets are not automatically CNSA 2.0 compliant.

| NSS milestone | Applicable requirement |
| --- | --- |
| January 1, 2027 | CNSA 2.0 requirements apply to new NSS acquisitions. |
| December 31, 2030 | Phase out equipment and services unable to support CNSA 2.0 unless an exception applies. |
| December 31, 2031 | Mandated operational use of CNSA 2.0 algorithms unless otherwise authorized. |

See [NSA advisory, Appendix Table I](docs/nsa/CSA_Immediate_Actions_Push_Toward_PQC.pdf) and [NSA CNSA 2.0 FAQ, Timeframe](docs/nsa/CSI_CNSA_2.0__FAQ_v2.2.pdf). These dates are not universal deadlines for private organizations. The [NIST IR 8547 transition framework](https://csrc.nist.gov/pubs/ir/8547/final) separately specifies deprecation after 2030 and disallowance after 2035 for relevant mechanisms, subject to its application-specific provisions and exceptions.

## What to do today

<a id="individuals"></a>

### What every citizen can do today

**[Browse by category](citizens/)** · [Complete PDF](https://github.com/sophlaugh/immediate-strategic-security-update/raw/refs/heads/main/citizens/Citizens-Post-Quantum-Toolkit.pdf) · [Download ZIP](https://github.com/sophlaugh/immediate-strategic-security-update/raw/refs/heads/main/citizens/Citizens-Toolkit.zip) · [Text and sources](citizens/SOURCES.md)

If you lost your phone tonight, could you get back into your email, reach your bank and prove what you own? Start with the accounts that let you recover everything else.

**If money has already moved without your permission, call your bank immediately.** Use the number on your card or statement. Ask the fraud team to stop or recall the transfer and secure the account. Save the transaction details and your case number.

#### Start with three things

1. **Secure your primary email.** Check the recovery phone and email, remove unfamiliar devices and forwarding rules, and turn on a passkey or security key where available. Otherwise enable two-step verification. Use a password manager for unique passwords. Keep recovery codes somewhere safe that you can reach without your phone.
2. **Turn on alerts.** Open your bank and card apps directly. Enable alerts for transfers, purchases, new sign-ins and changes to contact details where available. Never read a sign-in code to a caller or move money to a “safe account.”
3. **Update your devices.** Enable automatic updates on your phone, computer, browser and messaging apps. Check your router for updates. Turn on screen locks and device encryption, then review which apps and connected devices have access to your files and messages.

#### Protect your records

| What you need to protect | What to check today |
| --- | --- |
| **Banking, investments and retirement** | Compare recent activity with your statements. Check linked accounts, payees, beneficiaries and withdrawal instructions. Report unexpected changes through the institution’s official app or phone number. |
| **Medical records** | Check your patient portal, who has permission to access it and your insurer’s explanations of benefits. Flag unfamiliar visits, prescriptions or bills with both the provider and insurer. Request corrections to inaccurate records. Keep an accessible list of medications and allergies for emergencies. |
| **Property and other assets** | Locate original deeds, vehicle titles, bills of sale and appraisals. Keep secure copies and photograph valuables, receipts and serial numbers. Check your local land registry for unexpected filings and enroll in recording alerts if offered. An alert tells you about a filing after it happens. |
| **Mortgages and home purchases** | Save signed closing documents, current statements and any payoff or lien release records. Check the payment destination and balance. Before wiring funds or changing payment instructions, call a contact at a number you verified independently, even if the request arrives in an existing email thread. |
| **Insurance** | Find the current policy, coverage summary, policy number and claims contact for each provider. Check covered property, limits, deductibles and beneficiaries where applicable. Keep your home inventory and claim photos somewhere you can reach if you lose access to the property. |
| **Messages, photos and documents** | Use updated end-to-end encrypted messaging for private conversations. Check linked devices, shared albums, public links and whether backups are also encrypted. For records, open the provider’s secure portal directly and send only the pages needed. Verify unusual requests with the person through a second channel. |
| **Identity and taxes** | Secure passports, birth certificates, tax returns and government account recovery information. In the U.S., consider a free [credit freeze](https://consumer.ftc.gov/articles/credit-freezes-and-fraud-alerts) with each of Equifax, Experian and TransUnion. Continue monitoring existing accounts. |

#### Make sure you can recover

Keep originals in a secure place. Make an encrypted backup of essential records, keep a separate copy away from home and store the recovery key separately. Restore one file and open it. Make sure a trusted person knows how to find emergency instructions if you are unavailable. Keep passwords, account numbers and private documents out of public repositories and issue reports.

If you suspect identity theft, contact the affected institutions directly. In the U.S., [IdentityTheft.gov](https://www.identitytheft.gov/) provides a recovery plan. Elsewhere, use your national consumer protection or identity theft reporting service.

#### What changes with quantum computing?

A medical history or a private conversation can remain sensitive for decades. Someone who captures encrypted traffic today may be able to read it in the future. Updating your devices helps you receive new protections as providers deploy them. Ask providers **which connections already use post-quantum protection, what happens to backups and how long they retain your data**. Look for published technical details before relying on a “quantum-proof” claim.

This independent household checklist addresses account security, privacy and recovery. Providers manage the cryptographic transition in their systems. The NSA deadlines above apply to National Security Systems.

**Further reading** · [FTC account security](https://consumer.ftc.gov/articles/creating-strong-passwords-and-other-ways-protect-your-accounts) · [FTC bank impersonation](https://consumer.ftc.gov/consumer-alerts/2024/06/got-call-about-fraud-activity-your-bank-account-it-could-be-scammer) · [FTC medical identity theft](https://consumer.ftc.gov/articles/what-know-about-medical-identity-theft) · [CFPB mortgage closing checklist](https://files-prod.consumerfinance.gov/f/documents/cfpb_buying-a-house_mortgage-closing_checklist.pdf#page=3) · [FEMA financial preparedness](https://www.ready.gov/sites/default/files/2020-03/ready_emergency-financial-first-aid-toolkit-large-print.pdf) · [NAIC home inventory](https://content.naic.org/consumer/home-inventory) · [CISA mobile communications](https://www.cisa.gov/sites/default/files/2024-12/guidance-mobile-communications-best-practices.pdf) · [NIST post-quantum overview](https://www.nist.gov/cybersecurity-and-privacy/what-post-quantum-cryptography)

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

The objective is cryptographic agility: the ability to protect digital systems as the mathematics and technology evolve, without compromising operational continuity or recoverability.

**Protect information being generated today. Begin preparing now.**

## PQC Readiness Toolkit | Source on main

The following instructions describe the development source. The published v0.1.2 downloads predate the discovery and briefing commands.

- [Toolkit installation, operating instructions and limitations](toolkit/README.md)
- [Implementation checklists and assessment templates](toolkit/templates/)
- [Release development notes](toolkit/CHANGELOG.md)
- [Source code](src/pqc_readiness/) · [Automated tests](tests/)

With Python 3.10+ in a virtual environment, install from a checked-out repository with `python -m pip install .`; run `pqc-readiness --help`. The tool finds cryptography in an authorized folder, compares it with the CNSA tables, produces a one-page brief, tracks migration work and checks it against each new assessment, exports CycloneDX, inventories local client capabilities, processes explicit CBOM CSVs, prioritizes migration review, verifies checksums and performs bounded TLS/SSH probes only against authorized endpoints. It does not discover networks, collect credentials, change cryptography or certify compliance. A successful command is not equivalent to PQC security.

## Security verification and maintenance

- [Security policy and reporting](SECURITY.md)
- [Technical verification procedures and limitations](docs/SECURITY-VERIFICATION.md)
- [Resource manifest with official source URLs and SHA-256 hashes](docs/nsa/sources.json)
- Run `python3 scripts/verify_resources.py` to validate local links, artwork, the five NSA PDF checksums, the approved white paper checksum, and draft exclusion.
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
