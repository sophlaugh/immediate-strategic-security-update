# PQC Readiness Toolkit
**Published research preview: v0.1.2 · Sophy M. Laughing, Ph.D., MBA**

A companion to [The Post-Quantum Security Transition](https://www.researchgate.net/publication/418919540_The_Post-Quantum_Security_Transition_Public_Technical_Briefing_and_Immediate_Implementation_Roadmap). This is a read-only evidence and planning utility, not a cryptographic implementation, vulnerability scanner, certificate authority, compliance determination, or penetration testing platform. It does not alter security settings, rotate keys, authenticate to servers, discover networks, or collect secrets.

## Install and run

Python 3.10+ is required. The software uses only the Python standard library at runtime. For network diagnostics, install and maintain a trusted OpenSSL 3.5+ and OpenSSH client separately. Local capabilities and supported groups depend on installed client versions. The v0.1.2 public downloads passed the acceptance matrix on Linux, Windows, Intel macOS and ARM macOS with Python 3.10–3.14. Version 0.1.1 misreports TLS groups when used with the LibreSSL supplied by macOS; use v0.1.2 instead. See the [release acceptance guide](../docs/RELEASE-ACCEPTANCE.md) for installation, actual test status, limitations and contributor instructions.

For development from the repository root (not a published-release verification):

    python3 -m venv .venv
    # Activate the virtual environment for your shell, then:
    python -m pip install .
    pqc-readiness --help
    pqc-readiness inventory --output client-inventory.json

Without installing, run from the repository root with the source path:

    PYTHONPATH=src python3 -m pqc_readiness --help

## Container edition

The container distribution is built by the GitHub Packages workflow and uses a non-root user. Package visibility is managed separately through GitHub's package settings. Registry publication is currently blocked by authorization; the Python release is available now. The only container version named here is the earlier 0.1.1 edition, which does not include `discover` or `brief`. Once that package is public, it can be pulled anonymously:

    docker pull ghcr.io/sophlaugh/pqc-readiness:0.1.1
    docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges ghcr.io/sophlaugh/pqc-readiness:0.1.1 --version
    docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges ghcr.io/sophlaugh/pqc-readiness:0.1.1 inventory

For offline assessment, use the bundled fictional input or mount your specific inventory file read-only. Do not mount your home directory, credentials, Docker socket or privileged resources. Only enable container networking for an explicitly authorized transport probe. Review and update the base image and installed client packages as part of your maintenance process; the image is a research preview, not a certified security product. Version 0.1.1 initially targets Linux amd64 containers; the Python wheel remains platform-independent.

## Start here — find, assess, brief

Three commands take you from a folder to a page a decision maker can read. They run offline and change nothing. These commands are in version 0.3.0rc1, a release candidate in this repository; the published v0.1.2 downloads do not include them.

    pqc-readiness discover --root /path/to/approved/folder --authorized --cbom cbom.csv --output discovery.json
    pqc-readiness assess --input cbom.csv --discovery discovery.json --output assessment.json
    pqc-readiness brief --input assessment.json --title "Our readiness brief" --output brief.html

Pass the matching discovery JSON to `assess --discovery`. Coverage applies only to the stated scope. Missing discovery, collection limits, unreadable or oversized files, lines skipped above 20,000 characters, removed discoveries and changes to a discovered dependency, purpose or algorithm require reconciliation. Filling in what discovery left open, such as a key size or an unknown purpose, is expected and does not. Keep asset IDs stable. Update ownership, evidence and business context as needed. The brief identifies how many rows were added outside discovery. Matching IDs alone cannot establish which system produced an inventory.

Assessment exports check summary totals against the register. Regenerate inconsistent files with `assess`. Text and CSV exports include the assessment ID, software and policy versions and inventory digest. For an empty assessment the CSV contains one metadata row with `report_notice` and no asset ID column. Treat it as zero findings. Keep the JSON as the source of the full coverage details. These checks establish internal consistency only.

Practice on the fictional [sample site](examples/sample-site/) first. This is the [brief it produces](examples/sample-brief.html):

![Sample brief: 15 records, 10 quantum-vulnerable with evidence and 1 not confirmed, with a comparison to CNSA and migration issues to resolve](examples/sample-brief.png)

### What discover looks for

| Evidence | What is recorded | Evidence state |
| --- | --- | --- |
| X.509 certificates, certificate requests and public keys | Key algorithm and size; for certificates, the issuer's signature type, expiry and fingerprint | Documented |
| SSH public keys, `sshd_config`, `ssh_config` | Key type and size; key exchange, host key and cipher algorithms listed | Documented |
| nginx, Apache and OpenSSL settings | Key exchange groups and ciphers listed, outdated protocols, TLS 1.2 without TLS 1.3 | Documented |
| Settings left to a default | That no key exchange choice is made in the file, so the software decides | Documented |
| Private key files and keystores | That the file exists. Key material is never reported and keystores are not opened | Documented |
| Dependency files for Python, npm, Maven, Go, Cargo, Ruby and NuGet | Listed libraries that provide cryptography, with their version | Documented |
| Source code in common languages | Lines that appear to use RSA, elliptic curves, Diffie-Hellman, ML-KEM or ML-DSA | Candidate |

It does not cover live connections, compiled programs, firmware, IPsec, cloud key services, Windows registry settings, or libraries missing from a recognized dependency file. An empty result does not mean a system is quantum-safe.

### What the evidence words mean

| State | Meaning |
| --- | --- |
| Unknown | No evidence is recorded |
| Candidate | A possible use that a person has not confirmed |
| Documented | A file or document says so. It does not show what is running |
| Observed | Seen in operation by an authorized check, such as `verify-tls` |
| Validated | Independently confirmed |

Reports count candidates separately from records that have evidence. Update `evidence_state` in the CSV as people confirm items. Record progress, such as a replacement in acceptance testing, in `migration_status`; it is a different question and is kept through every report.

### What assess does

Each algorithm is compared with a versioned [policy register](../src/pqc_readiness/policy/cnsa.json) transcribed from the National Security Agency's December 2026 advisory and CNSA 2.0 FAQ. The register names the document and table behind each result, checks the recorded purpose, and marks restricted uses such as LMS for firmware signing or SHA3-384 for hardware integrity. Interim status for RSA, Diffie-Hellman and P-384 needs a recorded purpose that the table permits; Diffie-Hellman, for example, is listed for key establishment and not for signatures. This is a lookup, not a compliance decision.

Unknown sensitivity, exposure or confidentiality is scored cautiously and marked provisional, so a first pass will rate many items high. Add context to the CSV and run `assess` again. Optional `--engagement`, `--assessor`, `--reviewer`, `--approval` and `--supersedes` fields record who stands behind an assessment. The toolkit records these names; it does not verify them.

### Plan the work and check the claims

    pqc-readiness register --assessment assessment.json --output register.csv
    # People fill in owners, phases, dates and sign-offs in a spreadsheet, then:
    pqc-readiness progress --register register.csv --assessment assessment.json --output progress.json
    pqc-readiness brief --input assessment.json --progress progress.json --output brief.html

After changes are made, run `discover` and `assess` again. Then refresh the register and see what moved:

    pqc-readiness register --assessment newer.json --previous register.csv --output register-2.csv
    pqc-readiness progress --register register-2.csv --assessment newer.json --output progress-2.json
    pqc-readiness compare --before assessment.json --after newer.json --output changes.json

The register never deletes a row or changes what people typed. `progress` compares each claim with the newest assessment. For example, it reports:

- work marked accepted while the original algorithm is still found, or while its replacement is also vulnerable, outdated, unidentified or used for the wrong purpose
- accepted work it cannot confirm
- a record that disappeared but was never signed off
- a removal it cannot confirm, because the newest assessment was incomplete
- acceptance by the same person who owns the work
- overdue work, expired exceptions, and missing owners, criteria or rollback plans

The original algorithm disappearing is not proof of a fix. `progress` confirms an acceptance only when the same record shows a CNSA 2.0 replacement for the same purpose as the original, its evidence is `observed` or `validated`, and coverage is complete within the stated scope. Anything else is counted as unconfirmed or as a problem. Hybrid and other post-quantum parameters are left for a person to review.

If a later assessment contradicts an acceptance, refreshing the register opens a new action whose `reopens` column names the earlier one. The signed row is not changed, so the record shows what was accepted, by whom and on what evidence. A record that is only missing from a later assessment does not reopen anything, and neither does evidence gathered before the acceptance.

Phases are `not-started`, `engineering`, `procurement`, `scheduled`, `installed`, `accepted`, `exception` and `no-action`. There is no overall "quantum ready" percentage, because finishing the known work does not show that everything was found.

### Record a live connection

    pqc-readiness verify-tls example.com --authorized --output tls.json
    pqc-readiness observed --input tls.json --cbom cbom.csv --output cbom-2.csv

Only a verified, default-mode check counts as an observation. It describes one connection at one time.

### Share with other tools

    pqc-readiness export-cyclonedx --input assessment.json --output cbom.cdx.json

This writes a CycloneDX 1.6 cryptography bill of materials. It includes locations, owners and evidence, so treat it like the technical edition of the brief.

### Three editions of the brief

| `--audience` | Contents |
| --- | --- |
| `technical` (default) | One-page summary, then a full register with locations and evidence |
| `management` | The same summary and register, without file locations or evidence references |
| `external` | Totals only. No asset names, owners or locations |

You choose the title and inventory names, so check those yourself before sharing. A brief describes where protections are weakest: store it accordingly.

## Workstream 1 — Inventory and evidence

1. Copy the CSV in `templates/cbom.csv` to a working directory; enter one row per cryptographic dependency/use, with non-secret asset IDs and clear ownership. See `templates/CBOM-INSTRUCTIONS.md`.
2. Populate documented algorithms, purpose, sensitivity, exposure, retention and evidence references. Record unknown values as unknown/blank, not fabricated values.
3. Run:

    pqc-readiness generate-cbom --input cbom.csv --output cbom.json
    pqc-readiness assess --input cbom.csv --discovery discovery.json --output assessment.json
    pqc-readiness report --input assessment.json --format csv --output assessment.csv
    pqc-readiness report --input assessment.json --format text --output assessment.txt

A CBOM is **user-supplied** or drafted by `discover`; neither is independently validated. The assessment is a transparent prioritization heuristic, not a quantitative probability of compromise. Asset identifiers, ownership and report content can be sensitive: keep the files within approved storage. Do not commit operational inventories, credentials, private keys or actual customer information to this public repository.

## Workstream 2 — Transport verification

A single explicitly authorized endpoint is tested per invocation. Do not use it against systems you are not authorized to test. No account login or application payload is performed.

    pqc-readiness verify-tls example.com --authorized --mode default --output tls-default.json
    pqc-readiness verify-tls example.com --authorized --mode hybrid --output tls-hybrid.json
    pqc-readiness verify-tls example.com --authorized --mode classical --output tls-control.json
    pqc-readiness verify-ssh example.com --authorized --known-hosts verified-known-hosts --mode hybrid --output ssh.json

Replace example.com with an approved endpoint. TLS 1.3 verifies the certificate chain and DNS/IP identity; an optional trusted CA file is for labs or approved private PKI. SSH requires an independently verified known_hosts file (including bracketed host:port entries for nonstandard ports); never trust a key obtained solely from an unverified scan. No host-key trust is automatically created. SSH explicitly disables user credential mechanisms and establishes no remote session. Timeout is bounded; output contains status, group, verification details, timestamp and a diagnostic reason rather than raw connection logs.

Interpret results:
- HYBRID_VERIFIED: a recognized hybrid key-exchange group was observed with verified peer identity.
- CLASSICAL_VERIFIED: a recognized classical group was observed with verified peer identity.
- UNKNOWN_GROUP_VERIFIED: handshake evidence exists but the algorithm is outside the tool's classification list.
- NOT_VERIFIED: insufficient evidence, including reachability, local support, authentication or negotiation failure; not proof of compromise or lack of PQC support.

A hybrid key exchange does not establish PQC signatures, end-to-end protection across all intermediaries, FIPS module validation, CNSA 2.0 compliance, or security of previously recorded traffic. Results are point-in-time observations. Compare default, hybrid-only and classical control; do not infer server capability solely from client support or from a failed handshake.

## Workstream 3 — Integrity

    pqc-readiness verify-integrity --manifest docs/nsa/SHA256SUMS.txt --root docs/nsa

Checks against a supplied SHA-256 manifest establish content consistency, not authenticity of the publisher. Obtain the manifest from a trusted channel. The CLI refuses absolute paths, traversal and files resolved outside the chosen root.

## Reporting and exit codes

Every command returns structured JSON unless report requests text or CSV. Output files are create-only: choose another filename for a later observation. Exit 0 means the operation completed (including a verified classical/unknown negotiation), 1 means invalid input or tool error, 2 means no verified handshake or checksum mismatch/missing file. Do not interpret exit 0 as a post-quantum certification.

## Implementation resources
A fictional dataset in `examples/synthetic-cbom.csv` is provided for practice; it contains no real asset data.

- `templates/individual-checklist.md`
- `templates/enterprise-checklist.md`
- `templates/cbom.csv` and `templates/CBOM-INSTRUCTIONS.md`
- `templates/vendor-readiness.csv`
- `templates/risk-register.csv`
- `templates/migration-tracker.csv`
- `templates/roadmap.md`

The white paper and official government PDF copies remain separate from original toolkit software. No new distribution license is asserted for any material; consult the respective rights and sources. Report security issues through the repository SECURITY.md. First release is experimental; test in an isolated lab before relying on results.
