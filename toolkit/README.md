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

The container distribution is built by the GitHub Packages workflow and uses a non-root user. Package visibility is managed separately through GitHub's package settings. Registry publication is currently blocked by authorization; the Python release is available now. Once the container package is public, the image can be pulled anonymously:

    docker pull ghcr.io/sophlaugh/pqc-readiness:0.1.1
    docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges ghcr.io/sophlaugh/pqc-readiness:0.1.1 --version
    docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges ghcr.io/sophlaugh/pqc-readiness:0.1.1 inventory

For offline assessment, use the bundled fictional input or mount your specific inventory file read-only. Do not mount your home directory, credentials, Docker socket or privileged resources. Only enable container networking for an explicitly authorized transport probe. Review and update the base image and installed client packages as part of your maintenance process; the image is a research preview, not a certified security product. Version 0.1.1 initially targets Linux amd64 containers; the Python wheel remains platform-independent.

## Start here — find, assess, brief

Three commands take you from a folder to a page a decision maker can read. They run offline and change nothing.

    pqc-readiness discover --root /path/to/approved/folder --authorized --cbom cbom.csv --output discovery.json
    pqc-readiness assess --input cbom.csv --output assessment.json
    pqc-readiness brief --input assessment.json --title "Our readiness brief" --output brief.html

Practice on the fictional [sample site](examples/sample-site/) first. This is the [brief it produces](examples/sample-brief.html):

![Sample brief: 15 places cryptography was recorded, 11 of them quantum-vulnerable, with a comparison to CNSA](examples/sample-brief.png)

`discover` supports the first action in the National Security Agency's December 2026 advisory: inventory where cryptography is currently used. It looks for:

| Evidence | What is recorded | Confidence |
| --- | --- | --- |
| X.509 certificates (PEM and DER) | Key algorithm and size, issuer's signature type, expiry | Confirmed |
| SSH public keys, `sshd_config`, `ssh_config` | Key type and size, key exchange and host key algorithms listed | Confirmed |
| nginx, Apache and OpenSSL settings | Key exchange groups listed, outdated protocols enabled | Confirmed |
| Private key files and keystores | That the file exists. Key material is never reported and keystores are not opened | Confirmed |
| Source code in common languages | Lines that appear to use RSA, elliptic curves, Diffie-Hellman, ML-KEM or ML-DSA | Candidate |

"Confirmed" means the file says so, not that the setting is live. A candidate is a text match that a person needs to read. The result lists what was skipped and what the command does not cover, including live connections, compiled programs, IPsec, cloud key services and software dependencies. An empty result does not mean a system is quantum-safe.

`assess` compares each algorithm name with the CNSA 2.0 and CNSA 1.0 tables in that advisory. This is a lookup, not a compliance decision. Use `--owner`, `--sensitivity`, `--exposure` and `--confidentiality-years` with `discover` to record context for the whole folder, or edit the CSV row by row. Results describe where protections are weakest, so store them accordingly.

## Workstream 1 — Inventory and evidence

1. Copy the CSV in `templates/cbom.csv` to a working directory; enter one row per cryptographic dependency/use, with non-secret asset IDs and clear ownership. See `templates/CBOM-INSTRUCTIONS.md`.
2. Populate documented algorithms, purpose, sensitivity, exposure, retention and evidence references. Record unknown values as unknown/blank, not fabricated values.
3. Run:

    pqc-readiness generate-cbom --input cbom.csv --output cbom.json
    pqc-readiness assess --input cbom.csv --output assessment.json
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
