# Security verification and maintenance

**Scope:** public information repository, not a production encryption service. The December 7, 2026 review distinguishes verified local artifacts, local cryptographic capability, and actual negotiated protection on a specific endpoint. None substitutes for the others.

## Run the checks

```bash
python3 scripts/verify_resources.py
(cd docs/nsa && sha256sum -c SHA256SUMS.txt)
python3 scripts/verify_crypto.py
```

The first test runs offline with Python 3.10+; it verifies the public PDFs, stored artwork, local links, checksums and absence of the unpublished white paper in the current tree. The GitHub Actions workflow uses read-only contents permissions and a commit-pinned checkout action, with persisted credentials disabled. The cryptographic tests require a compatible OpenSSL 3.5+ installation and use temporary synthetic keys, local loopback TLS and synthetic test data. They do not install packages, change host policies or contact real systems.

## What the results establish

- ML-KEM encapsulation and decapsulation agree on a shared secret; a modified correctly sized ciphertext produces a different secret via implicit rejection.
- ML-DSA signs and verifies synthetic data; altered data must fail verification.
- A controlled TLS 1.3 connection can negotiate X25519MLKEM768, with certificate and hostname verification enabled. A wrong hostname must fail.
- A local SSH capability listing does not establish actual negotiation against GitHub or any other server.
- The TLS example uses RSA certificate authentication, and ML-KEM-768 for hybrid key exchange. It does not establish post-quantum authentication, FIPS module validation or CNSA 2.0 compliance.
- The resource hashes prove consistency with the recorded supplied PDFs, not publisher authenticity. The source URLs are available in [sources.json](nsa/sources.json).

## Account and production checks requiring owner access

Review GitHub account security settings: passkeys or phishing-resistant 2FA, backup recovery, authorized sessions, SSH and deploy keys, OAuth apps and personal access tokens. Verify each repository's branch rules, default workflow permissions, secret scanning and push protection where available. Check both current files and history for exposed credentials; revoke exposed credentials before considering history cleanup.

For each production application, inventory actual cryptographic dependencies and their owners, protect long-retention flows, test interoperable PQC transport and certificate/signature migration separately, and verify backup restoration. Do not disable certificate verification, change live authentication policies or rotate production keys without a verified recovery path and approved change control.

## Maintenance cadence

- **On every change:** verify local assets and checksums; review workflow changes and source provenance.
- **Weekly:** review official NSA, NIST and vendor advisories and validate external source links.
- **Monthly:** review account access, software updates, credentials, vendor readiness and backup recovery.
- **Quarterly:** retest supported cryptographic protocols, migration exceptions, key lifecycle and rollback.
- **On credible disclosure:** triage affected dependencies and apply verified mitigations in a controlled environment.

Consult the [official NSA resource hub](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cryptography-Resource-Hub/) and [NIST PQC project](https://csrc.nist.gov/projects/post-quantum-cryptography).
