# Security verification and maintenance

**Scope:** public information repository, not a production encryption service. The December 7, 2026 review distinguishes verified local artifacts, local cryptographic capability, and actual negotiated protection on a specific endpoint. None substitutes for the others.

## Run the checks

```bash
python3 scripts/verify_resources.py
(cd docs/nsa && sha256sum -c SHA256SUMS.txt)
python3 scripts/verify_crypto.py
```

The first test runs offline with Python 3.10+; it verifies the public PDFs, stored artwork, local links, checksums and the approved white paper checksum and exclusion of unpublished drafts in the current tree. The GitHub Actions workflow uses read-only contents permissions and a commit-pinned checkout action, with persisted credentials disabled. The cryptographic tests require a compatible OpenSSL 3.5+ installation and use temporary synthetic keys, local loopback TLS and synthetic test data. They do not install packages, change host policies or contact real systems.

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

## Live GitHub endpoint verification — December 7, 2026

The original local live-test blocker was DNS resolution in the execution environment, not a failed post-quantum negotiation. A credential-free [GitHub Actions live probe](../.github/workflows/live-github-transport.yml) was added to test public endpoints using [the diagnostic script](../scripts/verify_live_github.py). Two GitHub-hosted Ubuntu 26.04 runs confirmed the following; the [second run](https://github.com/sophlaugh/immediate-strategic-security-update/actions/runs/47864382743) includes corrected reporting of the classical fallback.

| Endpoint | Negotiated key exchange | Authentication |
| --- | --- | --- |
| github.com:443 (TLS 1.3) | X25519 (classical) | Verified ECDSA certificate and hostname |
| api.github.com:443 (TLS 1.3) | X25519 (classical) | Verified ECDSA certificate and hostname |
| raw.githubusercontent.com:443 (TLS 1.3) | X25519MLKEM768 (hybrid) | Verified RSA-PSS certificate handshake signature and hostname |
| codeload.github.com:443 (TLS 1.3) | X25519 (classical) | Verified ECDSA certificate and hostname |
| github.com:22 (SSH) | mlkem768x25519-sha256 (hybrid) | Verified pinned GitHub Ed25519 host key |
| ssh.github.com:443 (SSH) | mlkem768x25519-sha256 (hybrid) | Verified pinned GitHub Ed25519 host key |

All successful TLS handshakes used TLS_AES_128_GCM_SHA256. The website, API and codeload endpoints rejected the probe's hybrid-only TLS offer (alert 40) but accepted classical TLS. These are point-in-time, runner-specific observations, not proof about every region, configuration or client. The TLS and SSH authentication signatures remain classical; hybrid key exchange does not constitute fully post-quantum authentication, compliance, or protection for previously recorded sessions. No account credentials were offered by the SSH probe, and no credentials or account security settings were changed. macOS corroboration is a separate runner job.

The probe is repeatable via the Actions workflow's manual dispatch or, with compatible OpenSSL 3.5+ and OpenSSH, `python3 scripts/verify_live_github.py`. The workflow uses read-only contents permissions and a pinned checkout; it does not install software or persist checkout credentials. GitHub controls server-side transport availability. For Git operations, a compatible hybrid SSH client offers a verified key-exchange path, subject to separately authorized owner authentication and policy. Do not disable verification or mistake traditional HTTPS for hybrid PQC.

## macOS live transport corroboration — December 7, 2026

The [macOS job](https://github.com/sophlaugh/immediate-strategic-security-update/actions/runs/47864382743/job/146786643018) completed successfully on macOS 26.7.2 ARM64 with OpenSSL 3.5.9. Its actual logs agree with the [Ubuntu job](https://github.com/sophlaugh/immediate-strategic-security-update/actions/runs/47864382743/job/146786643812) (OpenSSL 3.5.5) for all six endpoints in the preceding table. Both SSH endpoints negotiated `mlkem768x25519-sha256` with pinned host-key verification and no account credentials offered. Raw content HTTPS negotiated `X25519MLKEM768` in both default and forced-hybrid probes, with `rsa_pss_rsae_sha256` authentication. Website, API and codeload HTTPS negotiated classical `X25519` with `ecdsa_secp256r1_sha256` authentication; forced-hybrid probes failed with TLS alert 40 (handshake failure). All successful TLS probes used `TLS_AES_128_GCM_SHA256` and verified certificate and hostname. No negotiated-group or authentication discrepancies were observed. Hybrid key establishment is distinct from classical authentication; these observations do not establish universal endpoint support or post-quantum authentication. This ARM64 live diagnostic is not an Intel macOS published-wheel acceptance test.
