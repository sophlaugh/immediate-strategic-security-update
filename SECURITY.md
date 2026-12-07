# Security policy

This repository publishes independent educational cybersecurity guidance and mirrored public NSA publications. It does not provide an operational cryptographic service or a certified cryptographic implementation.

## Reporting

Use GitHub's private vulnerability-reporting mechanism if enabled. Report broken public resource links or non-sensitive factual corrections through issues. Do not post credentials, private keys, exploit details, personal information or confidential logs in public issues.

## Integrity and scope

- Official government publications are retained without modification. The local SHA-256 manifest detects accidental or unauthorized changes relative to this repository's recorded copies; it is not an NSA digital signature.
- Only publish authorized materials. The author's unpublished technical paper is excluded from the current public tree.
- Verify third-party sources and cryptographic guidance before production changes. Preserve authenticated backups and approved rollback paths.
- Never disable certificate verification or weaken authentication to achieve apparent PQC compatibility.

See [verification and maintenance procedures](docs/SECURITY-VERIFICATION.md).
