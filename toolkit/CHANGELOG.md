# Changelog
## 0.1.1 — Release acceptance corrections
- Preserve the full OpenSSL TLS group inventory by parsing colon-delimited groups individually.
- Handle malformed and oversized CSV input with a controlled error rather than a traceback.
- Add clean-wheel, published-download and cross-platform acceptance checks, including isolated TLS and SSH integration where available.

## 0.1.0 — Initial research toolkit
- Read-only local client capability inventory and single-endpoint verified TLS 1.3/SSH diagnostics.
- Explicit CBOM CSV validation, transparent heuristic prioritization, structured reports and checksum verification.
- Implementation templates for individual, enterprise, vendor, risk and migration workstreams.
- Runtime uses Python standard library; external OpenSSL/OpenSSH clients are separately maintained.
- Experimental; no claim of deployed quantum-safe authentication, risk quantification, regulatory compliance or production certification.
