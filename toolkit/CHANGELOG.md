# Changelog

## 0.1.2 — LibreSSL inventory correction
- Fix PQC-QA-001: Apple's LibreSSL can return exit zero while reporting an unsupported group-list command on stderr. Return an unavailable capability instead of false TLS groups.
- Preserve valid OpenSSL group lists and cover malformed output, CRLF, timeouts and missing executables in regression tests.
- Build a single candidate wheel and ZIP; independently test those exact bytes across the operating-system/Python matrix, with a non-root container and retained evidence.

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
