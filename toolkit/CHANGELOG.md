# Changelog

## 0.3.0rc1 — release candidate, not published
- `register`: a migration register that keeps what people typed and never drops a row.
- `progress`: checks the register against the newest assessment, including work marked accepted that is still found. An acceptance is confirmed only by evidence of an acceptable replacement, never by the original algorithm being gone.
- `register` reopens an accepted action when later evidence contradicts it, and keeps the original acceptance unchanged. Evidence gathered before the acceptance does not count for or against it.
- A replacement must do the same job as the original. `no-action` is refused for anything that still needs migration.
- Policy register revision 4. HSS, XMSSMT, HashML-DSA, composite signatures and pre-standard Kyber and Dilithium names are marked outside CNSA 2.0, following the FAQ. SHA-384 and SHA-512 are listed for hashing only. EdDSA, pairing-based algorithms and unrecognized spellings of RSA and elliptic-curve names now count as quantum-vulnerable. A listed algorithm gets no credit when its purpose is not recorded. The key exchange NSA approves for IKEv2 can be recorded.
- `observed` keeps the same record when a service is checked again, so the register can show what replaced the original. `compare` also reports changes of purpose, description and context.
- `export-cyclonedx` marks every quantum-vulnerable algorithm with quantum security level 0.
- `discover` reads more dependency files (Yarn, Gradle, Pipfile, Poetry) and no longer stalls on files full of blank lines.
- `compare`: what was added, changed or no longer found between two assessments, with cautions when they are not comparable.
- `observed`: adds verified, default-mode TLS and SSH checks to an inventory.
- `export-cyclonedx`: a CycloneDX 1.6 cryptography bill of materials.
- `discover` lists libraries that provide cryptography from seven kinds of dependency file.
- `brief --progress` adds migration progress.

## 0.2.0rc1 — release candidate, not published
**New commands**
- `discover`: a read-only, offline search of one authorized folder. It writes an inventory CSV and a record of what was and was not examined.
- `brief`: a one-page summary with a register behind it, in technical, management and external editions.

**Evidence**
- Evidence states (unknown, candidate, documented, observed, validated) follow each record into every report. Candidates are counted separately.
- Coverage follows the assessment. Truncation, unreadable or oversized files, deleted records and missing discovery records all produce an INCOMPLETE ASSESSMENT notice.
- Assessments keep migration status, sensitivity, exposure and confidentiality, and explain each priority.
- The register lists every record in priority order, so a high priority cannot drop out.
- Several entries in one file stay separate in the discovery record.

**Policy**
- CNSA definitions moved to a versioned register that names the source document and table for each result.
- RSA, Diffie-Hellman and P-384 count as CNSA 1.0 interim only for the purposes Table II lists. A purpose that is not recorded, or not permitted, no longer receives interim status, and stays counted as quantum-vulnerable.
- Added SHA3-384 and SHA3-512 as restricted uses, purpose checks, and a separate result when a key size is not recorded.

**Safety and provenance**
- Outputs name the exact toolkit version, a record ID, the policy version and the inventory digest.
- The discovery CSV has the same spreadsheet formula protection as other exports.
- Each stage accepts the largest file the previous stage can write.

**Compatibility**
- Inventories with the 0.1.x header still work. Assessment files use schema version 2: `evidence_state` now holds the states above instead of `reported` or `missing`. Some classifications and scores differ because more algorithms are recognized.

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
