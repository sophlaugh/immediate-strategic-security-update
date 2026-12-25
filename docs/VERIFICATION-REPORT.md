# Technical verification record: PQC Readiness Toolkit 0.3.0rc1

[Independent review guide](INDEPENDENT-REVIEW.md) · [Policy register](../src/pqc_readiness/policy/cnsa.json) · [Verification code](../tests/test_verification.py)

| | |
| --- | --- |
| **Prepared for** | Dr. Sophy M. Laughing, Chief Executive Officer, Cobeal · [ORCID 0000-0002-9068-0497](https://orcid.org/0000-0002-9068-0497) |
| **Date** | December 25, 2026 |
| **Commit examined** | `89346c47f56881ce81e840f4f3641286e0f7da7c` |
| **Policy register** | `cnsa-2026-12-r4` |
| **Method** | AI-assisted technical verification, performed during development |
| **Independence** | **None.** The same development process wrote the software, the corrections and this record. |

This record covers the technical work an outside reviewer would do first. It does not replace that reviewer. The [sign-off section](#independent-reviewer-sign-off) is blank for a qualified person who had no part in the work.

## Result

Sixteen defects were found and corrected. No known defect is open at the commit above. Eight limits remain, and they are listed below.

**Recommendation:** suitable for independent review. Not yet recommended for final release, because no independent reviewer has approved the policy register or the 13 reference answers.

## Sources

The rules were read from the copies in [`docs/nsa`](nsa/). Their checksums match `SHA256SUMS.txt`. The copies were not compared again with the agency's website.

| Source | Used for | SHA-256 begins |
| --- | --- | --- |
| Immediate Actions to Push Toward Post-Quantum, PP-26-4956, version 1.0, December 2026 | Actions 1 and 2, Table I, Table II | `5a77407358a0a585` |
| CNSA 2.0 and Quantum Computing FAQ, version 2.2, October 2026 | Hash-based signatures, SHA-3, excluded algorithms, hybrids, dates | `bc430341c4ae2ca9` |

## How it was checked

A second model of the rules was written from the NSA tables without reading the policy register. The toolkit's decisions were then compared with it across every combination in each range.

| Check | Range covered | Result |
| --- | --- | --- |
| Named algorithms | Every name in the model, in 6 purposes and several spellings | Agree |
| Key sizes | Every RSA, Diffie-Hellman and DSA size from 1 to 16,384 bits, in 6 purposes: 294,912 decisions | Agree |
| Priority scoring | 16 representative algorithms with every purpose, sensitivity, exposure and evidence state, and 7 confidentiality periods. A worse situation never lowers the priority | Agree |
| Migration acceptance | 665,784 states of an accepted action | Agree; 64 states are confirmed |
| Report totals and redaction | 150 random inventories, 4,595 records, three report editions | No record lost, no asset detail in the external edition |
| CycloneDX export | 540 components, checked with the official CycloneDX 1.6 schema | Valid |
| Hostile files | 2 MiB files built to slow the search down, 31 patterns across 18 file types, and 17 patterns across 12 dependency files | Slowest took about 3 seconds |
| Strength of the tests | 120 deliberate faults placed in the rules, scoring, tracker, export and search | 118 caught. The other two have no effect, because a second safeguard covers each |
| Automated tests | 102 tests on Linux with Python 3.13 | 101 pass, 1 skipped because it needs OpenSSL 3.5 |

These are exhaustive within the ranges stated. They are not a mathematical proof for every possible input. The second model was written by the same process as the software, so a shared misreading of the NSA text would not be detected. That is the main reason an independent reading is still needed.

## Defects found and corrected

| ID | Severity | What was wrong | Correction |
| --- | --- | --- | --- |
| V-01 | High | The tracker treated the original algorithm disappearing as proof of a fix | Acceptance needs evidence of an acceptable replacement |
| V-02 | High | A key exchange replaced by an encryption algorithm, or a signature by a key exchange, was confirmed | The replacement must do the same job as the original |
| V-03 | High | XMSS-MT and LMS-HSS were shown as allowed for firmware signing. The FAQ says they are not allowed | Marked outside CNSA 2.0 |
| V-04 | High | EdDSA, pairing-based algorithms and names such as `ECDSA-P384` were not counted as quantum-vulnerable | Counted as quantum-vulnerable |
| V-05 | Medium | SHA-384 and SHA-512 were accepted for signatures. Table I lists them for hashing | Limited to hashing |
| V-06 | Medium | An assessment older than the acceptance could reopen it | Older evidence neither supports nor contradicts an acceptance |
| V-07 | Medium | `no-action` with a note closed a critical, quantum-vulnerable record without a warning | Reported. An exception with an approver and end date is required |
| V-08 | Low | Unidentified replacements, and TLS 1.3, were reported as contradictions | Reported as unconfirmed |
| V-09 | Low | HashML-DSA, FN-DSA and pre-standard Kyber and Dilithium names gave "not enough information" | Marked outside CNSA 2.0, with the FAQ question cited |
| V-10 | High | A live check received a new record ID when the algorithm changed, so the tracker could never confirm a replacement from the toolkit's own observations | One record for each service and use |
| V-11 | High | The CycloneDX export left the quantum security level off many vulnerable algorithms, so another tool could miss them | Level 0 now follows the same decision as the assessment |
| V-12 | Medium | A file full of blank lines or broken comments could stall a search | Rewritten and tested with hostile files |
| V-13 | Medium | A listed algorithm with no recorded purpose was still labelled as listed | No credit until the purpose is recorded |
| V-14 | Medium | A composite signature seen on a live service was recorded as plain ML-DSA | Recorded as a composite, outside CNSA 2.0 |
| V-15 | Low | The comparison did not report a change of purpose, description, sensitivity, exposure or confidentiality period | Reported |
| V-16 | Low | Dependencies in Yarn, Gradle, Pipfile, Poetry and nested npm lock files were missed | Added |

V-03, V-04, V-05, V-09, V-12 and V-13 also affected version 0.2.0rc1, the source on the main branch before pull request 10. None of this code is in the published version 0.1.2.

## Requirements traceability

| Requirement | Source | Checked by |
| --- | --- | --- |
| AES-256, ML-KEM-1024, ML-DSA-87, SHA-384 and SHA-512, each for its listed function | Table I | `test_every_name_in_every_use` |
| LMS and XMSS for firmware and software signing only | Table I; FAQ, hash-based signatures | `test_every_name_in_every_use` |
| HSS and XMSSMT not allowed | FAQ, HSS and XMSSMT | `test_post_quantum_names_the_sources_reject` |
| SHA3-384 and SHA3-512 for internal hardware functions only | Table I; FAQ, SHA-3 | `test_every_name_in_every_use` |
| SLH-DSA, FN-DSA, HashML-DSA and pre-standard names not accepted | FAQ | `test_post_quantum_names_the_sources_reject` |
| ECDH and ECDSA on P-384 only | Table II; Action 1 | `test_every_name_in_every_use` |
| RSA of at least 3072 bits for key establishment and signatures | Table II | `test_every_size_in_every_use` |
| Diffie-Hellman of at least 3072 bits for key establishment only | Table II | `test_every_size_in_every_use` |
| EdDSA, DSA, other curves and pairing-based algorithms flagged | Action 1 | `test_every_name_in_every_use` |
| Hybrids accepted only where NSA has identified them | FAQ, hybrids | `test_every_name_in_every_use`, `test_exact_results_that_the_four_facts_do_not_separate` |
| Replacement with another unresolved dependency | Owner requirement | `test_replacement_with_another_unresolved_dependency` |
| Missing replacement evidence | Owner requirement | `test_missing_replacement_evidence` |
| Incorrect or missing purpose | Owner requirement | `test_incorrect_or_missing_purpose`, `test_replacement_must_do_the_same_job` |
| Incomplete assessment coverage | Owner requirement | `test_incomplete_coverage` |
| Unverified replacement claims | Owner requirement | `test_unverified_replacement_claims` |
| Regression reopens the action and keeps the original acceptance | Owner requirement | `test_regression_reopens_the_action_and_keeps_the_acceptance` |
| Exported data agrees with the assessment | Interoperability | `test_quantum_level_agrees_with_the_policy` |
| A damaged or hostile file cannot stall a search | Reliability | `test_a_hostile_file_cannot_stall_the_search` |
| Every acceptance state has the expected outcome | All of the above | `test_every_state` |

## The 13 reference answers

Each answer was worked again from the sources and the published scoring rule. All 13 match the file. The policy result comes from the NSA documents except where noted. **The score is the toolkit's own judgment, not an NSA requirement.**

Points are algorithm + sensitivity + exposure + confidentiality. Nine or more is critical, seven high, four medium.

| Record | Algorithm and use | Policy result and reason | Points | Priority |
| --- | --- | --- | --- | --- |
| REF-01 | RSA-2048, key establishment | Outside CNSA 1.0: below the 3072-bit minimum in Table II | 4+3+2+2 = 11 | Critical |
| REF-02 | ECDSA, signature | Vulnerable, curve not recorded: Table II accepts only P-384 | 4+1+1+0 = 6 | Medium |
| REF-03 | LMS, signature | Restricted: Table I allows firmware and software signing | 1+3+0+0 = 4 | Medium |
| REF-04 | SHA3-384, hash | Restricted: Table I allows internal hardware functions | 1+2+0+0 = 3 | Low |
| REF-05 | AES-256, encryption | Listed in Table I | 1+2+1+2 = 6 | Medium |
| REF-06 | TLS 1.2 | Action 2 asks for TLS 1.3 where possible | 3+1+2+0 = 6 | Medium |
| REF-07 | ML-KEM-1024, key establishment | Listed in Table I | 1+2+2+2 = 7 | High |
| REF-08 | ML-KEM-1024, signature | Wrong purpose: Table I lists it for key establishment | 3+0+0+0 = 3 | Low |
| REF-09 | X25519MLKEM768, key establishment | Outside CNSA 2.0: Table I requires ML-KEM-1024 | 1+0+0+0 = 1 | High, raised because no evidence is recorded |
| REF-10 | 3DES, encryption | Outdated. Toolkit judgment, not an NSA provision | 4+1+1+1 = 7 | High |
| REF-11 | P-384, signature | Interim under CNSA 1.0: Table II, ECDSA | 4+2+1+0 = 7 | High |
| REF-12 | Not recorded | Cannot be judged. Unknown context is scored cautiously | 3+2+2+2 = 9 | Critical |
| REF-13 | SHA-256, hash | Not in Table I | 1+0+0+0 = 1 | Low |

## Limits

1. **Listed is not the same as compliant.** The toolkit does not check product validation under CAVP, CMVP or NIAP.
2. **"Validated" evidence is a person's statement.** The toolkit records it and cannot confirm it.
3. **Complete coverage** means complete within the folder that was searched. It says nothing about other systems.
4. **One observation is one connection.** Seeing a replacement in use does not show that the old algorithm was switched off. Check the configuration too.
5. **Scoring is a judgment.** A listed algorithm in a sensitive, exposed system can score high, as in REF-07, and unknown sensitivity is scored as high, not critical. The aim is to rank attention, not to grade compliance.
6. **AES modes** are not judged. Table I sets only the key size.
7. **Approved uses of LMS, XMSS and SHA-3** depend on context that the toolkit cannot see. A person must confirm it.
8. **Dependency files** are read by pattern, not by running a package manager. A library can be missed.

## Policy questions settled from the sources

| Question | Decision | Basis |
| --- | --- | --- |
| Is P-521 acceptable as an interim curve? | No | Action 1 does not flag it, but Table II lists only P-384, and the FAQ names only P-384 among curves for compliant devices |
| Is RSA-2048 ever acceptable? | It stays flagged | Note 3 allows it for legacy support in certain instances. The register says so and asks for an exception |
| How should the approved IKEv2 method be recorded? | `IKEv2 P-384+ML-KEM-1024` | The FAQ approves this combination for IKEv2. It is marked for review against NSA's profile |
| Does a listed algorithm with no purpose count as listed? | No | Table I lists each algorithm for a function |

These are readings of the text. An independent reviewer may disagree with them.

## Repeat the work

From the repository, with Python 3.10 or later. The commit is part of [pull request 10](https://github.com/sophlaugh/immediate-strategic-security-update/pull/10/commits), which was combined into one commit on the main branch:

```sh
git fetch origin pull/10/head
git checkout 89346c47f56881ce81e840f4f3641286e0f7da7c
PYTHONPATH=src python3 -m unittest discover -s tests
PQC_VERIFY_FULL=1 PYTHONPATH=src python3 -m unittest discover -s tests -p test_verification.py
```

The random-inventory, export-schema, large-file and deliberate-fault checks were run once by hand and are not part of the automated tests.

## Independent reviewer sign-off

To be completed by a qualified person who had no part in writing the software, the corrections or this record. Work the 13 answers before reading the table above.

| | |
| --- | --- |
| Name, organization and qualifications | |
| Statement of independence and conflicts of interest | |
| Commit and policy register examined | |
| Policy register: approved, approved with exceptions, or rejected | |
| Thirteen reference answers: approved, approved with exceptions, or rejected | |
| Migration acceptance rules: approved, approved with exceptions, or rejected | |
| Findings, exceptions and retest evidence | |
| Release recommendation | |
| Signature and date | |

Dr. Laughing keeps the final decision to accept residual risk and release.
