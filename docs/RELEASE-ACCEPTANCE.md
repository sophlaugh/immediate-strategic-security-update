# Developer guide: distribution acceptance

**Public versions:** [Release downloads](https://github.com/sophlaugh/immediate-strategic-security-update/releases).  
**Current public version:** v0.1.2.  
**Scope:** independent, read-only readiness diagnostics; not a production cryptographic implementation or certification.

## 1. Install the public wheel

Download the wheel and `SHA256SUMS.txt` from the [latest public release](https://github.com/sophlaugh/immediate-strategic-security-update/releases/latest). The commands below use the v0.1.2 filenames; substitute the version you downloaded. Verify the wheel against its published digest before installation. Install in a new virtual environment, with no package index or runtime dependencies.

**macOS / Linux**

```bash
shasum -a 256 pqc_readiness-0.1.2-py3-none-any.whl
python3 -m venv .venv
.venv/bin/python -m pip install --no-index pqc_readiness-0.1.2-py3-none-any.whl
.venv/bin/pqc-readiness --version
.venv/bin/pqc-readiness inventory
```

**Windows PowerShell**

```powershell
Get-FileHash -Algorithm SHA256 pqc_readiness-0.1.2-py3-none-any.whl
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --no-index pqc_readiness-0.1.2-py3-none-any.whl
.\.venv\Scripts\pqc-readiness.exe --version
.\.venv\Scripts\pqc-readiness.exe inventory
```

Python 3.10–3.14 are the acceptance targets. A trusted OpenSSL 3.5+ executable is needed for the hybrid TLS test; OpenSSH is needed for SSH. The toolkit does not install or change these tools. Only probe systems you are authorized to test.

## 2. Known issue in v0.1.1 (PQC-QA-001)

Independent Intel macOS 13.7.8 testing with Python 3.12.10 passed 13 of 14 checks. The native Apple LibreSSL 3.3.6 binary returns zero for an unsupported `list -tls-groups` command, with blank stdout and an error on stderr. v0.1.1 incorrectly treats the diagnostic as TLS groups. A separate MacPorts OpenSSL 3.6.5 inventory returned all 19 groups. Real hybrid and classical TLS, certificate rejection, and SSH pinned-key rejection passed on that machine.

Version 0.1.2 corrects this. If you must use v0.1.1, use a maintained OpenSSL executable for group inventory. Do not infer remote TLS support from the local group's inventory. The correction is a status-reporting change, not a replacement of the operating system encryption stack.

## 3. Independently test published bytes

From a reviewed checkout containing the acceptance script:

```bash
python3 scripts/verify_distribution.py
```

The default is v0.1.1. The verifier downloads the four published files over HTTPS, checks independently pinned digests, checks the archive/PDF against the wheel, and installs the wheel into its own temporary virtual environment. It never imports the repository's source tree as the package under test. A fresh evidence directory is printed; set `PQC_AUDIT_DIR` to a new empty directory if needed.

For real TLS tests on macOS, set `PQC_OPENSSL_BIN` to the exact maintained OpenSSL binary. The Linux SSH fixture may need a provisioned OpenSSH server/runtime directory. On an authorized test machine set `PQC_USE_SUDO=1` only if necessary for the isolated fixture; the script does not alter the system SSH service. Missing capabilities or a failed fixture must not be called a pass. A negative test requires a working positive control first.

## 4. Build and test a candidate

Use Python 3.12+ for the build script (the installed toolkit itself supports Python 3.10+). The source tree must be clean and committed. The build requires the pinned setuptools build dependency and may access the package index; the installed distribution requires no external Python runtime dependencies.

```bash
python scripts/build_release_candidate.py /path/to/empty/candidate-directory
PQC_ARTIFACT_MODE=candidate \
PQC_RELEASE_VERSION=0.1.2 \
PQC_ARTIFACT_DIR=/path/to/candidate-directory \
PQC_PIN_FILE=/path/to/candidate-directory/artifact-pins.json \
python scripts/verify_distribution.py
```

The build script creates a wheel, a committed-source ZIP, the approved PDF, a checksum manifest, an artifact pin map and source revision metadata. The candidate pin map protects against accidental transfer mismatch; it is not an independent signature of the build. No registry or GitHub release is published by either script.

## 5. Test matrix and acceptance criteria

The [distribution acceptance workflow](../.github/workflows/release-acceptance-matrix.yml) builds once and tests the same downloaded CI artifacts in 20 combinations: Python 3.10–3.14 on Intel macOS, ARM macOS, Linux x86_64 and Windows x64, plus an isolated non-root Docker build from the tested ZIP. The Linux runner is pinned to Ubuntu 26.04; the Intel macOS runner is macos-15-intel. Published mode downloads the public release bytes. v0.1.1 uses historical pins; newer versions use the accepted main-run artifact pins while those artifacts are retained. Each Mac tests all five Python versions in one job, because GitHub drops jobs that wait too long for a Mac. That job fails if any version fails or is missing.

| Check | Evidence |
|---|---|
| SHA-256, archive integrity, wheel/source/PDF equality | audit-results.json |
| Offline clean installation; package imported from the venv | audit-results.json |
| Native and selected crypto capability | inventory-native.json, inventory-selected.json, raw diagnostic JSON where applicable |
| Shipped tests plus public document and artwork integrity | audit-results.json |
| LF/CRLF, CBOM, JSON, CSV, TXT and overwrite guard | assessment.json, report.csv, report.txt |
| Oversized/malformed CSV; missing files, corruption and traversal | audit-results.json |
| Positive classical/hybrid TLS and negative certificate cases | tls-classical.json, tls-hybrid.json |
| Positive pinned SSH key and mismatched-key rejection | ssh-evidence.json |
| Docker non-root, read-only filesystem, no network, dropped capabilities | container audit-results.json |

The verifier writes a JSON summary and exits 0 for all passes, 1 for a failure, or 2 for an unresolved optional capability. A skipped check, cancelled job or unprovisioned fixture is not evidence of compatibility. The CI artifact retention period is 14 days; retain a separate approved acceptance summary for each public release.

## 6. Contributor workflow

1. Create a topic branch; do not push directly to protected `main`.
2. Run `PYTHONPATH=src python -m unittest discover -s tests -v` (PowerShell: set `$env:PYTHONPATH="src"` first).
3. Run `python scripts/verify_resources.py`.
4. Open a pull request and check the regression and distribution acceptance workflow results.
5. Resolve review conversations and re-test against the latest main branch before merging.
6. Wait for the post-merge main-branch distribution acceptance run (all 22 jobs must succeed).
7. Under Actions, open **Promote accepted PQC toolkit release**, select main, and enter the version and the successful main acceptance run ID. The job verifies the exact source revision, runner matrix and artifact digest, stages the release and verifies draft downloads before publishing. It refuses existing tags and releases. A separate public-download acceptance matrix is dispatched after publication.
8. Inspect the public-download run, and retain the acceptance evidence. If staging fails, retain the logs and check the draft, tag and target commit. A promotion retry refuses an existing draft or tag. Review unpublished state before cleanup. For a published defect, open a security report or issue as appropriate, retain the original assets, and publish a new corrective version through the same acceptance gates.

For independent verification of a newer public release, obtain its independently retained `artifact-pins.json` and `build-info.json` and place them in one directory and run `PQC_RELEASE_VERSION=0.1.2 PQC_ARTIFACT_DIR=/path/to/accepted-metadata PQC_PIN_FILE=/path/to/accepted-metadata/artifact-pins.json python scripts/verify_distribution.py`. Compare the pin map against trusted previously retained evidence; a checksum alone is not publisher authentication.

### v0.1.2 candidate acceptance record

- [Candidate CI run 47898847018](https://github.com/sophlaugh/immediate-strategic-security-update/actions/runs/47898847018): 22 successful jobs, 296 passed test executions, zero failed or unverified.
- Independent Linux download of the same candidate: 14 passed, zero failed or unverified.
- Maintainer-reported physical Intel iMac verification: 15 passed, zero failed or unverified. Full local report not independently reviewed.
- The three results above refer to the PR candidate, not the later merged build or the published downloads.
- [Main-branch acceptance run 49672890306](https://github.com/sophlaugh/immediate-strategic-security-update/actions/runs/49672890306): 22 successful jobs on source `eff7668d`. One ARM macOS job was cancelled on the first attempt because no hosted runner was available; it passed when re-run.
- [Promotion run 50194066007](https://github.com/sophlaugh/immediate-strategic-security-update/actions/runs/50194066007): published the accepted files unchanged.
- [Public-download acceptance run 50194152266](https://github.com/sophlaugh/immediate-strategic-security-update/actions/runs/50194152266): 22 successful jobs on the published v0.1.2 files.

The v0.1.1 public artifacts and checksums must never be silently replaced. Compatibility claims are limited to the tested artifact, platforms, versions and controls; see the individual runs for evidence.
