"""Retrieve a successful main-branch acceptance artifact; never build or publish."""
import hashlib
import json
import re
import subprocess
import sys
from io import BytesIO
from pathlib import Path
from zipfile import BadZipFile, ZipFile

REPO = "sophlaugh/immediate-strategic-security-update"
MAX_ARTIFACT_BYTES = 30 * 1024 * 1024
WORKFLOW = ".github/workflows/release-acceptance-matrix.yml"
JOBS = {"build", "Non-root Docker distribution acceptance"} | {
    f"{os} / Python 3.{minor}"
    for os in ("ubuntu-26.04", "windows-latest")
    for minor in range(10, 15)
} | {f"{os} / Python 3.10 to 3.14" for os in ("macos-15-intel", "macos-latest")}

# Releases accepted before the Mac tests were combined used one job for each Python version.
EARLIER_JOBS = {j for j in JOBS if not j.startswith("macos")} | {
    f"{os} / Python 3.{minor}" for os in ("macos-15-intel", "macos-latest") for minor in range(10, 15)}

def require(ok, message):
    if not ok:
        raise ValueError(message)

def api(path):
    return subprocess.check_output(["gh", "api", f"repos/{REPO}/{path}"])

def sha(data):
    return hashlib.sha256(data).hexdigest()

def prepare(run_id, revision, version, out):
    require(re.fullmatch(r"[0-9]+", run_id), "invalid acceptance run ID")
    require(re.fullmatch(r"[0-9a-f]{40}", revision), "invalid source revision")
    require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version), "invalid release version")
    run = json.loads(api(f"actions/runs/{run_id}"))
    require(run["path"] == WORKFLOW and run["head_branch"] == "main"
            and run["head_sha"] == revision and run["event"] == "push"
            and run["status"] == "completed" and run["conclusion"] == "success",
            "not a successful acceptance run for this exact main commit")
    jobs = json.loads(api(f"actions/runs/{run_id}/attempts/{run['run_attempt']}/jobs?per_page=100"))
    names = {j["name"] for j in jobs["jobs"]}
    require(names in (JOBS, EARLIER_JOBS) and jobs["total_count"] == len(jobs["jobs"]) == len(names)
            and all(j["conclusion"] == "success" for j in jobs["jobs"]),
            "acceptance matrix incomplete or failed")
    listing = json.loads(api(f"actions/runs/{run_id}/artifacts?per_page=100"))
    matches = [a for a in listing["artifacts"] if a["name"] == "candidate-distribution" and not a["expired"]]
    require(len(matches) == 1, "candidate artifact absent, ambiguous or expired")
    artifact = matches[0]
    require(artifact["size_in_bytes"] <= MAX_ARTIFACT_BYTES, "artifact too large")
    data = api(f"actions/artifacts/{artifact['id']}/zip")
    require(len(data) <= MAX_ARTIFACT_BYTES, "downloaded artifact too large")
    require(artifact["digest"] == "sha256:" + sha(data), "outer artifact digest mismatch")
    names = {f"pqc_readiness-{version}-py3-none-any.whl",
             f"Post-Quantum-Security-Transition-Toolkit-v{version}.zip",
             "Post-Quantum-Security-Transition-White-Paper-Laughing.pdf", "SHA256SUMS.txt"}
    with ZipFile(BytesIO(data)) as z:
        expected = names | {"artifact-pins.json", "build-info.json"}
        require(len(z.infolist()) == len(expected) and set(z.namelist()) == expected
                and sum(i.file_size for i in z.infolist()) <= MAX_ARTIFACT_BYTES,
                "invalid candidate archive entries")
        files = {n: z.read(n) for n in expected}
    require(json.loads(files["build-info.json"]) == {"version": version, "source_revision": revision},
            "candidate source metadata mismatch")
    pins = json.loads(files["artifact-pins.json"])
    require(pins == {n: sha(files[n]) for n in names}, "candidate digest mismatch")
    lines = files["SHA256SUMS.txt"].decode("ascii").splitlines()
    require(len(lines) == 3 and set(lines) == {f"{pins[n]}  {n}" for n in names - {"SHA256SUMS.txt"}},
            "candidate manifest mismatch")
    out.mkdir(parents=True, exist_ok=False)
    for n, data in files.items():
        (out / n).write_bytes(data)
    print(f"Verified acceptance run {run_id}, all jobs, source {revision}, artifact {artifact['id']}")

if __name__ == "__main__":
    try:
        prepare(sys.argv[1], sys.argv[2], sys.argv[3], Path(sys.argv[4]))
    except (BadZipFile, ValueError, OSError, KeyError, IndexError, subprocess.CalledProcessError) as exc:
        raise SystemExit(f"Release gate failed: {exc}")
