#!/usr/bin/env python3
"""Build one immutable test distribution from the current reviewed commit; never publish."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
VERSION = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
PDF = "Post-Quantum-Security-Transition-White-Paper-Laughing.pdf"

def main():
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python scripts/build_release_candidate.py OUTPUT_DIRECTORY")
    out = Path(sys.argv[1]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    if any(out.iterdir()):
        raise SystemExit("Candidate output directory must be empty")
    if subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT).strip():
        raise SystemExit("Build requires a clean committed source tree")
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    subprocess.run([sys.executable, "-m", "pip", "wheel", "--no-deps", "--wheel-dir", str(out), str(ROOT)], check=True)
    wheel = out / f"pqc_readiness-{VERSION}-py3-none-any.whl"
    archive = out / f"Post-Quantum-Security-Transition-Toolkit-v{VERSION}.zip"
    subprocess.run(["git", "archive", "--format=zip", f"--prefix=pqc-readiness-{VERSION}/", "-o", str(archive), sha], cwd=ROOT, check=True)
    shutil.copyfile(ROOT / "docs" / PDF, out / PDF)
    pins = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (wheel, archive, out / PDF)}
    manifest = out / "SHA256SUMS.txt"
    manifest.write_bytes("".join(f"{pins[n]}  {n}\n" for n in sorted(pins)).encode("ascii"))
    pins[manifest.name] = hashlib.sha256(manifest.read_bytes()).hexdigest()
    (out / "artifact-pins.json").write_text(json.dumps(pins, indent=2) + "\n", encoding="utf-8")
    (out / "build-info.json").write_text(json.dumps({"version": VERSION, "source_revision": sha}, indent=2) + "\n", encoding="utf-8")
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as stream:
            stream.write(f"version={VERSION}\nrevision={sha}\n")
    print(json.dumps({"version": VERSION, "source_revision": sha, "pins": pins}, indent=2))

if __name__ == "__main__":
    main()
