"""Regression tests for promotion of an accepted main-branch distribution."""
import hashlib
from io import BytesIO
import json
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile


prepare = runpy.run_path(str(Path(__file__).resolve().parents[1] / "scripts/prepare_release.py"))["prepare"]


class PrepareReleaseTests(unittest.TestCase):
    def setUp(self):
        self.version = "0.1.2"
        self.revision = "a" * 40
        self.run = {
            "path": prepare.__globals__["WORKFLOW"],
            "head_branch": "main",
            "head_sha": self.revision,
            "event": "push",
            "status": "completed",
            "conclusion": "success",
            "run_attempt": 2,
        }
        self.jobs = [
            {"name": name, "conclusion": "success"}
            for name in prepare.__globals__["JOBS"]
        ]
        self.files = {
            "pqc_readiness-0.1.2-py3-none-any.whl": b"wheel",
            "Post-Quantum-Security-Transition-Toolkit-v0.1.2.zip": b"source",
            "Post-Quantum-Security-Transition-White-Paper-Laughing.pdf": b"pdf",
        }
        pins = {name: hashlib.sha256(data).hexdigest() for name, data in self.files.items()}
        manifest = "".join(f"{digest}  {name}\n" for name, digest in sorted(pins.items())).encode()
        self.files["SHA256SUMS.txt"] = manifest
        pins["SHA256SUMS.txt"] = hashlib.sha256(manifest).hexdigest()
        self.files["artifact-pins.json"] = json.dumps(pins).encode()
        self.files["build-info.json"] = json.dumps({
            "version": self.version, "source_revision": self.revision,
        }).encode()

    def promote(self, out, digest_override=None):
        archive = BytesIO()
        with ZipFile(archive, "w") as zipped:
            for name, data in self.files.items():
                zipped.writestr(name, data)
        data = archive.getvalue()
        artifact = {
            "id": 99, "name": "candidate-distribution", "expired": False,
            "size_in_bytes": len(data),
            "digest": digest_override or "sha256:" + hashlib.sha256(data).hexdigest(),
        }
        responses = {
            "actions/runs/42": self.run,
            "actions/runs/42/attempts/2/jobs?per_page=100": {
                "total_count": len(self.jobs), "jobs": self.jobs,
            },
            "actions/runs/42/artifacts?per_page=100": {"artifacts": [artifact]},
        }

        def api(path):
            if path == "actions/artifacts/99/zip":
                return data
            return json.dumps(responses[path]).encode()

        with patch.dict(prepare.__globals__, api=api):
            prepare("42", self.revision, self.version, out)

    def assert_rejected(self, message, **kwargs):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "accepted"
            with self.assertRaisesRegex(ValueError, message):
                self.promote(out, **kwargs)
            self.assertFalse(out.exists())

    def test_promotes_exact_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "accepted"
            self.promote(out)
            self.assertEqual({p.name: p.read_bytes() for p in out.iterdir()}, self.files)

    def test_rejects_pr_run(self):
        self.run["event"] = "pull_request"
        self.assert_rejected("exact main commit")

    def test_rejects_skipped_job(self):
        self.jobs[0]["conclusion"] = "skipped"
        self.assert_rejected("matrix incomplete")

    def test_rejects_wrong_outer_digest(self):
        self.assert_rejected("outer artifact digest", digest_override="sha256:" + "0" * 64)

    def test_rejects_wrong_source_metadata(self):
        self.files["build-info.json"] = b'{"source_revision":"different"}'
        self.assert_rejected("source metadata mismatch")

    def test_rejects_changed_wheel(self):
        self.files["pqc_readiness-0.1.2-py3-none-any.whl"] = b"changed"
        self.assert_rejected("candidate digest mismatch")

    def test_accepts_the_earlier_job_layout_but_not_a_mixture(self):
        earlier = prepare.__globals__["EARLIER_JOBS"]
        self.assertEqual((len(prepare.__globals__["JOBS"]), len(earlier)), (14, 22))
        self.jobs = [{"name": name, "conclusion": "success"} for name in earlier]
        with tempfile.TemporaryDirectory() as tmp:
            self.promote(Path(tmp) / "accepted")
        self.jobs[0] = {"name": "macos-latest / Python 3.10 to 3.14", "conclusion": "success"}
        self.assert_rejected("matrix incomplete")

    def test_workflow_uses_the_job_names_that_promotion_requires(self):
        source = Path(__file__).resolve().parents[1] / ".github/workflows/release-acceptance-matrix.yml"
        if not source.is_file():
            self.skipTest("the release archive does not include workflows")
        workflow = source.read_text(encoding="utf-8")
        self.assertIn("name: ${{ matrix.os.label }} / Python 3.10 to 3.14", workflow)
        self.assertIn("for version in 3.10 3.11 3.12 3.13 3.14; do", workflow)
