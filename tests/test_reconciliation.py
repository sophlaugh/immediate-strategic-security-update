"""Regression checks for coverage, provenance and report reconciliation."""
import csv
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from pqc_readiness import assessment, brief, discovery
from pqc_readiness.cli import report
from pqc_readiness.common import stamp

SITE = Path(__file__).resolve().parents[1] / "toolkit/examples/sample-site"


class Reconciliation(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root / "discovery.json"
        self.inventory = self.root / "inventory.csv"
        self.result = self.root / "assessment.json"

    def assess(self, scan, rows):
        self.source.write_text(json.dumps(stamp(scan)), encoding="utf-8")
        discovery.write_cbom(rows, self.inventory)
        data = stamp(assessment.assess(self.inventory, self.source))
        self.result.write_text(json.dumps(data), encoding="utf-8")
        return data

    def test_unrelated_empty_discovery(self):
        (self.root / "ordinary.txt").write_text("plain text")
        data = self.assess(discovery.discover(self.root), discovery.discover(SITE)["assets"])
        self.assertEqual(data["coverage"]["status"], "incomplete")

    def test_identity_changed_under_same_id(self):
        scan = discovery.discover(SITE)
        rows = [dict(r) for r in scan["assets"]]
        rows[0]["dependency"] = "Different component"
        data = self.assess(scan, rows)
        self.assertEqual(data["coverage"]["status"], "incomplete")

    def test_context_changes_are_allowed(self):
        scan = discovery.discover(SITE)
        data = self.assess(scan, [dict(r, owner="Maintenance", migration_status="planned")
                                  for r in scan["assets"]])
        self.assertEqual(data["coverage"]["status"], "complete-within-scope")
        self.assertEqual(data["inventory_sha256"], hashlib.sha256(self.inventory.read_bytes()).hexdigest())
        for fmt in ("text", "csv"):
            target = self.root / fmt
            report(self.result, fmt, target)
            rendered = target.read_text(encoding="utf-8")
            for key in (data["record_id"], data["policy"]["policy_id"], data["inventory_sha256"]):
                self.assertIn(key, rendered)

    def test_skipped_lines_and_empty_inventory_remain_visible(self):
        (self.root / "long.txt").write_text("x" * 20001)
        data = self.assess(discovery.discover(self.root), [])
        self.assertEqual(data["coverage"]["counts"]["lines_skipped"], 1)
        self.assertEqual(data["coverage"]["status"], "incomplete")
        for fmt in ("csv", "text", "html"):
            target = self.root / fmt
            if fmt == "html":
                brief.brief(self.result, target)
            else:
                report(self.result, fmt, target)
            rendered = target.read_text(encoding="utf-8").upper()
            self.assertIn("INCOMPLETE", rendered)
            self.assertIn("NO RECORDS: NO CONCLUSION", rendered)
            if fmt == "csv":
                self.assertNotIn("asset_id", next(csv.DictReader(rendered.lower().splitlines())))

    def test_stale_summary_cannot_be_exported(self):
        scan = discovery.discover(SITE)
        data = self.assess(scan, scan["assets"])
        data["findings"].pop()
        self.result.write_text(json.dumps(data), encoding="utf-8")
        for fn, args in ((brief.brief, (self.result, self.root / "page")),
                         (report, (self.result, "csv", self.root / "csv"))):
            with self.assertRaisesRegex(ValueError, "summary"):
                fn(*args)
            self.assertFalse(args[-1].exists())

    def test_unknown_coverage_cannot_render_as_complete(self):
        scan = discovery.discover(SITE)
        data = self.assess(scan, scan["assets"])
        data["coverage"]["status"] = "pending"
        self.result.write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "coverage"):
            brief.brief(self.result, self.root / "page")

    def test_blank_reviewer_is_not_approval(self):
        with self.assertRaisesRegex(ValueError, "reviewer"):
            assessment.assess(self.inventory, reviewer="   ", approval="approved")
