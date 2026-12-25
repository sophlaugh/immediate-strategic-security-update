"""Rules that protect a decision maker from a conclusion the evidence does not support."""
import csv
import io
import json
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch
from pqc_readiness import __version__, assessment as a, cnsa, common, discovery as d
from pqc_readiness.cli import main

HERE = Path(__file__).resolve().parent
SITE = HERE.parent / "toolkit/examples/sample-site"
CERT = (SITE / "gateway/portal.pem").read_text()
CA = (SITE / "gateway/internal-ca.pem").read_text()

class Case(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def run_cli(self, *args, code=0):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(main([str(x) for x in args]), code, err.getvalue())
        return out.getvalue(), err.getvalue()

    def inventory(self, *rows, name="i.csv"):
        with (self.root / name).open("w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(a.FIELDS_CURRENT)
            w.writerows(rows)
        return self.root / name

    def pipeline(self, folder, *assess):
        found, cbom, judged = (self.root / n for n in ("d.json", "c.csv", "a.json"))
        self.run_cli("discover", "--root", folder, "--authorized", "--cbom", cbom, "--output", found)
        self.run_cli("assess", "--input", cbom, "--discovery", found, "--output", judged, *assess)
        return json.loads(judged.read_text(encoding="utf-8")), judged

    def page(self, judged, audience="technical"):
        target = self.root / f"{audience}.html"
        self.run_cli("brief", "--input", judged, "--output", target, "--audience", audience)
        return target.read_text(encoding="utf-8")

class ReferenceInventory(Case):
    def test_results_match_the_hand_worked_answers(self):
        with (HERE / "reference/utility-expected.csv").open(encoding="utf-8", newline="") as f:
            expected = {r["asset_id"]: r for r in csv.DictReader(f)}
        result = a.assess(HERE / "reference/utility.csv")
        self.assertEqual({f["asset_id"] for f in result["findings"]}, set(expected))
        for f in result["findings"]:
            with self.subTest(asset=f["asset_id"]):
                e = expected[f["asset_id"]]
                self.assertEqual((f["cnsa_status"], str(f["score"]), f["priority"], ";".join(f["missing"])),
                                 (e["cnsa_status"], e["score"], e["priority"], e["missing"]))
        s = result["summary"]
        self.assertEqual((s["quantum_vulnerable_with_evidence"], s["quantum_vulnerable_unconfirmed"], s["without_owner"]), (2, 1, 1))
        self.assertEqual(s["priority"], {"critical": 2, "high": 4, "medium": 4, "low": 3})

    def test_context_and_progress_are_kept(self):
        f = next(x for x in a.assess(HERE / "reference/utility.csv")["findings"] if x["asset_id"] == "REF-03")
        self.assertEqual((f["migration_status"], f["sensitivity"], f["exposure"], f["evidence"]),
                         ("replacement in acceptance testing", "critical", "isolated", "Vendor letter 7"))

class Coverage(Case):
    def test_complete_scope(self):
        data, judged = self.pipeline(SITE)
        self.assertEqual(data["coverage"]["status"], "complete-within-scope")
        self.assertNotIn("INCOMPLETE", self.page(judged))

    def test_truncation_reaches_every_output(self):
        with patch.object(d, "MAX_FINDINGS", 3):
            data, judged = self.pipeline(SITE)
        self.assertEqual(data["coverage"]["status"], "incomplete")
        for audience in ("technical", "management", "external"):
            self.assertIn("INCOMPLETE ASSESSMENT", self.page(judged, audience))
        self.assertIn("Coverage: INCOMPLETE", self.run_cli("report", "--input", judged, "--format", "text")[0])
        rows = list(csv.DictReader(io.StringIO(self.run_cli("report", "--input", judged, "--format", "csv")[0])))
        self.assertEqual({r["assessment_coverage"] for r in rows}, {"incomplete"})

    def test_missing_record_is_not_silently_complete(self):
        cbom = self.inventory(("A", "me", "x", "RSA-2048", "signature", "low", "internal", "", "note", "", "documented"))
        judged = self.root / "a.json"
        _, err = self.run_cli("assess", "--input", cbom, "--output", judged)
        self.assertIn("not-recorded", err)
        self.assertIn("COVERAGE NOT RECORDED", self.page(judged))

    def test_deleted_rows_and_large_files_are_reported(self):
        found = d.discover(SITE)
        d.write_cbom(found["assets"][1:], self.root / "short.csv")
        (self.root / "d.json").write_text(json.dumps(found), encoding="utf-8")
        cover = a.assess(self.root / "short.csv", self.root / "d.json")["coverage"]
        self.assertEqual((cover["status"], cover["reasons"]), ("incomplete", ["Discovered records missing from the inventory: 1."]))
        folder = self.root / "big"
        folder.mkdir()
        (folder / "app.conf").write_text("x" * 50)
        with patch.object(d, "MAX_FILE", 10):
            found = d.discover(folder)
        self.assertEqual(found["not_examined"], ["app.conf: over the size limit"])

    def test_empty_inventory_gives_no_conclusion(self):
        judged = self.root / "a.json"
        self.run_cli("assess", "--input", self.inventory(), "--output", judged)
        self.assertIn("NO RECORDS: NO CONCLUSION", self.page(judged))

class Evidence(Case):
    def test_candidates_stay_out_of_the_evidence_count(self):
        data, judged = self.pipeline(SITE)
        self.assertEqual((data["summary"]["quantum_vulnerable_with_evidence"], data["summary"]["quantum_vulnerable_unconfirmed"]), (10, 1))
        self.assertIn("<b>10</b><span>quantum-vulnerable, with evidence", self.page(judged))

    def test_entries_in_one_file_stay_separate(self):
        folder = self.root / "s"
        folder.mkdir()
        (folder / "chain.pem").write_text(CERT + CERT.replace("\n", "\n", 1))
        (folder / "two.pem").write_text(CERT + CA)
        found = {f["location"]: f for f in d.discover(folder)["findings"] if f["algorithm"] == "RSA-2048"}
        self.assertEqual(len(found["chain.pem"]["entries"]), 2)
        self.assertRegex(found["two.pem"]["entries"][0]["detail"], r"expires 2028-01-01; SHA-256 fingerprint starts [0-9a-f]{16}")

    def test_claimed_state_needs_a_reference(self):
        for state, evidence in (("validated", ""), ("certain", "note")):
            with self.subTest(state=state), self.assertRaises(ValueError):
                a.read_inventory(self.inventory(("A", "", "", "RSA-2048", "signature", "low", "internal", "", evidence, "", state)))

    def test_inventory_from_an_earlier_version(self):
        found = {f["asset_id"]: f["evidence_state"] for f in a.assess(HERE.parent / "toolkit/examples/synthetic-cbom.csv")["findings"]}
        self.assertEqual(found, {"DEMO-001": "documented", "DEMO-002": "documented", "DEMO-003": "unknown"})

class Brief(Case):
    def test_every_record_and_priority_reaches_the_register(self):
        judged = self.root / "a.json"
        self.run_cli("assess", "--input", HERE / "reference/utility.csv", "--output", judged)
        data = json.loads(judged.read_text(encoding="utf-8"))
        for audience in ("technical", "management"):
            register = self.page(judged, audience).split("<h2>Register</h2>")[1]
            rows = re.findall(r"<tr><td>(REF-\d+)</td><td>(\w+)</td>", register)
            self.assertEqual(rows, [(f["asset_id"], f["priority"].capitalize()) for f in data["findings"]])

    def test_restricted_details_are_withheld(self):
        _, judged = self.pipeline(SITE, "--assessor", "Named Person")
        technical, management, external = (self.page(judged, x) for x in ("technical", "management", "external"))
        self.assertIn("gateway/nginx.conf", technical)
        for text in ("gateway/", "sshd_config", "sign_readings"):
            self.assertNotIn(text, management)
        for text in ("gateway/", "SCAN-", "Named Person", "sample-site", "Unassigned"):
            self.assertNotIn(text, external)

    def test_provenance(self):
        data, judged = self.pipeline(SITE)
        self.assertEqual((data["tool"]["version"], data["policy"]["policy_id"]), (__version__, "cnsa-2026-12-r4"))
        html = self.page(judged, "external")
        for text in (__version__, data["record_id"], "cnsa-2026-12-r4"):
            self.assertIn(text, html)

    def test_approval_needs_a_reviewer(self):
        self.run_cli("assess", "--input", HERE / "reference/utility.csv", "--approval", "approved", code=1)

class Policy(unittest.TestCase):
    def test_purpose_and_restricted_use(self):
        for name, purpose, status in (("ML-KEM-1024", "key-establishment", "cnsa-2.0-parameter"), ("ML-KEM-1024", "signature", "purpose-mismatch"),
                                      ("LMS", "encryption", "purpose-mismatch"), ("SHA3-512", "hash", "restricted-use"),
                                      ("RSA-3071", "signature", "replace"), ("RSA-3072", "signature", "cnsa-1.0-interim"), ("unknown", "unknown", "undetermined")):
            with self.subTest(name=name, purpose=purpose):
                self.assertEqual(cnsa.judge(name, purpose)["status"], status)
        self.assertIn("eligibility is unconfirmed", cnsa.judge("LMS")["basis"])

    def test_interim_algorithms_are_limited_to_their_listed_purposes(self):
        key, sign = "key-establishment", "signature"
        # Hand-worked from Table II of the December 2026 advisory.
        permitted = {"RSA-3072": (key, sign), "RSA-4096": (key, sign), "DH-3072": (key,), "DH-4096": (key,), "P-384": (key, sign), "secp384r1": (key, sign)}
        for name, uses in permitted.items():
            for purpose in a.PURPOSE:
                expected = "purpose-unknown" if purpose in ("unknown", "other") else "cnsa-1.0-interim" if purpose in uses else "replace"
                with self.subTest(name=name, purpose=purpose):
                    result = cnsa.judge(name, purpose)
                    self.assertEqual(result["status"], expected)
                    self.assertEqual("Listed only for" in result["basis"], expected != "cnsa-1.0-interim")
        for name, purpose, status in (("ECDSA", sign, "size-unknown"), ("ECDSA", key, "replace"), ("ECDH", key, "size-unknown"),
                                      ("ECDH", sign, "replace"), ("DH", sign, "replace"), ("RSA", "encryption", "replace"), ("RSA", "unknown", "size-unknown")):
            with self.subTest(name=name, purpose=purpose):
                self.assertEqual(cnsa.judge(name, purpose)["status"], status)

    def test_wrong_purpose_never_hides_quantum_vulnerability(self):
        for name in ("RSA", "RSA-2048", "RSA-3072", "DH", "DH-3072", "DSA", "ECC", "ECDSA", "ECDH", "P-256", "P-384", "P-521", "X25519", "Ed25519"):
            for purpose in a.PURPOSE:
                with self.subTest(name=name, purpose=purpose):
                    self.assertIn(cnsa.judge(name, purpose)["status"], cnsa.QUANTUM_VULNERABLE)

    def test_interim_status_always_states_its_purposes(self):
        for entry in cnsa.POLICY["entries"]:
            if entry["status"] in ("cnsa-1.0-interim", "cnsa-2.0-parameter", "restricted-use"):
                self.assertTrue(entry.get("purposes"), entry["match"])
            for field in ("if_unrecorded", "if_not_permitted"):
                self.assertIn(entry.get(field, "replace"), cnsa.LABELS)

    def test_register_is_consistent(self):
        self.assertEqual(set(a.CLASSES), set(cnsa.LABELS))
        for entry in cnsa.POLICY["entries"]:
            self.assertIn(entry["status"], cnsa.LABELS)
            self.assertIn(entry["source"], cnsa.POLICY["sources"])
            self.assertTrue(set(entry.get("purposes", [])) <= a.PURPOSE)

class Discovery(Case):
    def found(self, name, content):
        folder = self.root / "scan"
        folder.mkdir(exist_ok=True)
        for old in folder.iterdir():
            old.unlink()
        (folder / name).write_bytes(content if isinstance(content, bytes) else content.encode())
        return {(f["kind"], f["algorithm"]) for f in d.discover(folder)["findings"]}

    def test_quiet_gaps_are_reported(self):
        self.assertEqual(self.found("site.conf", "ssl_protocols TLSv1.2;\n"), {("TLS setting", "TLS 1.2")})
        self.assertEqual(self.found("site.conf", "ssl_protocols TLSv1.2 TLSv1.3;\n"), set())
        self.assertEqual(self.found("site.conf", "listen 443 ssl;\n"), {("TLS setting", "")})
        self.assertEqual(self.found("site.conf", "listen 443 ssl;\nssl_ecdh_curve X25519;\n"), {("TLS setting", "X25519")})
        self.assertEqual(self.found("sshd_config", "# KexAlgorithms curve25519-sha256\n"), {("SSH setting", "")})
        self.assertEqual(self.found("sshd_config", "KexAlgorithms curve25519-sha256\r\n".encode("utf-16")), {("SSH setting", "X25519")})

    def test_ciphers_and_public_keys(self):
        self.assertEqual(self.found("ssh.conf", "Ciphers aes256-gcm@openssh.com,aes128-ctr,3des-cbc\n"),
                         {("SSH setting", "AES-256"), ("SSH setting", "AES-128"), ("SSH setting", "3DES")})
        self.assertEqual(self.found("site.conf", "ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384:!3DES;\n"), {("TLS setting", "AES-256")})
        key = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n-----END PUBLIC KEY-----\n"
        self.assertEqual(self.found("key.pem", key), {("public key file", "Ed25519")})
        self.assertEqual(self.found("key.pem", key.replace("MCow", "MDow")), {("public key file", "")})

class Limits(Case):
    def test_formula_text_is_safe_and_survives(self):
        assets = d.discover(SITE, owner="=HYPERLINK(1)")["assets"]
        d.write_cbom(assets, self.root / "c.csv")
        self.assertIn(",'=HYPERLINK(1),", (self.root / "c.csv").read_text(encoding="utf-8"))
        self.assertEqual({r["owner"] for r in a.read_inventory(self.root / "c.csv")}, {"=HYPERLINK(1)"})

    def test_largest_inventory_passes_every_stage(self):
        asset = dict(d.discover(SITE)["assets"][0], dependency="é" * 2000, evidence="documented: " + "é" * 1988)
        assets = [dict(asset, asset_id=f"SCAN-{i}") for i in range(common.MAX_RECORDS)]
        cbom, judged = self.root / "c.csv", self.root / "a.json"
        d.write_cbom(assets, cbom)
        self.run_cli("assess", "--input", cbom, "--output", judged)
        self.assertEqual(self.page(judged).count("<tr><td>SCAN-"), common.MAX_RECORDS)

if __name__ == "__main__":
    unittest.main()
