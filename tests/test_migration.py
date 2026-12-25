"""Rules for planning work, checking claims of completion, comparing assessments and sharing results."""
import csv
import json
from pathlib import Path
import shutil
import unittest
from unittest.mock import patch
from pqc_readiness import assessment as a, cyclonedx, discovery as d, libraries, migration as m, observed
from pqc_readiness.cli import main
import test_evidence
from test_evidence import HERE, SITE

NGINX = "SCAN-ceca879347d1"  # X25519 in the sample gateway

class Case(test_evidence.Case):
    def scan(self, folder, name):
        paths = [self.root / f"{name}.{x}" for x in ("found.json", "csv", "json")]
        self.run_cli("discover", "--root", folder, "--authorized", "--cbom", paths[1], "--output", paths[0], "--owner", "Operations", "--scope-label", "Site")
        self.run_cli("assess", "--input", paths[1], "--discovery", paths[0], "--output", paths[2])
        return paths[2]

    def edit(self, path, asset, name, **changes):
        rows = m.read_register(path)
        for r in rows:
            if r["asset_id"] == asset:
                r.update(changes)
        with (self.root / name).open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, m.COLUMNS)
            w.writeheader()
            w.writerows(rows)
        return self.root / name

    def issues(self, register, judged, asset=NGINX, as_of="2027-03-01"):
        return next(x["issues"] for x in m.progress(register, judged, as_of)["actions"] if x["asset_id"] == asset)

DONE = dict(phase="accepted", acceptance_criteria="Hybrid group negotiated", rollback_plan="Restore file", acceptance_authority="Quality",
            accepted_on="2027-02-20", acceptance_evidence="Report 9", target_date="2027-02-28", notes="Kept by hand")

class Lifecycle(Case):
    def test_find_plan_fix_and_prove(self):
        site = self.root / "site"
        shutil.copytree(SITE, site)
        before = self.scan(site, "before")
        plan = self.root / "plan.csv"
        self.run_cli("register", "--assessment", before, "--output", plan)
        self.assertEqual(len(m.read_register(plan)), 15)
        claimed = self.edit(plan, NGINX, "claimed.csv", **DONE)
        # Claimed complete, but the setting is still there.
        self.assertEqual(self.issues(claimed, before), ["Marked accepted, but the newest assessment still finds the original algorithm."])
        conf = site / "gateway/nginx.conf"
        conf.write_text(conf.read_text().replace(":X25519:prime256v1", ""))
        after = self.scan(site, "after")
        self.assertEqual(self.issues(claimed, after), [])
        result = m.progress(claimed, after, "2027-03-01")
        self.assertEqual((result["summary"]["accepted_and_consistent"], result["summary"]["accepted_with_issues"]), (1, 0))
        # The other removed setting was never signed off, so it is not counted as complete.
        lost = [x for x in result["actions"] if "No longer found. Confirm the change, then record acceptance." in x["issues"]]
        self.assertEqual(len(lost), 1)
        change = m.compare(before, after)
        self.assertEqual(change["summary"], {"added": 0, "no longer found": 2, "changed": 0})
        self.assertEqual((change["unchanged"], change["cautions"]), (13, []))
        # Refreshing keeps what people typed and drops nothing.
        self.run_cli("register", "--assessment", after, "--previous", claimed, "--output", self.root / "next.csv")
        rows = {r["asset_id"]: r for r in m.read_register(self.root / "next.csv")}
        self.assertEqual(len(rows), 15)
        self.assertEqual((rows[NGINX]["notes"], rows[NGINX]["found_in_latest"], rows[NGINX]["phase"]), ("Kept by hand", "no", "accepted"))
        # A disappearance proves nothing if the later search was cut short.
        with patch.object(d, "MAX_FINDINGS", 2):
            partial = self.scan(site, "partial")
        self.assertEqual(self.issues(claimed, partial), ["Cannot confirm removal, because the newest assessment is incomplete."])
        self.assertIn("coverage is incomplete", " ".join(m.compare(before, partial)["cautions"]))

    def test_claims_need_support(self):
        judged = self.scan(SITE, "x")
        plan = self.root / "plan.csv"
        self.run_cli("register", "--assessment", judged, "--output", plan)
        for changes, expected in (
            (dict(owner="", phase="engineering"), ["No owner.", "No target date."]),
            (dict(phase="procurement", target_date="2027-02-01"), ["Overdue."]),
            (dict(phase="scheduled", target_date="2027-04-01"), ["No acceptance criteria.", "No rollback plan."]),
            ({**DONE, "acceptance_authority": "operations", "starting_algorithm": "other"}, ["Accepted by its own owner. Someone independent should sign."]),
            ({**DONE, "accepted_on": "2028-01-01", "starting_algorithm": "other"}, ["Acceptance date is in the future."]),
            (dict(phase="exception"), ["Exception without an approver.", "Exception without an end date."]),
            (dict(phase="exception", exception_approver="CIO", exception_expires="2027-01-01"), ["Exception has expired."]),
            (dict(phase="no-action"), ["No reason given for taking no action."])):
            with self.subTest(changes=changes):
                (self.root / "e.csv").unlink(missing_ok=True)
                self.assertEqual(self.issues(self.edit(plan, NGINX, "e.csv", **changes), judged), expected)

    def test_unlisted_record_and_bad_input(self):
        judged = self.scan(SITE, "x")
        plan = self.root / "plan.csv"
        self.run_cli("register", "--assessment", judged, "--output", plan)
        rows = plan.read_text(encoding="utf-8").splitlines(keepends=True)
        (self.root / "short.csv").write_text("".join(rows[:-1]), encoding="utf-8")
        self.assertEqual(m.progress(self.root / "short.csv", judged)["summary"]["phases"]["not in register"], 1)
        for change in (dict(phase="finished"), dict(target_date="June")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                m.read_register(self.edit(plan, NGINX, "bad.csv", **change))

    def test_brief_shows_progress_and_checks_the_match(self):
        one, two = self.scan(SITE, "one"), self.scan(SITE, "two")
        plan, state = self.root / "plan.csv", self.root / "progress.json"
        self.run_cli("register", "--assessment", one, "--output", plan)
        self.run_cli("progress", "--register", plan, "--assessment", one, "--as-of", "2027-03-01", "--output", state)
        for audience, visible in (("technical", True), ("external", False)):
            page = self.root / f"{audience}.html"
            self.run_cli("brief", "--input", one, "--progress", state, "--audience", audience, "--output", page)
            html = page.read_text(encoding="utf-8")
            self.assertIn("Migration progress on 2027-03-01", html)
            self.assertEqual("MIG-00001" in html, visible)
        self.run_cli("brief", "--input", two, "--progress", state, "--output", self.root / "no.html", code=1)

class Review(Case):
    def test_filling_a_blank_is_not_a_contradiction(self):
        row = {"algorithm": "RSA", "purpose": "unknown", "dependency": "x"}
        for before, after, allowed in (
            ({}, {"algorithm": "RSA-2048", "purpose": "signature"}, True), ({}, {"algorithm": "ML-KEM-1024"}, False),
            ({"algorithm": "RSA-2048"}, {"algorithm": "RSA-4096"}, False), ({"algorithm": "RSA-2048"}, {"algorithm": "RSA"}, False),
            ({"algorithm": "ECDSA"}, {"algorithm": "P-384"}, True), ({"algorithm": "ECDSA"}, {"algorithm": "Ed25519"}, False),
            ({"algorithm": ""}, {"algorithm": "AES-256"}, True), ({"purpose": "signature"}, {"purpose": "hash"}, False),
            ({}, {"dependency": "y"}, False)):
            with self.subTest(before=before, after=after):
                self.assertEqual(a.adds_detail({**row, **before}, {**row, **before, **after}), allowed)

class Observations(Case):
    def check(self, **changes):
        data = {"kind": "tls", "timestamp_utc": "2026-12-25T01:02:03", "host": "portal.example.test", "port": 443, "mode": "default",
                "status": "HYBRID_VERIFIED", "group": "X25519MLKEM768", "cipher": "TLS_AES_256_GCM_SHA384", "peer_signature": "ecdsa_secp384r1_sha384", **changes}
        path = self.root / "t.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def test_facts(self):
        self.assertEqual([(r["algorithm"], r["purpose"], r["evidence_state"]) for r in observed.records(self.check())],
                         [("X25519MLKEM768", "key-establishment", "observed"), ("P-384", "signature", "observed"), ("AES-256", "encryption", "observed")])
        names = [r["algorithm"] for r in observed.records(self.check(group="ECDH, prime256v1, 256 bits", peer_signature="rsa_pss_rsae_sha256", cipher="TLS_AES_128_GCM_SHA256"))]
        self.assertEqual(names, ["P-256", "RSA", "AES-128"])
        ssh = self.check(kind="ssh", port=22, group="mlkem768x25519-sha256", host_key_algorithm="ssh-ed25519")
        self.assertEqual([r["algorithm"] for r in observed.records(ssh)], ["mlkem768x25519-sha256", "Ed25519"])

    def test_only_ordinary_verified_connections_count(self):
        for changes in (dict(status="NOT_VERIFIED", group=None), dict(mode="classical"), dict(mode="hybrid"), dict(kind="inventory")):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                observed.records(self.check(**changes))

    def test_joins_an_inventory(self):
        self.scan(SITE, "x")
        out = self.root / "all.csv"
        self.run_cli("observed", "--input", self.check(), "--cbom", self.root / "x.csv", "--output", out)
        self.assertEqual(len(a.read_inventory(out)), 18)
        self.run_cli("observed", "--input", self.check(), "--cbom", out, "--output", self.root / "again.csv", code=1)

class Libraries(unittest.TestCase):
    def test_dependency_files(self):
        lock = json.dumps({"packages": {"": {}, "node_modules/a/node_modules/elliptic": {"version": "6.5.4"}, "node_modules/left-pad": {"version": "1"}}})
        for name, text, expected in (
            ("requirements-dev.txt", "PyJWT[crypto]==2.8 # x\nrequests>=2\n# rsa==4\n", ["python package, version ==2.8"]),
            ("pyproject.toml", 'dependencies = ["cryptography>=42,<46", "numpy"]', ["python package, version >=42,<46"]),
            ("Cargo.lock", '[[package]]\nname = "rustls"\nversion = "0.23.1"\n', ["cargo package, version 0.23.1"]),
            ("package.json", '{"dependencies":{"node-forge":"^1.3.0","react":"18"}}', ["npm package, version ^1.3.0"]),
            ("package-lock.json", lock, ["npm package, version 6.5.4"]),
            ("go.mod", "require (\n\tgolang.org/x/crypto v0.21.0\n\tgithub.com/golang-jwt/jwt/v5 v5.2.0\n)", ["go package, version v0.21.0", "go package, version v5.2.0"]),
            ("pom.xml", "<artifactId>bcprov-jdk18on</artifactId>\n<version>1.78</version>", ["maven package, version 1.78"]),
            ("Gemfile.lock", "    jwt (2.8.1)\n    rake (13)\n", ["ruby package, version 2.8.1"]),
            ("App.csproj", '<PackageReference Include="SSH.NET" Version="2024.1" />', ["nuget package, version 2024.1"]),
            ("package.json", "[1]", []), ("package.json", "{", []), ("notes.txt", "cryptography==1", [])):
            with self.subTest(name=name):
                self.assertEqual([x[5].split(";")[0] for x in libraries.libraries(name, text)], expected)

class CycloneDX(Case):
    def test_export(self):
        judged = self.root / "a.json"
        self.run_cli("assess", "--input", HERE / "reference/utility.csv", "--output", judged)
        self.run_cli("export-cyclonedx", "--input", judged, "--output", self.root / "bom.json")
        bom = json.loads((self.root / "bom.json").read_text(encoding="utf-8"))
        items = {c["bom-ref"]: c for c in bom["components"]}
        self.assertEqual((bom["specVersion"], len(items), bom["compositions"][0]["aggregate"]), ("1.6", 13, "unknown"))
        self.assertEqual(items["REF-01"]["cryptoProperties"]["algorithmProperties"],
                         {"primitive": "pke", "parameterSetIdentifier": "2048", "nistQuantumSecurityLevel": 0, "cryptoFunctions": ["encrypt", "decrypt"]})
        self.assertEqual(items["REF-06"]["cryptoProperties"]["protocolProperties"], {"type": "tls", "version": "1.2"})
        self.assertEqual(items["REF-12"]["name"], "unidentified")

if __name__ == "__main__":
    unittest.main()
