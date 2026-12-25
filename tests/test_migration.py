"""Rules for planning work, checking claims of completion, comparing assessments and sharing results."""
import csv
import datetime as dt
import json
from pathlib import Path
import shutil
import time
import unittest
from unittest.mock import patch
from pqc_readiness import assessment as a, cnsa, cyclonedx, discovery as d, libraries, migration as m, observed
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
            accepted_on="2026-12-01", acceptance_evidence="Report 9", target_date="2027-02-28", notes="Kept by hand")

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
        self.assertEqual(self.issues(claimed, before), ["Marked accepted, but the newest assessment still finds the original algorithm. Refresh the register to reopen this action."])
        conf = site / "gateway/nginx.conf"
        conf.write_text(conf.read_text().replace(":X25519:prime256v1", ""))
        after = self.scan(site, "after")
        self.assertEqual(self.issues(claimed, after), [])
        result = m.progress(claimed, after, "2027-03-01")
        self.assertEqual([result["summary"][f"accepted_{k}"] for k in ("confirmed", "unconfirmed", "with_issues")], [0, 1, 0])
        self.assertEqual(next(x["unconfirmed"] for x in result["actions"] if x["asset_id"] == NGINX), "The record is no longer found. That does not show what replaced it.")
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
            ({**DONE, "acceptance_authority": "operations", "starting_algorithm": "other"}, ["Accepted by its own owner. Someone independent should sign.", "Marked accepted, but the replacement is not acceptable. X25519: Quantum-vulnerable, outside CNSA 1.0. Refresh the register to reopen this action."]),
            ({**DONE, "accepted_on": "2028-01-01", "starting_algorithm": "other"}, ["Acceptance date is in the future.", "Marked accepted, but the replacement is not acceptable. X25519: Quantum-vulnerable, outside CNSA 1.0. Refresh the register to reopen this action."]),
            (dict(phase="exception"), ["Exception without an approver.", "Exception without an end date."]),
            (dict(phase="exception", exception_approver="CIO", exception_expires="2027-01-01"), ["Exception has expired."]),
            (dict(phase="no-action"), ["No reason given for taking no action.",
             "Marked no action, but it still needs migration. Use an exception with an approver and an end date."])):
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

class Acceptance(Case):
    """The original algorithm disappearing is not evidence that the problem was fixed."""
    made = 0

    def judged(self, name, algorithm, purpose="key-establishment", evidence_state="observed", coverage="complete-within-scope", present=True):
        self.made += 1
        name = f"{self.made}-{name}"
        source, output = self.root / f"{name}.csv", self.root / f"{name}.json"
        rows, found = [], []
        if coverage != "not-recorded":  # a real search that also finds one unrelated setting
            folder, listed = self.root / f"{name}-files", self.root / f"{name}.found.csv"
            folder.mkdir()
            (folder / "nginx.conf").write_text("ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384;\n", encoding="utf-8")
            if coverage == "incomplete":
                (folder / "large.conf").write_bytes(b"#" * (d.MAX_FILE + 1))
            found = ["--discovery", self.root / f"{name}.found.json"]
            self.run_cli("discover", "--root", folder, "--authorized", "--scope-label", "Site", "--output", found[1], "--cbom", listed)
            with listed.open(encoding="utf-8", newline="") as f:
                rows = list(csv.DictReader(f))
        if present:
            rows.append({**dict.fromkeys(a.FIELDS_CURRENT, ""), "asset_id": "A1", "owner": "Operations", "dependency": "Gateway", "algorithm": algorithm,
                         "purpose": purpose, "sensitivity": "high", "exposure": "external", "confidentiality_years": "10", "evidence": "note",
                         "migration_status": "unknown", "evidence_state": evidence_state})
        with source.open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, a.FIELDS_CURRENT)
            w.writeheader()
            w.writerows(rows)
        self.run_cli("assess", "--input", source, *found, "--output", output)
        self.assertEqual(json.loads(output.read_text(encoding="utf-8"))["coverage"]["status"], coverage)
        return output

    def accepted(self, algorithm="RSA-2048", purpose="key-establishment"):
        self.run_cli("register", "--assessment", self.judged("before", algorithm, purpose), "--output", self.root / "plan.csv")
        return self.edit(self.root / "plan.csv", "A1", "done.csv", **DONE)

    def outcome(self, plan, latest, as_of="2027-03-01"):
        """Return (confirmed, unconfirmed, with issues) and the explanation shown."""
        result = m.progress(plan, latest, as_of)
        s = result["summary"]
        action = next(x for x in result["actions"] if x["asset_id"] == "A1")
        return (s["accepted_confirmed"], s["accepted_unconfirmed"], s["accepted_with_issues"]), " ".join(action["issues"]) or action["unconfirmed"]

    def test_verified_replacement_is_confirmed(self):
        plan = self.accepted()
        for state in ("observed", "validated"):
            self.assertEqual(self.outcome(plan, self.judged("after", "ML-KEM-1024", evidence_state=state)), ((1, 0, 0), ""))

    def test_replacement_with_another_unresolved_dependency(self):
        plan = self.accepted()
        for after in ("RSA-3072", "P-256", "P-384", "DH-3072", "X25519", "RSA", "ECDSA-P384", "TLS 1.0", "TLS 1.2"):
            with self.subTest(after=after):
                counts, text = self.outcome(plan, self.judged("after", after))
                self.assertEqual(counts, (0, 0, 1))
                self.assertIn("the replacement is not acceptable", text)
        for after in ("", "mystery", "TLS 1.3", "ML-KEM-768", "X25519MLKEM768", "SecP384r1MLKEM1024"):
            with self.subTest(after=after):
                counts, text = self.outcome(plan, self.judged("after", after))
                self.assertEqual(counts, (0, 1, 0))
                self.assertIn("needs review", text)

    def test_adding_detail_to_the_original_is_not_a_replacement(self):
        self.assertEqual(self.outcome(self.accepted("RSA"), self.judged("after", "RSA-2048"))[0], (0, 0, 1))

    def test_missing_replacement_evidence(self):
        plan = self.accepted()
        self.assertEqual(self.outcome(plan, self.judged("after", "ML-KEM-1024", evidence_state="unknown"))[0], (0, 1, 0))
        counts, text = self.outcome(plan, self.judged("gone", "", present=False))
        self.assertEqual((counts, text), ((0, 1, 0), "The record is no longer found. That does not show what replaced it."))

    def test_unverified_replacement_claims(self):
        plan = self.accepted()
        for state in ("candidate", "documented"):
            with self.subTest(state=state):
                counts, text = self.outcome(plan, self.judged("after", "ML-KEM-1024", evidence_state=state))
                self.assertEqual(counts, (0, 1, 0))
                self.assertIn("not verified", text)

    def test_incorrect_or_missing_purpose(self):
        plan = self.accepted()
        for after, purpose, expected, words in (
            ("ML-DSA-87", "key-establishment", (0, 0, 1), "different purpose"), ("ML-KEM-1024", "signature", (0, 0, 1), "different purpose"),
            ("ML-KEM-1024", "unknown", (0, 1, 0), "purpose of the replacement is not recorded"),
            ("ML-KEM-1024", "other", (0, 1, 0), "purpose of the replacement is not recorded")):
            with self.subTest(after=after, purpose=purpose):
                counts, text = self.outcome(plan, self.judged("after", after, purpose))
                self.assertEqual(counts, expected)
                self.assertIn(words, text)

    def test_replacement_must_do_the_same_job(self):
        for before, purpose, after, new_purpose in (("RSA-2048", "key-establishment", "AES-256", "encryption"),
                                                    ("RSA-2048", "signature", "ML-KEM-1024", "key-establishment"), ("RSA-2048", "signature", "SHA-384", "hash")):
            with self.subTest(before=before, after=after):
                (self.root / "plan.csv").unlink(missing_ok=True)
                counts, text = self.outcome(self.accepted(before, purpose), self.judged("after", after, new_purpose))
                self.assertEqual(counts, (0, 1, 0))
                self.assertIn(f"was used for {purpose}", text)
        (self.root / "plan.csv").unlink()
        self.assertIn("original algorithm was not recorded", self.outcome(self.accepted("RSA-2048", "unknown"), self.judged("after", "ML-KEM-1024"))[1])
        (self.root / "plan.csv").unlink()
        self.accepted()
        moved = self.edit(self.root / "plan.csv", "A1", "moved.csv", **DONE, what="Another gateway")
        self.assertIn("describes something else", self.outcome(moved, self.judged("after", "ML-KEM-1024"))[1])

    def test_evidence_older_than_the_acceptance_decides_nothing(self):
        self.accepted()
        for name, algorithm in (("good", "ML-KEM-1024"), ("bad", "RSA-2048")):
            latest = self.judged(name, algorithm)
            day = m.evidence_date(json.loads(latest.read_text(encoding="utf-8")))
            later = str(dt.date.fromisoformat(day) + dt.timedelta(days=1))
            plan = self.edit(self.root / "plan.csv", "A1", f"{name}-later.csv", **{**DONE, "accepted_on": later})
            counts, text = self.outcome(plan, latest, later)
            self.assertEqual(counts, (0, 1, 0))
            self.assertIn("before this was accepted", text)
        clock = type("Clock", (dt.datetime,), {"now": classmethod(lambda c, tz=None: dt.datetime.fromisoformat(later + "T12:00:00+00:00"))})
        with patch.object(m.dt, "datetime", clock):
            self.assertEqual(len(self.refresh(latest, plan, "unchanged.csv")[1]), 1)
        # An acceptance dated in the future is not a way to avoid a contradiction.
        self.assertEqual(len(self.refresh(latest, plan, "reopened.csv")[1]), 2)

    def test_incomplete_coverage(self):
        plan = self.accepted()
        for status in ("incomplete", "not-recorded"):
            with self.subTest(status=status):
                self.assertEqual(self.outcome(plan, self.judged("after", "ML-KEM-1024", coverage=status))[0], (0, 1, 0))
                self.assertEqual(self.outcome(plan, self.judged("gone", "", coverage=status, present=False))[0], (0, 0, 1))
                # Incomplete coverage never excuses a contradiction that was found.
                self.assertEqual(self.outcome(plan, self.judged("bad", "P-256", coverage=status))[0], (0, 0, 1))

    def refresh(self, assessment, previous, name):
        self.run_cli("register", "--assessment", assessment, "--previous", previous, "--output", self.root / name)
        return self.root / name, [r for r in m.read_register(self.root / name) if r["asset_id"] == "A1"]

    def test_regression_reopens_the_action_and_keeps_the_acceptance(self):
        fixed, bad = self.judged("fixed", "ML-KEM-1024"), self.judged("bad", "P-256")
        good, rows = self.refresh(fixed, self.accepted(), "good.csv")
        self.assertEqual((len(rows), self.outcome(good, fixed)[0]), (1, (1, 0, 0)))
        signed = rows[0]
        reopened, rows = self.refresh(bad, good, "reopened.csv")
        self.assertEqual(rows[0], signed)  # every field, exactly as signed
        new = rows[1]
        self.assertEqual((new["reopens"], new["phase"], new["starting_algorithm"], new["priority"], new["owner"]),
                         (signed["action_id"], "not-started", "P-256", "critical", "Operations"))
        self.assertEqual([new[k] for k in ("accepted_on", "acceptance_evidence", "acceptance_authority", "target_date")], [""] * 4)
        self.assertIn("the replacement is not acceptable", new["notes"])
        result = m.progress(reopened, bad, "2027-03-01")
        s, old = result["summary"], result["superseded_acceptances"][0]
        self.assertEqual((s["reopened"], s["accepted_confirmed"], s["accepted_with_issues"], len(result["superseded_acceptances"])), (1, 0, 0, 1))
        self.assertEqual([x["action_id"] for x in result["actions"] if x["asset_id"] == "A1"], [new["action_id"]])
        self.assertEqual((old["action_id"], old["reopened_as"], old["acceptance_authority"], old["accepted_on"], old["acceptance_evidence"]),
                         (signed["action_id"], new["action_id"], "Quality", "2026-12-01", "Report 9"))
        # Refreshing again does not open a duplicate or touch the signed row.
        again, twice = self.refresh(bad, reopened, "again.csv")
        self.assertEqual(twice, rows)
        # Later refreshes update only the open action.
        _, later = self.refresh(self.judged("absent", "", present=False), reopened, "later.csv")
        self.assertEqual((later[0], later[1]["found_in_latest"]), (signed, "no"))
        # Fixed and signed again, then broken again: both acceptances are kept.
        everything = m.read_register(reopened)
        next(x for x in everything if x["action_id"] == new["action_id"]).update(DONE)
        with (self.root / "second.csv").open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, m.COLUMNS)
            w.writeheader()
            w.writerows(everything)
        self.assertEqual(self.outcome(self.root / "second.csv", fixed)[0], (1, 0, 0))
        _, third = self.refresh(self.judged("back", "RSA-2048"), self.root / "second.csv", "third.csv")
        self.assertEqual((third[0], third[1]["acceptance_evidence"], [r["reopens"] for r in third]),
                         (signed, "Report 9", ["", signed["action_id"], new["action_id"]]))

    def test_original_algorithm_returning_reopens(self):
        _, rows = self.refresh(self.judged("back", "RSA-2048"), self.accepted(), "r.csv")
        self.assertEqual([r["phase"] for r in rows], ["accepted", "not-started"])
        self.assertIn("still finds the original algorithm", rows[1]["notes"])

    def test_doubt_alone_does_not_reopen(self):
        plan = self.accepted()
        for i, latest in enumerate((dict(algorithm="", present=False), dict(algorithm="", present=False, coverage="incomplete"),
                                    dict(algorithm="ML-KEM-1024", evidence_state="candidate"), dict(algorithm="X25519MLKEM768"))):
            with self.subTest(latest=latest):
                _, rows = self.refresh(self.judged(f"doubt{i}", **latest), plan, f"doubt{i}-plan.csv")
                self.assertEqual([r["phase"] for r in rows], ["accepted"])

    def test_broken_history_is_refused(self):
        rows = [r for r in m.read_register(self.accepted()) if r["asset_id"] == "A1"]
        extra = {**rows[0], "action_id": "MIG-X", "phase": "not-started", "reopens": rows[0]["action_id"]}
        m.active([rows[0], extra])
        for bad in ([rows[0], {**extra, "reopens": ""}], [rows[0], {**extra, "reopens": "MIG-9"}], [{**rows[0], "phase": "installed"}, extra],
                    [rows[0], extra, {**extra, "action_id": "MIG-Y"}], [rows[0], {**extra, "asset_id": "B"}],
                    [{**rows[0], "reopens": "MIG-X"}, {**extra, "phase": "accepted"}]):
            with self.subTest(bad=[(r["action_id"], r["reopens"]) for r in bad]), self.assertRaises(ValueError):
                m.active(bad)

    def test_brief_reports_reopened_work(self):
        bad = self.judged("bad", "P-256", coverage="not-recorded")
        plan, _ = self.refresh(bad, self.accepted(), "plan2.csv")
        self.run_cli("progress", "--register", plan, "--assessment", bad, "--as-of", "2027-03-01", "--output", self.root / "p.json")
        self.run_cli("brief", "--input", bad, "--progress", self.root / "p.json", "--output", self.root / "b.html")
        self.assertIn("1 were accepted before and have been reopened", (self.root / "b.html").read_text(encoding="utf-8"))
        old = json.loads((self.root / "p.json").read_text(encoding="utf-8"))
        (self.root / "old.json").write_text(json.dumps({**old, "schema_version": 1}), encoding="utf-8")
        self.run_cli("brief", "--input", bad, "--progress", self.root / "old.json", "--output", self.root / "c.html", code=1)

    def test_every_policy_status_has_a_decided_outcome(self):
        review = {"undetermined", "hybrid-review", "pqc-other-parameter", "restricted-use", "not-listed"}
        self.assertEqual(set(cnsa.LABELS), m.UNRESOLVED | review | {"cnsa-2.0-parameter"})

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

    def test_signature_names(self):
        for name, expected in (("mldsa87", "ML-DSA-87"), ("ecdsa_secp256k1_sha256", "secp256k1"), ("ecdsa_secp384r1_sha384", "P-384"),
                               ("slhdsa_sha2_256s", "SLH-DSA"), ("rsa_pss_rsae_sha256", "RSA"), ("DSA", "DSA"), ("sm2sig_sm3", "")):
            with self.subTest(name=name):
                self.assertEqual(observed.signature_algorithm(name), expected)
        for name in ("mldsa87_p384", "SecP384r1MLDSA87", "mldsa87_rsa3072_pss_sha512"):  # composites get no credit as ML-DSA
            with self.subTest(name=name):
                self.assertEqual(cnsa.judge(observed.signature_algorithm(name), "signature")["status"], "pqc-other-parameter")

    def test_checking_a_service_again_shows_the_replacement_in_the_same_record(self):
        ids = [[r["asset_id"] for r in observed.records(self.check(**x))] for x in (dict(group="X25519"), dict(group="ML-KEM-1024", peer_signature="mldsa87"))]
        self.assertEqual(ids[0], ids[1])
        self.assertEqual(len(set(ids[0])), 3)
        self.assertNotEqual(ids[0], [r["asset_id"] for r in observed.records(self.check(port=8443))])

class Comparison(Case):
    def test_a_changed_use_or_context_is_reported(self):
        base = {**dict.fromkeys(a.FIELDS_CURRENT, ""), "asset_id": "A", "dependency": "x", "algorithm": "RSA-3072", "purpose": "signature", "sensitivity": "critical",
                "exposure": "external", "confidentiality_years": "0", "migration_status": "x"}
        def judged(name, **changes):
            with (self.root / f"{name}.csv").open("w", newline="", encoding="utf-8") as f:
                w = csv.DictWriter(f, a.FIELDS_CURRENT)
                w.writeheader()
                w.writerow({**base, **changes})
            self.run_cli("assess", "--input", self.root / f"{name}.csv", "--output", self.root / f"{name}.json")
            return self.root / f"{name}.json"
        first = judged("base")
        self.assertEqual(m.compare(first, judged("same"))["unchanged"], 1)
        for field, value, text in (("purpose", "key-establishment", "purpose: signature to key-establishment"), ("dependency", "y", "dependency: x to y"),
                                   ("sensitivity", "high", "sensitivity: critical to high"), ("exposure", "unknown", "exposure: external to unknown"),
                                   ("confidentiality_years", "", "confidentiality_years: 0 to blank")):
            with self.subTest(field=field):
                self.assertIn(text, m.compare(first, judged(field, **{field: value}))["changes"][0]["details"])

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
            ("package.json", '{"peerDependencies":{"jose":"5"}}', ["npm package, version 5"]),
            ("package-lock.json", '{"dependencies":{"a":{"version":"1","dependencies":{"elliptic":{"version":"6"}}}}}', ["npm package, version 6"]),
            ("yarn.lock", 'elliptic@^6.0.0:\n  version "6.5.4"\n\n"@noble/curves@npm:^1.0":\n  version: 1.2.0\n', ["npm package, version 6.5.4", "npm package, version 1.2.0"]),
            ("Cargo.toml", '[dependencies]\nrsa.version = "0.9"\np256 = { workspace = true }\n[dependencies.ml-kem]\nversion = "0.2"\n',
             ["cargo package, version 0.9", "cargo package, version not stated", "cargo package, version 0.2"]),
            ("pyproject.toml", '[tool.poetry.dependencies]\nparamiko = "^3"\n', ["python package, version ^3"]), ("Pipfile", 'cryptography = "*"\n', ["python package, version *"]),
            ("build.gradle", "implementation 'org.bouncycastle:bcprov-jdk18on:1.77'\n// implementation 'x:jjwt:1'\n", ["maven package, version 1.77"]),
            ("App.csproj", '<PackageReference Version="1" Include="SSH.NET" />', ["nuget package, version 1"]),
            ("pom.xml", "<!-- <artifactId>jjwt</artifactId> --><artifactId>tink</artifactId>", ["maven package, version not stated"]),
            ("package.json", "[1]", []), ("package.json", "{", []), ("notes.txt", "cryptography==1", [])):
            with self.subTest(name=name):
                self.assertEqual([x[5].split(";")[0] for x in libraries.libraries(name, text)], expected)

    def test_a_hostile_file_cannot_stall_the_search(self):
        size = d.MAX_FILE // 16
        for name in ("requirements.txt", "go.mod", "pom.xml", "App.csproj", "build.gradle", "yarn.lock", "Cargo.toml", "pyproject.toml", "nginx.conf", "sshd_config"):
            for piece in ("\n", " ", "<!--", "<Package ", "a@b:\n  "):
                with self.subTest(name=name, piece=piece):
                    text, started = piece * (size // len(piece)), time.monotonic()
                    list(libraries.libraries(name, text))
                    list(d.scan_text(text, Path(name).suffix, name))
                    self.assertLess(time.monotonic() - started, 10)

class CycloneDX(Case):
    def test_quantum_level_agrees_with_the_policy(self):
        from test_verification import NAMES
        for name in NAMES:
            for purpose in a.PURPOSE:
                level = cyclonedx.crypto(name, purpose).get("algorithmProperties", {}).get("nistQuantumSecurityLevel")
                self.assertEqual(level == 0, cnsa.judge(name, purpose)["status"] in cnsa.QUANTUM_VULNERABLE, (name, purpose, level))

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
