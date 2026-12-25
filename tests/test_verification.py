"""Check the toolkit against a second model of the rules, written separately from the policy register.

The model below restates the NSA tables as plain facts. It does not read the register, and it compares
decisions, not wording. Every combination in each stated range is tried, not a sample.
Set PQC_VERIFY_FULL=1 to try every RSA, DH and DSA size from 1 to 16384 bits instead of the boundary sizes.
"""
import csv
import itertools
import os
import unittest
from pqc_readiness import assessment as a, cnsa, migration as m
from test_evidence import HERE

KEY, SIGN, ENCRYPT, HASH = "key-establishment", "signature", "encryption", "hash"
SPECIFIC = (KEY, SIGN, ENCRYPT, HASH)
FULL = bool(os.environ.get("PQC_VERIFY_FULL"))
SIZES = range(1, 16385) if FULL else (*range(1, 65), 512, 768, 1023, 1024, 1025, 2047, 2048, 2049, *range(3000, 3150), 4096, 6144, 7680, 8192, 15360, 16384)

# Advisory PP-26-4956, Table I, general purpose algorithms: name, then the function it is listed for.
TABLE_I = {"AES-256": ENCRYPT, "ML-KEM-1024": KEY, "ML-DSA-87": SIGN, "SHA-384": HASH, "SHA-512": HASH}
# Table I, algorithms allowed in specific applications. A person must confirm the application.
TABLE_I_SPECIFIC = {"LMS": SIGN, "XMSS": SIGN, "LMS SHA-256/192": SIGN, "XMSS-SHA2_10_256": SIGN, "SHA3-384": HASH, "SHA3-512": HASH}
# Table II, asymmetric rows.
TABLE_II_CURVE = {"P-384": (KEY, SIGN), "secp384r1": (KEY, SIGN)}  # ECDH and ECDSA rows
TABLE_II_MINIMUM = {"RSA": (3072, (KEY, SIGN)), "DH": (3072, (KEY,))}
# Quantum-vulnerable names that no row of either table lists.
OTHER_VULNERABLE = ("RSA", "DH", "ECC", "ECDSA", "ECDH", "DSA", "EdDSA", "Ed25519", "Ed448", "X25519", "X448", "P-192", "P-224", "P-256", "P-521",
                    "secp256r1", "secp256k1", "secp521r1", "brainpoolP256r1", "brainpoolP384r1", "BLS12-381", "ElGamal", "ECDSA-P384", "ECDSA P-256", "RSA 3072",
                    "RSASSA-PSS-3072", "ECDHE-P256", "ecdh-sha2-nistp256", "curve25519-sha256", "ffdhe3072", "prime256v1")
# Post-quantum, but the FAQ or Table I does not accept them.
NOT_ACCEPTED = ("ML-KEM-512", "ML-KEM-768", "ML-DSA-44", "ML-DSA-65", "SLH-DSA", "SLH-DSA-SHA2-256s", "HSS", "HSS/LMS", "LMS-HSS", "XMSSMT", "XMSS-MT", "XMSS^MT",
                "HashML-DSA-87", "CRYSTALS-Kyber-1024", "Kyber1024", "Dilithium5", "X25519Kyber768Draft00", "FN-DSA-1024", "Falcon-512", "X25519MLKEM768",
                "SecP256r1MLKEM768", "ML-DSA-87-ECDSA-P384", "sntrup761x25519-sha512")
OUTDATED = ("SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1", "MD5", "SHA-1", "DES", "3DES", "RC4")
SMALLER = ("AES-128", "AES-192", "SHA-224", "SHA-256", "SHA3-224", "SHA3-256", "ChaCha20")
UNSETTLED = ("", "unknown", "TLS 1.3", "mystery", "SHAKE256")
HYBRID = "SecP384r1MLKEM1024"

def facts(name, purpose):
    """What the sources say: (quantum-vulnerable, accepted now, accepted for a specific application, interim)."""
    family, _, size = name.partition("-")
    sized = family in ("RSA", "DH", "DSA") and size.isdecimal()
    vulnerable = name in OTHER_VULNERABLE or name in TABLE_II_CURVE or sized
    interim = purpose in TABLE_II_CURVE.get(name, ())
    if sized and family in TABLE_II_MINIMUM:
        minimum, uses = TABLE_II_MINIMUM[family]
        interim = int(size) >= minimum and purpose in uses
    return vulnerable, TABLE_I.get(name) == purpose, TABLE_I_SPECIFIC.get(name) == purpose, interim

def read(name, purpose):
    """The same four facts, as the toolkit decides them."""
    status = cnsa.judge(name, purpose)["status"]
    known = purpose in SPECIFIC
    return (status in cnsa.QUANTUM_VULNERABLE, status == "cnsa-2.0-parameter" and known, status == "restricted-use" and known, status == "cnsa-1.0-interim")

NAMES = (*TABLE_I, *TABLE_I_SPECIFIC, *TABLE_II_CURVE, *OTHER_VULNERABLE, *NOT_ACCEPTED, *OUTDATED, *SMALLER, *UNSETTLED, "TLS 1.2", HYBRID)

class Policy(unittest.TestCase):
    def test_every_name_in_every_use(self):
        for name, purpose in itertools.product(NAMES, sorted(a.PURPOSE)):
            for spelling in {name, name.lower(), name.upper(), f" {name} "}:
                if read(spelling, purpose) != facts(name, purpose):
                    self.fail(f"{spelling!r} for {purpose}: toolkit {read(spelling, purpose)}, sources {facts(name, purpose)}")

    def test_every_size_in_every_use(self):
        for family, size, purpose in itertools.product(("RSA", "DH", "DSA"), SIZES, sorted(a.PURPOSE)):
            name = f"{family}-{size}"
            if read(name, purpose) != facts(name, purpose):
                self.fail(f"{name} for {purpose}: toolkit {read(name, purpose)}, sources {facts(name, purpose)}")

    def test_post_quantum_names_the_sources_reject(self):
        for name, purpose in itertools.product(NOT_ACCEPTED, (KEY, SIGN, "unknown")):
            with self.subTest(name=name, purpose=purpose):
                self.assertEqual(cnsa.judge(name, purpose)["status"], "pqc-other-parameter")

    def test_exact_results_that_the_four_facts_do_not_separate(self):
        for name, purpose, status in (("ECDH", SIGN, "replace"), ("DH", ENCRYPT, "replace"), ("ECDSA", KEY, "replace"), ("ECDSA", ENCRYPT, "replace"),
                                      ("ECDH", ENCRYPT, "replace"), ("ECDH", KEY, "size-unknown"), ("ECDSA", SIGN, "size-unknown"),
                                      ("P-521", SIGN, "replace"), ("secp521r1", KEY, "replace"), ("ECDSA-P384", SIGN, "size-unknown")):
            with self.subTest(name=name, purpose=purpose):
                self.assertEqual(cnsa.judge(name, purpose)["status"], status)
        for name in (*TABLE_I, *TABLE_I_SPECIFIC, HYBRID):  # no credit for a use that nobody recorded
            for purpose in ("unknown", "other"):
                self.assertEqual(cnsa.judge(name, purpose)["status"], "undetermined", (name, purpose))
        for pair in ("IKEv2 P-384+ML-KEM-1024", "IKEv2 DH-3072+ML-KEM-1024"):
            self.assertEqual(cnsa.judge(pair, KEY)["status"], "hybrid-review")
            for purpose in (SIGN, ENCRYPT, HASH):
                self.assertEqual(cnsa.judge(pair, purpose)["status"], "purpose-mismatch")
            self.assertEqual(cnsa.judge(pair, "unknown")["status"], "undetermined")
        for pair in ("IKEv2 P-256+ML-KEM-1024", "IKEv2 DH-2048+ML-KEM-1024", "IKEv2 P-384+ML-KEM-768", "P-384+ML-KEM-1024"):
            self.assertNotEqual(cnsa.judge(pair, KEY)["status"], "hybrid-review")
        self.assertIn("legacy support", cnsa.judge("RSA-2048", SIGN)["basis"])
        self.assertIn("a version is not an algorithm", cnsa.judge("TLS 1.3")["basis"])
        self.assertIn("Table II lists only P-384", cnsa.judge("P-521", SIGN)["basis"])

    def test_every_nsa_result_names_its_source(self):
        for entry in cnsa.POLICY["entries"]:
            self.assertIn(entry["source"], cnsa.POLICY["sources"])
            self.assertTrue(entry["provision"] and entry["basis"], entry["match"])

# The scoring rule is the toolkit's own judgment. It is not an NSA requirement.
def points(name, purpose):
    vulnerable, *_ = facts(name, purpose)
    if vulnerable or name in OUTDATED:
        return 4
    listed = {**TABLE_I, **TABLE_I_SPECIFIC, HYBRID: KEY}.get(name)
    if name in (*UNSETTLED, "TLS 1.2") or listed and purpose != listed:
        return 3
    return 1

def scored(name, purpose, sensitivity, exposure, years, state):
    total = points(name, purpose) + {"low": 0, "moderate": 1, "high": 2, "critical": 3, "unknown": 2}[sensitivity]
    total += {"isolated": 0, "internal": 1, "external": 2, "unknown": 2}[exposure]
    if purpose in (KEY, ENCRYPT, "unknown"):
        total += 2 if years is None or years >= 10 else 1 if years >= 3 else 0
    level = next(label for limit, label in ((9, "critical"), (7, "high"), (4, "medium"), (0, "low")) if total >= limit)
    return total, "high" if state == "unknown" and level in ("medium", "low") else level

def record(**fields):
    return {**dict.fromkeys(a.FIELDS_CURRENT, ""), "owner": "O", "evidence": "E", **fields}

REPRESENTATIVE = ("RSA-2048", "RSA-3072", "RSA", "P-384", "DH-3072", "3DES", "TLS 1.2", "", "ML-KEM-1024", "ML-DSA-87", "AES-256", "SHA-384", "LMS", "ML-KEM-768", HYBRID, "AES-128")

class Scoring(unittest.TestCase):
    def test_every_combination(self):
        rank = {label: i for i, label in enumerate(reversed(a.PRIORITIES))}
        results = {}
        years = (None, 0, 2, 3, 9, 10, 200)
        for case in itertools.product(REPRESENTATIVE, sorted(a.PURPOSE), a.SENSITIVITY, a.EXPOSURE, years, a.EVIDENCE_STATES):
            name, purpose, sensitivity, exposure, span, state = case
            f = a.evaluate_asset(record(algorithm=name, purpose=purpose, sensitivity=sensitivity, exposure=exposure, confidentiality_years=span, evidence_state=state))
            if (f["score"], f["priority"]) != scored(*case):
                self.fail(f"{case}: toolkit {f['score'], f['priority']}, model {scored(*case)}")
            results[case] = rank[f["priority"]]
        # A worse situation never lowers the priority.
        ladders = ((2, ("low", "moderate", "high", "critical")), (3, ("isolated", "internal", "external")), (4, (0, 2, 3, 9, 10, 200, None)), (5, ("candidate", "unknown")))
        for case, level in results.items():
            for position, ladder in ladders:
                if case[position] in ladder[:-1]:
                    worse = (*case[:position], ladder[ladder.index(case[position]) + 1], *case[position + 1:])
                    self.assertGreaterEqual(results[worse], level, (case, worse))

    def test_reference_answers_follow_from_the_model(self):
        """Work the 13 records from the model alone, then compare the answers on file."""
        with (HERE / "reference/utility.csv").open(encoding="utf-8", newline="") as f:
            rows = list(csv.DictReader(f))
        with (HERE / "reference/utility-expected.csv").open(encoding="utf-8", newline="") as f:
            answers = {r["asset_id"]: r for r in csv.DictReader(f)}
        self.assertEqual((len(rows), {r["asset_id"] for r in rows}), (13, set(answers)))
        for r in rows:
            with self.subTest(record=r["asset_id"]):
                answer, purpose = answers[r["asset_id"]], r["purpose"] or "unknown"
                years = int(r["confidentiality_years"]) if r["confidentiality_years"] else None
                sensitivity, exposure, state = r["sensitivity"] or "unknown", r["exposure"] or "unknown", r["evidence_state"]
                self.assertEqual((int(answer["score"]), answer["priority"]), scored(r["algorithm"], purpose, sensitivity, exposure, years, state))
                vulnerable, accepted, specific, interim = facts(r["algorithm"], purpose)
                self.assertEqual((answer["cnsa_status"] in cnsa.QUANTUM_VULNERABLE, answer["cnsa_status"] == "cnsa-2.0-parameter",
                                  answer["cnsa_status"] == "restricted-use", answer["cnsa_status"] == "cnsa-1.0-interim"), (vulnerable, accepted, specific, interim))
                private = purpose in (KEY, ENCRYPT, "unknown")
                gaps = [label for label, gap in (("owner", not r["owner"]), ("evidence", state == "unknown"), ("confirmation", state == "candidate"),
                        ("purpose", purpose == "unknown"), ("sensitivity", sensitivity == "unknown"), ("exposure", exposure == "unknown"),
                        ("confidentiality period", private and years is None)) if gap]
                self.assertEqual([x for x in answer["missing"].split(";") if x], gaps)

LATEST = (*REPRESENTATIVE, "TLS 1.0", "TLS 1.3", "SHA3-384", "X25519MLKEM768", "XMSS-MT", "EdDSA")

class Acceptance(unittest.TestCase):
    """Try every state an accepted action can be in. Dates: accepted on 10 January, judged on 31 January."""
    def test_every_state(self):
        today = m.dt.date(2027, 1, 31)
        signed = dict(phase="accepted", action_id="MIG-1", asset_id="A", what="Gateway", owner="O", acceptance_criteria="c", rollback_plan="r",
                      acceptance_authority="Q", acceptance_evidence="e", target_date="", notes="", reopens="")
        findings = [None] + [a.evaluate_asset(record(asset_id="A", dependency=what, algorithm=name, purpose=purpose, sensitivity="high", exposure="external",
                                                     confidentiality_years=10, evidence_state=state))
                             for name, purpose, state, what in itertools.product(LATEST, sorted(a.PURPOSE), a.EVIDENCE_STATES, ("Gateway", "Other"))]
        seen = dict.fromkeys(("confirmed", "unconfirmed", "contradicted", "other issue"), 0)
        for start, use, accepted_on, gathered in itertools.product(("RSA-2048", "RSA", "3DES", "ML-KEM-1024"), (*sorted(a.PURPOSE), ""),
                                                                   ("2027-01-10", "2027-02-10"), ("2027-01-09", "2027-01-10", "2027-01-31")):
            row = {**signed, "starting_algorithm": start, "starting_purpose": use, "accepted_on": accepted_on}
            future = accepted_on > "2027-01-31"
            older = m.predates(row, gathered, today.isoformat())
            self.assertEqual(older, gathered == "2027-01-09" and not future)
            for f, status in itertools.product(findings, ("complete-within-scope", "incomplete", "not-recorded")):
                complete = status == "complete-within-scope"
                issues = m.check(row, f, today, complete, older)
                doubt = "" if issues else m.confirmation(row, f, status, older)
                against = bool(f) and not older and bool(m.contradiction(row, f))
                name, purpose = (f["algorithm"], f["purpose"]) if f else ("", "")
                vulnerable, accepted, _, _ = facts(name, purpose) if f else (False,) * 4
                listed = {**TABLE_I, **TABLE_I_SPECIFIC, HYBRID: KEY}.get(name)
                wrong_use = listed is not None and purpose in SPECIFIC and purpose != listed
                unchanged = bool(f) and name == start and not (name in TABLE_I and not wrong_use)
                should_confirm = (accepted and purpose == use and f["evidence_state"] in ("observed", "validated") and f["dependency"] == "Gateway"
                                  and complete and not older and not future)
                should_contradict = bool(f) and not older and (vulnerable or wrong_use or name in OUTDATED or name == "TLS 1.2" or unchanged)
                state = (start, use, accepted_on, gathered, name, purpose, f and f["evidence_state"], status)
                if (not issues and not doubt) != should_confirm or against != should_contradict:
                    self.fail(f"{state}: issues={issues} doubt={doubt!r}")
                if against and not any("Refresh the register" in x for x in issues):
                    self.fail(f"{state}: a contradiction was not reported")
                seen["contradicted" if against else "confirmed" if should_confirm else "unconfirmed" if doubt else "other issue"] += 1
        self.assertTrue(all(seen.values()), seen)
        if FULL:
            print("\nacceptance states", sum(seen.values()), seen)
