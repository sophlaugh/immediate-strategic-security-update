import csv
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from pqc_readiness import assessment as a, probes as p
from pqc_readiness.cli import main, report, csv_safe

class ProbeTest(unittest.TestCase):
    def test_hybrid_tls(self):
        log = "New, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256\nNegotiated TLS1.3 group: X25519MLKEM768\nVerify return code: 0 (ok)\nPeer signature type: rsa_pss_rsae_sha256"
        self.assertEqual(p.parse_tls(0, log)["status"], "HYBRID_VERIFIED")
        self.assertFalse(p.parse_tls(1, log)["certificate_and_identity_verified"])
        self.assertEqual(p.parse_tls(0, log.replace("Verify return code: 0 (ok)", ""))["status"], "NOT_VERIFIED")
        self.assertEqual(p.parse_tls(0, log.replace("X25519MLKEM768", "OtherNewGroup"))["status"], "UNKNOWN_GROUP_VERIFIED")
    def test_classical_tls(self):
        log = "New, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256\nPeer Temp Key: X25519, 253 bits\nVerify return code: 0 (ok)"
        self.assertEqual(p.parse_tls(0, log)["status"], "CLASSICAL_VERIFIED")
    def test_ssh_evidence(self):
        log = "debug1: kex: algorithm: mlkem768x25519-sha256\ndebug1: kex: host key algorithm: ssh-ed25519\nHost 'example.com' is known and matches the ED25519 host key.\ndebug1: SSH2_MSG_NEWKEYS received"
        self.assertEqual(p.parse_ssh(255, log)["status"], "HYBRID_VERIFIED")
        self.assertEqual(p.parse_ssh(255, log.replace("SSH2_MSG_NEWKEYS received", ""))["status"], "NOT_VERIFIED")
        self.assertEqual(p.parse_ssh(255, log.replace("is known and matches", "does not match"))["status"], "NOT_VERIFIED")
    def test_host_validation(self):
        for h in ("-oProxyCommand=bad", "https://example.com", "a/b", "a..b", "host:443", "a b", ""):
            with self.subTest(h=h), self.assertRaises(ValueError):
                p.endpoint(h, 443)
        self.assertEqual(p.endpoint("::1", 443), ("::1", True))
        self.assertEqual(p.endpoint("Example.COM", 443), ("example.com", False))
    @patch("pqc_readiness.probes.run", return_value=(1, "certificate verify failed"))
    def test_tls_argv(self, mock):
        result = p.tls("example.com", mode="hybrid")
        argv = mock.call_args.args[0]
        self.assertIn("-verify_return_error", argv)
        self.assertIn("-verify_hostname", argv)
        self.assertIn("-groups", argv)
        self.assertEqual(result["status"], "NOT_VERIFIED")
    @patch("pqc_readiness.probes.run", return_value=(255, ""))
    def test_ssh_argv(self, mock):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "hosts"
            path.write_text("test")
            p.ssh("example.com", path)
        argv = mock.call_args.args[0]
        for arg in ("StrictHostKeyChecking=yes", "PubkeyAuthentication=no", "PasswordAuthentication=no",
                    "IdentityAgent=none", "UpdateHostKeys=no", "-N"):
            self.assertIn(arg, argv)
    def test_authorization_required(self):
        with self.assertRaises(SystemExit):
            main(["verify-tls", "example.com"])

class AssessmentTest(unittest.TestCase):
    def make_csv(self, root, rows):
        f = root / "inventory.csv"
        with f.open("w", newline="") as stream:
            w = csv.writer(stream); w.writerow(a.FIELDS); w.writerows(rows)
        return f
    def test_assessment_and_duplicate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            row = ["A", "ops", "tls", "RSA-2048", "key-establishment", "critical", "external", "15", "lab", "planned"]
            f = self.make_csv(root, [row])
            self.assertEqual(a.assess(f)["findings"][0]["priority"], "critical")
            self.assertEqual(a.generate_cbom(f)["assets"][0]["confidentiality_years"], 15)
            f = self.make_csv(root, [row, row])
            with self.assertRaises(ValueError): a.read_inventory(f)
    def test_unknown_evidence_floor(self):
        row = dict(zip(a.FIELDS, ["B","", "","","unknown","low","isolated",None,"","unknown"]), evidence_state="unknown")
        self.assertEqual(a.evaluate_asset(row)["priority"], "high")
    def test_hash_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); target = root / "file.txt"; target.write_text("data")
            digest = hashlib.sha256(target.read_bytes()).hexdigest()
            m = root / "sum.txt"; m.write_text(digest + "  file.txt\n")
            self.assertTrue(a.integrity(m, root)["all_match"])
            target.write_text("changed")
            self.assertFalse(a.integrity(m, root)["all_match"])
            m.write_text(digest + "  ../file.txt\n")
            with self.assertRaises(ValueError): a.integrity(m, root)
    def test_report_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            f = root/"in.json"; f.write_text(json.dumps({"kind":"assessment","findings":[{"asset_id":"=1+1"}]}))
            out = root/"out.csv"; report(f, "csv", out)
            self.assertIn("'=1+1",out.read_text())
            with self.assertRaises(FileExistsError): report(f,"csv",out)
        self.assertEqual(csv_safe("=cmd"), "'=cmd")

if __name__ == "__main__":
    unittest.main()
