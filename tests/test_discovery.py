import base64
import json
import os
from pathlib import Path
import tempfile
import unittest
from pqc_readiness import assessment as a, cnsa, discovery as d
from pqc_readiness.cli import main

SITE = Path(__file__).resolve().parents[1] / "toolkit/examples/sample-site"
MARK = "-----BEGIN {}PRIVATE KEY-----"

class CnsaTest(unittest.TestCase):
    def test_statuses(self):
        for name, status in (("ML-KEM-1024", "cnsa-2.0-parameter"), ("ML-DSA-87", "cnsa-2.0-parameter"),
                             ("ML-KEM-768", "pqc-other-parameter"), ("X25519MLKEM768", "pqc-other-parameter"),
                             ("SLH-DSA", "pqc-other-parameter"), ("SecP384r1MLKEM1024", "hybrid-review"),
                             ("LMS", "restricted-use"), ("SHA3-384", "restricted-use"), ("SHA3-512", "restricted-use"), ("RSA-3072", "cnsa-1.0-interim"),
                             ("RSA-2048", "replace"), ("RSA", "size-unknown"), ("ECDSA", "size-unknown"), ("TLS 1.2", "protocol-upgrade"), ("DH-2048", "replace"), ("DH-4096", "cnsa-1.0-interim"),
                             ("P-384", "cnsa-1.0-interim"), ("P-256", "replace"), ("Ed25519", "replace"),
                             ("TLS 1.0", "legacy"), ("AES-128", "not-listed"), ("", "undetermined"), ("ROT13", "undetermined")):
            with self.subTest(name=name):
                self.assertEqual(cnsa.judge(name)["status"], status)

class DiscoveryTest(unittest.TestCase):
    def scan(self, files):
        with tempfile.TemporaryDirectory() as tmp:
            for name, content in files.items():
                (Path(tmp) / name).write_bytes(content if isinstance(content, bytes) else content.encode())
            return d.discover(tmp)

    def test_sample_site(self):
        seen = {(f["location"], f["algorithm"]) for f in d.discover(SITE)["findings"]}
        self.assertEqual(seen, {
            ("gateway/portal.pem", "RSA-2048"), ("gateway/internal-ca.pem", "P-384"), ("telemetry/pilot.pem", "ML-DSA-87"),
            ("gateway/nginx.conf", "TLS 1.0"), ("gateway/nginx.conf", "X25519MLKEM768"), ("gateway/nginx.conf", "X25519"),
            ("gateway/nginx.conf", "P-256"), ("remote-access/sshd_config", "mlkem768x25519-sha256"),
            ("remote-access/sshd_config", "X25519"), ("remote-access/sshd_config", "DH-2048"),
            ("remote-access/sshd_config", "Ed25519"), ("remote-access/sshd_config", "RSA"),
            ("remote-access/operators.pub", "RSA-3072"), ("remote-access/operators.pub", "Ed25519"),
            ("telemetry/sign_readings.py", "RSA")})

    def test_certificate_facts(self):
        text = (SITE / "gateway/portal.pem").read_text()
        der = base64.b64decode("".join(text.splitlines()[1:-1]))
        facts = d.parse_certificate(der)
        self.assertEqual((facts["algorithm"], facts["signed_with"], facts["digest"], facts["self_issued"]),
                         ("RSA-2048", "ECDSA", "SHA-256", False))
        for cut in range(0, len(der), 7):
            with self.subTest(cut=cut), self.assertRaises((ValueError, IndexError)):
                d.parse_certificate(der[:cut])

    def test_private_key_content_is_never_reported(self):
        secret = "MIIEsecretmaterial0123456789"
        result = self.scan({"server.key": MARK.format("RSA ") + "\n" + secret + "\n"})
        self.assertEqual([(f["kind"], f["algorithm"]) for f in result["findings"]], [("private key file", "RSA")])
        self.assertNotIn(secret, json.dumps(result))

    def test_comments_removals_and_bad_input(self):
        result = self.scan({"sshd_config": "#KexAlgorithms curve25519-sha256\nKexAlgorithms -diffie-hellman-group14-sha256\n",
                            "app.py": "# rsa.generate_private_key()\n", "empty.crt": b"", "junk.der": b"\x30\x84\xff\xff",
                            "nginx.conf": "ssl_protocols TLSv1.2 TLSv1.3; # not TLSv1\n", "store.jks": b"\xfe\xed"})
        self.assertEqual({(f["location"], f["algorithm"]) for f in result["findings"]}, {("junk.der", ""), ("store.jks", "")})

    @unittest.skipUnless(hasattr(os, "symlink") and os.name != "nt", "needs symbolic links")
    def test_links_are_not_followed(self):
        with tempfile.TemporaryDirectory() as outside, tempfile.TemporaryDirectory() as root:
            (Path(outside) / "a.key").write_text(MARK.format("EC "))
            os.symlink(outside, Path(root) / "folder")
            os.symlink(Path(outside) / "a.key", Path(root) / "a.key")
            result = d.discover(root)
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["counts"]["links_and_special"], 2)

class WorkflowTest(unittest.TestCase):
    def test_discover_assess_brief(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cbom, found, judged, page = (str(root / n) for n in ("cbom.csv", "found.json", "assessment.json", "brief.html"))
            with self.assertRaises(SystemExit):
                main(["discover", "--root", str(SITE)])
            self.assertEqual(main(["discover", "--root", str(SITE), "--authorized", "--owner", "<b>Ops</b>", "--exposure", "external",
                                   "--sensitivity", "critical", "--confidentiality-years", "20", "--cbom", cbom, "--output", found]), 0)
            self.assertEqual(len(a.read_inventory(cbom)), 15)
            self.assertEqual(main(["assess", "--input", cbom, "--output", judged]), 0)
            self.assertEqual(main(["brief", "--input", judged, "--output", page]), 0)
            html = Path(page).read_text(encoding="utf-8")
            self.assertIn("&lt;b&gt;Ops", html)
            self.assertNotIn("<b>Ops", html)
            self.assertNotIn("<script", html)
            self.assertEqual(main(["brief", "--input", judged, "--output", page]), 1)
            self.assertEqual(main(["brief", "--input", found, "--output", str(root / "other.html")]), 1)

if __name__ == "__main__":
    unittest.main()
