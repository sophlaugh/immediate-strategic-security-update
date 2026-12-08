import csv
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from contextlib import redirect_stderr
import io
from pqc_readiness.probes import inventory, tls_group_inventory
from pqc_readiness.cli import main
from pqc_readiness.assessment import FIELDS

class ReleaseRegressions(unittest.TestCase):
    def test_openssl_full_group_list(self):
        groups = ["group"+str(i) for i in range(45)] + ["X25519MLKEM768", "SecP384r1MLKEM1024"]
        result = subprocess.CompletedProcess([], 0, ":".join(groups), "")
        with patch("pqc_readiness.probes.shutil.which", return_value="installed"), patch("pqc_readiness.probes.run", return_value=(0, "version")), patch("pqc_readiness.probes.subprocess.run", return_value=result):
            self.assertEqual(inventory()["results"]["tls_client_groups"]["values"], groups)

    def test_libressl_zero_exit_stderr_only(self):
        # Observed on Apple LibreSSL 3.3.6, macOS 13.7.8, Intel.
        error = "openssl:Error: 'list' is an invalid command.\n\nStandard commands\nasn1parse ca certhash ciphers\n"
        result = subprocess.CompletedProcess([], 0, "", error)
        with patch("pqc_readiness.probes.shutil.which", return_value="/usr/bin/openssl"), patch("pqc_readiness.probes.run", return_value=(0, "LibreSSL 3.3.6")), patch("pqc_readiness.probes.subprocess.run", return_value=result):
            self.assertEqual(inventory()["results"]["tls_client_groups"], {"status": "unavailable", "values": []})

    def test_tls_groups_reject_ambiguous_or_invalid_output(self):
        for code, stdout, stderr in [(0, "", ""), (0, "  \r\n", ""), (0, "Standard commands\n", ""), (0, "X25519:MLKEM768", "Error: unsupported"), (1, "X25519", ""), (0, "X25519:�", "")]:
            with self.subTest(code=code, stdout=stdout, stderr=stderr), patch("pqc_readiness.probes.subprocess.run", return_value=subprocess.CompletedProcess([], code, stdout, stderr)):
                self.assertEqual(tls_group_inventory("openssl"), {"status": "unavailable", "values": []})

    def test_tls_groups_preserve_native_openssl_365_output(self):
        groups = "secp256r1:secp384r1:secp521r1:x25519:x448:brainpoolP256r1tls13:brainpoolP384r1tls13:brainpoolP512r1tls13:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192:MLKEM512:MLKEM768:MLKEM1024:SecP256r1MLKEM768:X25519MLKEM768:SecP384r1MLKEM1024".split(":")
        for output in (":".join(groups)+"\n", "\r\n".join(groups)+"\r\n"):
            with patch("pqc_readiness.probes.subprocess.run", return_value=subprocess.CompletedProcess([], 0, output, "")):
                self.assertEqual(tls_group_inventory("openssl"), {"status": "available", "values": groups})

    def test_tls_groups_missing_binary_and_timeout(self):
        for error in (FileNotFoundError(), subprocess.TimeoutExpired("openssl", 12)):
            with patch("pqc_readiness.probes.subprocess.run", side_effect=error):
                self.assertEqual(tls_group_inventory("openssl"), {"status": "unavailable", "values": []})

    def test_oversized_and_malformed_csv_controlled_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)/"bad.csv"
            for row in ['a,'+'x'*150000+',tls,RSA-2048,key-establishment,high,external,5,example,planned', 'a,"unterminated']:
                p.write_text(",".join(FIELDS)+"\n"+row+"\n", encoding="utf-8")
                stderr=io.StringIO()
                with redirect_stderr(stderr):
                    self.assertEqual(main(["assess","--input",str(p)]), 1)
                self.assertNotIn("Traceback",stderr.getvalue())
                self.assertIn("pqc-readiness:",stderr.getvalue())
