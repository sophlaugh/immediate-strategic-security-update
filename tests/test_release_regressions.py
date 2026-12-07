import csv
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from contextlib import redirect_stderr
import io
from pqc_readiness.probes import inventory
from pqc_readiness.cli import main
from pqc_readiness.assessment import FIELDS

class ReleaseRegressions(unittest.TestCase):
    def test_openssl_full_group_list(self):
        groups = ["group"+str(i) for i in range(45)] + ["X25519MLKEM768", "SecP384r1MLKEM1024"]
        with patch("pqc_readiness.probes.shutil.which", return_value="installed"), patch("pqc_readiness.probes.run", return_value=(0, ":".join(groups))):
            self.assertEqual(inventory()["results"]["tls_client_groups"]["values"], groups)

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
