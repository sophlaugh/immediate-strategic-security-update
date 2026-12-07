"""Loopback-only verification; skips when local OpenSSL lacks ML-KEM."""
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from pqc_readiness.probes import tls, run

@unittest.skipUnless(shutil.which("openssl") and "X25519MLKEM768" in run(["openssl", "list", "-tls-groups"])[1],
                     "local OpenSSL does not advertise the hybrid TLS group")
class LoopbackTLS(unittest.TestCase):
    def test_verified_hybrid_and_wrong_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            cert, key = Path(directory)/"cert.pem", Path(directory)/"key.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                            "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                            "-days", "1", "-keyout", str(key), "-out", str(cert)],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            proc = subprocess.Popen(["openssl", "s_server", "-accept", f"127.0.0.1:{port}",
                                     "-cert", str(cert), "-key", str(key), "-tls1_3",
                                     "-groups", "X25519MLKEM768", "-quiet"],
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                for _ in range(40):
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=.2):
                            break
                    except OSError:
                        time.sleep(.1)
                good = tls("localhost", port, "hybrid", 8, cert)
                self.assertEqual(good["status"], "HYBRID_VERIFIED", good)
                bad = tls("127.0.0.1", port, "hybrid", 8, cert)
                self.assertEqual(bad["status"], "NOT_VERIFIED", bad)
                self.assertFalse(bad["certificate_and_identity_verified"])
            finally:
                proc.terminate()
                proc.wait(timeout=5)
