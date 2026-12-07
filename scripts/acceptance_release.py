#!/usr/bin/env python3
"""Black-box acceptance tests using an installed wheel, never importing checkout source."""
import csv
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
VERSION = os.environ.get("PQC_EXPECT_VERSION", "0.1.1")
CLI = [sys.executable, "-m", "pqc_readiness"]

def invoke(*args):
    return subprocess.run(CLI + list(map(str, args)), capture_output=True, text=True, timeout=30)

def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]

def wait_server(proc, p):
    for _ in range(80):
        if proc.poll() is not None:
            raise RuntimeError("test server exited")
        try:
            with socket.create_connection(("127.0.0.1", p), timeout=.2):
                return
        except OSError:
            time.sleep(.1)
    raise RuntimeError("test server did not start")

class Acceptance(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="pqc acceptance ")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def call(self, *args, code=0):
        r = invoke(*args)
        self.assertEqual(r.returncode, code, (args, r.stdout, r.stderr))
        self.assertNotIn("Traceback", r.stderr)
        return r

    def data(self, *args, code=0):
        return json.loads(self.call(*args, code=code).stdout)

    def test_cli_entry_and_help(self):
        self.assertEqual(self.call("--version").stdout.strip(), VERSION)
        for cmd in ("inventory","generate-cbom","assess","report","verify-integrity","verify-tls","verify-ssh"):
            self.assertIn("usage:", self.call(cmd,"--help").stdout)

    def test_inventory(self):
        data = self.data("inventory")
        self.assertEqual(data["kind"],"inventory")
        if shutil.which("openssl"):
            actual = subprocess.run(["openssl","list","-tls-groups"],capture_output=True,text=True)
            if actual.returncode == 0:
                expected = [g.strip() for line in actual.stdout.splitlines() for g in line.split(":") if g.strip()]
                self.assertEqual(data["results"]["tls_client_groups"]["values"],expected)

    def test_cbom_assessment_and_exports(self):
        sample = ROOT/"toolkit/examples/synthetic-cbom.csv"
        cbom=self.data("generate-cbom","--input",sample)
        self.assertEqual(len(cbom["assets"]),3)
        out=self.root/"assessment.json"
        self.call("assess","--input",sample,"--output",out)
        result=json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual([r["priority"] for r in result["findings"]],["critical","high","medium"])
        self.assertEqual(self.data("report","--input",out,"--format","json"),result)
        self.assertEqual(len(list(csv.DictReader(self.call("report","--input",out,"--format","csv").stdout.splitlines()))),3)
        self.assertIn("PQC READINESS",self.call("report","--input",out,"--format","text").stdout)
        self.call("assess","--input",sample,"--output",out,code=1)
        self.assertEqual(json.loads(out.read_text(encoding="utf-8")),result)

    def test_integrity_and_failure(self):
        root=ROOT/"docs/nsa"
        self.assertTrue(self.data("verify-integrity","--manifest",root/"SHA256SUMS.txt","--root",root)["all_match"])
        f=self.root/"file.txt"; f.write_bytes(b"original")
        digest=hashlib.sha256(f.read_bytes()).hexdigest()
        m=self.root/"sums.txt"; m.write_text(digest+"  file.txt\n")
        self.assertTrue(self.data("verify-integrity","--manifest",m,"--root",self.root)["all_match"])
        f.write_bytes(b"modified")
        self.assertEqual(self.data("verify-integrity","--manifest",m,"--root",self.root,code=2)["files"][0]["status"],"mismatch")
        f.unlink()
        self.assertEqual(self.data("verify-integrity","--manifest",m,"--root",self.root,code=2)["files"][0]["status"],"missing")
        m.write_text(digest+"  ../file.txt\n")
        self.call("verify-integrity","--manifest",m,"--root",self.root,code=1)

    def test_invalid_and_unauthorized(self):
        self.call("verify-tls","localhost",code=2)
        self.call("verify-ssh","localhost",code=2)
        self.call("verify-tls","https://localhost","--authorized",code=1)
        self.call("verify-tls","localhost","--port","0","--authorized",code=1)
        self.call("verify-tls","localhost","--timeout","0","--authorized",code=1)
        bad=self.root/"bad.csv";bad.write_text("invalid,header\nx,y\n")
        self.call("generate-cbom","--input",bad,code=1)
        sample=(ROOT/"toolkit/examples/synthetic-cbom.csv").read_text(encoding="utf-8").splitlines()
        bad.write_text(sample[0]+"\n"+sample[1]+"\n"+sample[1]+"\n",encoding="utf-8")
        self.call("assess","--input",bad,code=1)
        bad.write_text(sample[0]+"\n"+'a,'+'x'*150000+',tls,RSA-2048,key-establishment,high,external,5,example,planned\n',encoding="utf-8")
        self.call("assess","--input",bad,code=1)

    def test_tls_real(self):
        if not shutil.which("openssl"):
            self.skipTest("OpenSSL not installed")
        groups=subprocess.run(["openssl","list","-tls-groups"],capture_output=True,text=True)
        if "X25519MLKEM768" not in groups.stdout:
            if os.environ.get("PQC_REQUIRE_TLS")=="1": self.fail("required hybrid OpenSSL group missing")
            self.skipTest("installed OpenSSL has no hybrid group")
        cert=self.root/"cert.pem"; key=self.root/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-subj","/CN=localhost","-addext","subjectAltName=DNS:localhost","-days","1","-keyout",str(key),"-out",str(cert)],check=True,capture_output=True)
        for group,mode,status in (("X25519MLKEM768","hybrid","HYBRID_VERIFIED"),("X25519","classical","CLASSICAL_VERIFIED")):
            p=port()
            server=subprocess.Popen(["openssl","s_server","-accept",f"127.0.0.1:{p}","-cert",str(cert),"-key",str(key),"-tls1_3","-groups",group,"-quiet"],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            try:
                wait_server(server,p)
                args=["--authorized","--port",p,"--mode",mode,"--ca-file",cert]
                self.assertEqual(self.data("verify-tls","localhost",*args)["status"],status)
                self.assertEqual(self.data("verify-tls","127.0.0.1",*args,code=2)["status"],"NOT_VERIFIED")
                self.assertEqual(self.data("verify-tls","localhost","--authorized","--port",p,"--mode",mode,code=2)["status"],"NOT_VERIFIED")
            finally:
                server.terminate();server.wait(timeout=5)

    def test_ssh_real(self):
        # Explicitly enabled only by a controlled Linux CI runner with OpenSSH server.
        if os.environ.get("PQC_REQUIRE_SSH")!="1":
            self.skipTest("isolated SSH server not provisioned")
        sshd=shutil.which("sshd") or "/usr/sbin/sshd"
        key=self.root/"host_key"; wrong=self.root/"wrong_key"
        for k in (key,wrong):
            subprocess.run(["ssh-keygen","-q","-t","ed25519","-N","","-f",str(k)],check=True)
        p=port()
        cfg=self.root/"sshd_config"
        cfg.write_text(f'Port {p}\nListenAddress 127.0.0.1\nHostKey "{key}"\nPidFile "{self.root/"sshd.pid"}"\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication no\nPermitRootLogin no\nAllowTcpForwarding no\nPermitTTY no\nUsePAM no\nKexAlgorithms mlkem768x25519-sha256\n',encoding="utf-8")
        server=subprocess.Popen(["sudo","-n",sshd,"-D","-e","-f",str(cfg)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            wait_server(server,p)
            good=self.root/"known_hosts";bad=self.root/"wrong_hosts"
            for f,k in ((good,key),(bad,wrong)):
                pub=k.with_suffix(".pub").read_text().split()
                f.write_text(f"[127.0.0.1]:{p} {pub[0]} {pub[1]}\n")
            args=["--authorized","--port",p,"--mode","hybrid"]
            self.assertEqual(self.data("verify-ssh","127.0.0.1",*args,"--known-hosts",good)["status"],"HYBRID_VERIFIED")
            self.assertEqual(self.data("verify-ssh","127.0.0.1",*args,"--known-hosts",bad,code=2)["status"],"NOT_VERIFIED")
        finally:
            server.terminate();server.wait(timeout=5)

if __name__=="__main__":
    unittest.main(verbosity=2)
