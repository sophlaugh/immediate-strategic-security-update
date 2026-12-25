"""Verify immutable public release or CI candidate bytes in a clean Python environment."""
import csv, hashlib, json, os, pathlib, platform, re, shutil, socket, subprocess, sys, tempfile, time, zipfile
from email.parser import BytesParser
from urllib.request import Request, urlopen
from pathlib import Path, PurePosixPath

VERSION=os.environ.get("PQC_RELEASE_VERSION","0.1.1")
MODE=os.environ.get("PQC_ARTIFACT_MODE","published")
# A release candidate can be tested, but only a final version can be published.
PATTERN=r"[0-9]+\.[0-9]+\.[0-9]+"+(r"(rc[0-9]+)?" if MODE=="candidate" else "")
if not re.fullmatch(PATTERN, VERSION) or MODE not in ("published","candidate"):
    raise SystemExit("Invalid version or artifact mode")
BASE=f"https://github.com/sophlaugh/immediate-strategic-security-update/releases/download/v{VERSION}/"
WHEEL=f"pqc_readiness-{VERSION}-py3-none-any.whl"
ZIP=f"Post-Quantum-Security-Transition-Toolkit-v{VERSION}.zip"
PDF="Post-Quantum-Security-Transition-White-Paper-Laughing.pdf"
MAN="SHA256SUMS.txt"
HISTORICAL_PIN={
 WHEEL:"e84bd5d957fe7b3a99ac5b7736af2fbc370a8e60f38e52156119f34caf1011dd",
 ZIP:"c3be9e9391552ee641766b6b227e938cec302b531ee9e97097be6eeb957e564e",
 PDF:"510138e86caa86397072f91473765aa366fcc35cb5fd9444fbd0ec9c4f4c0ee3",
 MAN:"3a810470a66be3b1a24fe7bfea5f89c026f94e69463abe13d634c7ef69e88b82",
}
PIN={}
ROOT=Path(os.environ.get("PQC_AUDIT_DIR") or tempfile.mkdtemp(prefix="pqc-release-")).resolve()
ROOT.mkdir(parents=True,exist_ok=True)
results=[]
def record(name,status,detail=""):
    results.append({"name":name,"status":status,"detail":str(detail)})
    print(f"{status}: {name} {detail}",flush=True)
def require(condition,message):
    if not condition: raise AssertionError(message)
def run(args,timeout=45,env=None):
    return subprocess.run([str(x) for x in args],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,encoding="utf-8",errors="replace",timeout=timeout,env=env)
def checked(args,timeout=120,env=None):
    r=run(args,timeout,env)
    require(r.returncode==0,f"{args[0]} exit={r.returncode}: {r.stderr[-1500:]}")
    return r.stdout
def digest(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def test(name,func):
    try: func(); record(name,"PASS")
    except Exception as e: record(name,"FAIL",f"{type(e).__name__}: {e}")
def unavailable(name,why,required):
    record(name,"FAIL" if required else "NOT_VERIFIED",why)
def finish():
    summary={"version":VERSION,"artifact_mode":MODE,"platform":platform.platform(),"machine":platform.machine(),"python":sys.version,"results":results}
    (ROOT/"audit-results.json").write_text(json.dumps(summary,indent=2),encoding="utf-8")
    print("REPORT:",ROOT/"audit-results.json")
    print("TOTAL:",{k:sum(x["status"]==k for x in results) for k in ("PASS","FAIL","NOT_VERIFIED")})
    if any(x["status"]=="FAIL" for x in results): return 1
    if any(x["status"]=="NOT_VERIFIED" for x in results): return 2
    return 0

def acquire():
    global PIN
    if MODE=="candidate" or VERSION!="0.1.1":
        pinfile=os.environ.get("PQC_PIN_FILE")
        require(pinfile,"explicit SHA-256 pin file required for candidate or new version")
        PIN=json.loads(Path(pinfile).read_text(encoding="utf-8"))
    else:
        PIN=HISTORICAL_PIN
    require(set(PIN)=={WHEEL,ZIP,PDF,MAN} and all(isinstance(h,str) and re.fullmatch(r"[0-9a-f]{64}",h) for h in PIN.values()),"invalid pin file")
    source=os.environ.get("PQC_ARTIFACT_DIR")
    if MODE=="candidate": require(source,"candidate artifact directory required; no public download fallback")
    expected = dict(PIN)
    if VERSION != "0.1.1":
        require(source, "accepted metadata directory required")
        for name in ("artifact-pins.json", "build-info.json"):
            expected[name] = digest(Path(source) / name)
    for name, h in expected.items():
        p = ROOT / name
        if MODE == "candidate":
            local = Path(source) / name
            require(local.is_file(), "missing candidate artifact: " + name)
            if p.resolve() != local.resolve():
                shutil.copyfile(local, p)
        else:
            for attempt in range(3):
                try:
                    req = Request(BASE + name, headers={"User-Agent": "PQC-release-independent-audit/1"})
                    with urlopen(req, timeout=90) as response:
                        require(response.geturl().startswith("https://"), "non-HTTPS redirect")
                        data = response.read(12 * 1024 * 1024 + 1)
                    require(len(data) <= 12 * 1024 * 1024, "download too large")
                    require(hashlib.sha256(data).hexdigest() == h, "pinned release digest mismatch: " + name)
                    p.write_bytes(data)
                    break
                except OSError:
                    if attempt == 2:
                        raise
                    time.sleep(2 ** attempt)
        require(digest(p) == h, "pinned release digest mismatch: " + name)
        record(MODE + " digest " + name, "PASS")
    manifest={}
    for line in (ROOT/MAN).read_text(encoding="utf-8").splitlines():
        m=re.fullmatch(r"([0-9a-f]{64}) [ *]([^/\\]+)",line)
        require(m and m[2] not in manifest,"bad manifest entry")
        manifest[m[2]]=m[1]
    require(manifest=={k:v for k,v in PIN.items() if k!=MAN},"manifest does not exactly cover pinned assets")
    pdf=(ROOT/PDF).read_bytes()
    require(pdf.startswith(b"%PDF-") and b"%%EOF" in pdf[-2048:],"invalid PDF signature or EOF")
    with zipfile.ZipFile(ROOT/ZIP) as z,zipfile.ZipFile(ROOT/WHEEL) as w:
        require(z.testzip() is None and w.testzip() is None,"archive CRC failure")
        prefix=f"pqc-readiness-{VERSION}/"
        seen=set()
        for info in z.infolist():
            name=info.filename; p=PurePosixPath(name)
            require(name.startswith(prefix) and not p.is_absolute() and ".." not in p.parts and "\\" not in name and ":" not in name and name not in seen,"unsafe ZIP member")
            require((info.external_attr>>16)&0o170000 != 0o120000,"ZIP symlink")
            seen.add(name)
        require(sum(x.file_size for x in z.infolist())<40*1024*1024,"ZIP exceeds expansion bound")
        for name in w.namelist():
            if name.startswith("pqc_readiness/") and name.endswith((".py",".json")):
                require(w.read(name)==z.read(prefix+"src/"+name),"wheel/ZIP source mismatch: "+name)
        meta=[n for n in w.namelist() if n.endswith(".dist-info/METADATA")]
        require(len(meta)==1,"wheel metadata missing")
        md=BytesParser().parsebytes(w.read(meta[0]))
        require(md["Version"]==VERSION and not md.get_all("Requires-Dist"),"unexpected wheel version or runtime dependencies")
        require(z.read(prefix+"docs/"+PDF)==(ROOT/PDF).read_bytes(),"standalone PDF differs from ZIP")
        z.extractall(ROOT)
    return ROOT/f"pqc-readiness-{VERSION}"

def main():
    expected=os.environ.get("PQC_EXPECT_ARCH")
    arch=platform.machine().lower()
    print("PLATFORM:",platform.platform(),"ARCH:",arch,"PYTHON:",sys.version,flush=True)
    if expected: require(arch in expected.lower().split(","),"unexpected actual Python architecture")
    archive=acquire()
    record("manifest, expanded ZIP, wheel metadata and PDF equality","PASS")
    if os.environ.get("PQC_CONTAINER")=="1":
        docker(archive)
        return finish()
    native=shutil.which("openssl")
    print("NATIVE OPENSSL PATH:",native)
    if native: print("NATIVE OPENSSL VERSION:",run([native,"version"]).stdout.strip())
    if platform.system()=="Darwin":
        preferred=os.environ.get("PQC_OPENSSL_BIN","")
        if not preferred:
            for candidate in ("/usr/local/opt/openssl@3/bin/openssl","/opt/homebrew/opt/openssl@3/bin/openssl"):
                if Path(candidate).is_file(): preferred=candidate;break
        if preferred:
            require(Path(preferred).is_file() and Path(preferred).name=="openssl","PQC_OPENSSL_BIN must identify openssl executable")
            # PATH directory makes the installed CLI select the same executable.
            os.environ["PATH"]=str(Path(preferred).parent)+os.pathsep+os.environ["PATH"]
    selected=shutil.which("openssl")
    print("SELECTED OPENSSL:",selected, "REALPATH:",str(Path(selected).resolve()) if selected else None)
    if selected: print("SELECTED OPENSSL VERSION:",run([selected,"version"]).stdout.strip())
    print("SSH:",shutil.which("ssh"),run(["ssh","-V"]).stderr.strip() if shutil.which("ssh") else "unavailable")
    (ROOT/"environment.json").write_text(json.dumps({"platform":platform.platform(),"machine":arch,"python":sys.version,"native_openssl":native,"native_version":run([native,"version"]).stdout.strip() if native else None,"selected_openssl":selected,"selected_version":run([selected,"version"]).stdout.strip() if selected else None,"ssh_path":shutil.which("ssh")},indent=2),encoding="utf-8")
    venv=ROOT/"clean-venv"
    checked([sys.executable,"-m","venv",venv])
    bin_dir=venv/("Scripts" if os.name=="nt" else "bin")
    py=bin_dir/("python.exe" if os.name=="nt" else "python")
    exe=bin_dir/("pqc-readiness.exe" if os.name=="nt" else "pqc-readiness")
    env={**os.environ,"PYTHONUTF8":"1","PYTHONIOENCODING":"utf-8"}
    env.pop("PYTHONPATH",None);env.pop("PYTHONHOME",None)
    checked([py,"-m","pip","--isolated","install","--no-index","--no-cache-dir",ROOT/WHEEL],env=env)
    checked([py,"-m","pip","--isolated","check"],env=env)
    require(checked([exe,"--version"],env=env).strip()==VERSION,"wrong CLI version")
    location=Path(checked([py,"-c","import pqc_readiness; print(pqc_readiness.__file__)"],env=env).strip()).resolve()
    require(location.is_relative_to(venv.resolve()),"package imported from outside clean venv")
    record("clean wheel installation, no index, dependency verification","PASS")
    def cli(*args,code=0,as_json=False,custom_env=None):
        r=run([exe,*args],env=custom_env or env)
        require(r.returncode==code,f"command {args[0]} exit {r.returncode} expected {code}: {r.stderr[-700:]} {r.stdout[-700:]}")
        require("Traceback (most recent call last)" not in r.stderr+r.stdout,"unhandled traceback")
        return json.loads(r.stdout) if as_json else r.stdout
    def inventory(custom_env,expected_executable):
        d=cli("inventory",as_json=True,custom_env=custom_env)
        label="native" if custom_env is not env else "selected"
        (ROOT/f"inventory-{label}.json").write_text(json.dumps(d,indent=2),encoding="utf-8")
        expected={"status":"unavailable","values":[]}
        if expected_executable:
            q=run([expected_executable,"list","-tls-groups"],env=custom_env)
            tokens=[x.strip() for line in q.stdout.splitlines() for x in line.split(":") if x.strip()]
            (ROOT/f"inventory-{label}-raw.json").write_text(json.dumps({"binary":expected_executable,"returncode":q.returncode,"stdout":q.stdout,"stderr":q.stderr},indent=2),encoding="utf-8")
            if q.returncode==0 and not q.stderr.strip() and tokens and all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*",x) for x in tokens):
                expected={"status":"available","values":tokens}
        require(d["results"]["tls_client_groups"]==expected,"TLS group inventory disagrees with native CLI (including unsupported zero-exit stderr)")
    # Baseline system LibreSSL (if different) is tested without replacing the selected CLI's PATH.
    if platform.system()=="Darwin" and Path("/usr/bin/openssl").is_file():
        native_env={**env,"PATH":"/usr/bin:"+env["PATH"]}
        test("macOS native crypto inventory",lambda:inventory(native_env,"/usr/bin/openssl"))
    test("selected crypto capability inventory",lambda:inventory(env,selected))
    def shipped_tests():
        checked([py,"-m","unittest","discover","-s",archive/"tests","-v"],env=env)
        checked([py,archive/"scripts/verify_resources.py"],env=env)
    test("shipped ZIP regression tests against installed wheel and public resource integrity",shipped_tests)
    sample=archive/"toolkit/examples/synthetic-cbom.csv"
    sample_crlf=ROOT/"sample CRLF with spaces.csv"
    sample_crlf.write_bytes(sample.read_text(encoding="utf-8").replace("\n","\r\n").encode("utf-8"))
    def reports():
        for p in (sample,sample_crlf):
            cb=cli("generate-cbom","--input",p,as_json=True)
            require(len(cb["assets"])==3,"CBOM not 3 records")
        out=ROOT/"assessment.json"
        cli("assess","--input",sample_crlf,"--output",out)
        d=json.loads(out.read_text(encoding="utf-8"))
        require([x["priority"] for x in d["findings"]]==["critical","high","medium"],"risk order")
        for fmt,ext in (("json","json"),("csv","csv"),("text","txt")):
            dest=ROOT/("report."+ext)
            cli("report","--input",out,"--format",fmt,"--output",dest)
            require(dest.stat().st_size>0,"empty report")
        require(json.loads((ROOT/"report.json").read_text(encoding="utf-8"))==d,"JSON export differs")
        with (ROOT/"report.csv").open(encoding="utf-8",newline="") as f:
            require(len(list(csv.DictReader(f)))==3,"CSV export wrong row count")
        require("PQC READINESS" in (ROOT/"report.txt").read_text(encoding="utf-8"),"text export invalid")
        before=digest(out)
        cli("assess","--input",sample,"--output",out,code=1)
        require(digest(out)==before,"existing report overwritten")
    test("CBOM LF/CRLF, assessment, JSON CSV TXT, overwrite guard",reports)
    def discovery_to_brief():
        found,cbom,judged=(ROOT/n for n in ("discovery.json","discovered.csv","discovered-assessment.json"))
        cli("discover","--root",archive/"toolkit/examples/sample-site","--authorized","--cbom",cbom,"--output",found)
        cli("assess","--input",cbom,"--discovery",found,"--output",judged)
        d=json.loads(judged.read_text(encoding="utf-8"))
        require(d["tool"]["version"]==VERSION and d["coverage"]["status"]=="complete-within-scope","assessment provenance or coverage")
        require((d["summary"]["records"],d["summary"]["quantum_vulnerable_with_evidence"],d["summary"]["quantum_vulnerable_unconfirmed"])==(15,10,1),"sample site totals")
        for audience in ("technical","management","external"):
            page=ROOT/f"brief-{audience}.html"
            cli("brief","--input",judged,"--audience",audience,"--output",page)
            require(VERSION in page.read_text(encoding="utf-8"),"brief does not name its version")
        if (archive/"src/pqc_readiness/migration.py").is_file():
            plan,state,bom=(ROOT/n for n in ("register.csv","progress.json","bom.cdx.json"))
            cli("register","--assessment",judged,"--output",plan)
            cli("progress","--register",plan,"--assessment",judged,"--output",state)
            cli("brief","--input",judged,"--progress",state,"--output",ROOT/"brief-progress.html")
            require(cli("compare","--before",judged,"--after",judged,as_json=True)["unchanged"]==15,"comparison with itself")
            cli("export-cyclonedx","--input",judged,"--output",bom)
            require(len(json.loads(bom.read_text(encoding="utf-8"))["components"])==15,"CycloneDX component count")
    if (archive/"toolkit/examples/sample-site").is_dir():
        test("discovery, assessment and brief from the installed wheel",discovery_to_brief)
    def invalid():
        header=sample.read_text(encoding="utf-8").splitlines()[0]
        for name,body in (("oversize",header+"\n"+'a,'+'x'*150000+',tls,RSA-2048,key-establishment,high,external,5,example,planned\n'),("malformed",header+'\na,"unterminated\n'),("header","bad,header\nx,y\n")):
            p=ROOT/(name+".csv");p.write_text(body,encoding="utf-8")
            cli("assess","--input",p,code=1)
        cli("verify-tls","localhost",code=2)
        cli("verify-ssh","localhost",code=2)
    test("oversized/malformed CSV and unauthorized probes",invalid)
    def integrity():
        root=archive/"docs/nsa"
        require(cli("verify-integrity","--manifest",root/"SHA256SUMS.txt","--root",root,as_json=True)["all_match"],"official PDFs integrity")
        fixture=ROOT/"integrity fixture with spaces";fixture.mkdir()
        f=fixture/"file.txt";f.write_bytes(b"original");h=digest(f)
        m=ROOT/"fixture-sums.txt";m.write_text(h+"  file.txt\n")
        require(cli("verify-integrity","--manifest",m,"--root",fixture,as_json=True)["all_match"],"positive integrity")
        f.write_bytes(b"modified")
        require(cli("verify-integrity","--manifest",m,"--root",fixture,code=2,as_json=True)["files"][0]["status"]=="mismatch","tamper misreported")
        f.unlink()
        require(cli("verify-integrity","--manifest",m,"--root",fixture,code=2,as_json=True)["files"][0]["status"]=="missing","missing misreported")
        for path in ("../file.txt","..\\file.txt",str(ROOT/"outside.txt")):
            m.write_text(h+"  "+path+"\n",encoding="utf-8")
            cli("verify-integrity","--manifest",m,"--root",fixture,code=1)
    test("integrity, corruption, missing and traversal",integrity)
    # Test transport using independent loopback-only fixtures, positive controls before negative.
    if not selected:
        unavailable("TLS real handshake","openssl missing",True)
    elif "LibreSSL" in run([selected,"version"]).stdout:
        unavailable("TLS real handshake","LibreSSL active; select a trusted OpenSSL >=3.5 for the real TLS fixture",True)
    else:
        test("TLS verified classical control and untrusted/wrong-name certificate rejection",lambda:tls_test(cli,selected,False))
        groups=run([selected,"list","-tls-groups"])
        if groups.returncode==0 and "X25519MLKEM768" in groups.stdout:
            test("TLS verified hybrid control and rejection",lambda:tls_test(cli,selected,True))
        else:
            unavailable("TLS hybrid control","OpenSSL lacks enumerated X25519MLKEM768",os.environ.get("PQC_REQUIRE_HYBRID","1")=="1")
    ssh_test(cli)
    return finish()

def freeport():
    with socket.socket() as s:
        s.bind(("127.0.0.1",0));return s.getsockname()[1]
def wait_server(proc,p,log):
    for _ in range(70):
        if proc.poll() is not None: raise RuntimeError("fixture exited: "+log.read_text(errors="replace")[-1000:])
        try:
            with socket.create_connection(("127.0.0.1",p),timeout=.2): return
        except OSError:time.sleep(.1)
    raise RuntimeError("fixture start timeout")
def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:proc.wait(timeout=5)
        except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=5)
def tls_test(cli,openssl,hybrid):
    with tempfile.TemporaryDirectory(prefix="tls-",dir=ROOT) as td:
        d=Path(td);crt=d/"cert.pem";key=d/"key.pem";p=freeport();log=d/"server.log"
        checked([openssl,"req","-x509","-newkey","rsa:2048","-nodes","-subj","/CN=localhost","-addext","subjectAltName=DNS:localhost","-days","1","-keyout",key,"-out",crt])
        group="X25519MLKEM768" if hybrid else "X25519";mode="hybrid" if hybrid else "classical"
        with log.open("wb") as stream:
            proc=subprocess.Popen([openssl,"s_server","-accept",f"127.0.0.1:{p}","-cert",str(crt),"-key",str(key),"-tls1_3","-groups",group,"-quiet"],stdin=subprocess.DEVNULL,stdout=stream,stderr=stream)
            try:
                wait_server(proc,p,log)
                args=["--authorized","--port",p,"--mode",mode]
                good=cli("verify-tls","localhost",*args,"--ca-file",crt,as_json=True)
                require(good["status"]==("HYBRID_VERIFIED" if hybrid else "CLASSICAL_VERIFIED") and good["certificate_and_identity_verified"],"positive TLS control failed")
                negatives={}
                for host,extra in (("localhost",[]),("127.0.0.1",["--ca-file",crt])):
                    bad=cli("verify-tls",host,*args,*extra,code=2,as_json=True)
                    require(bad["status"]=="NOT_VERIFIED" and not bad["certificate_and_identity_verified"],"invalid certificate accepted")
                    require(bad["reason"] in ("certificate_verification_failed","hostname_mismatch"),"unexpected failure reason: "+str(bad))
                    negatives["wrong_identity" if extra else "untrusted_certificate"]=bad
                (ROOT/("tls-hybrid.json" if hybrid else "tls-classical.json")).write_text(json.dumps({"positive":good,**negatives},indent=2),encoding="utf-8")
            finally:stop(proc)
def ssh_test(cli):
    required=os.environ.get("PQC_REQUIRE_SSH","1")=="1"
    sshd=shutil.which("sshd") or ("/usr/sbin/sshd" if Path("/usr/sbin/sshd").is_file() else None)
    if os.name=="nt" and not sshd:
        candidate=Path(os.environ.get("WINDIR","C:/Windows"))/"System32/OpenSSH/sshd.exe"
        if candidate.is_file():sshd=str(candidate)
    if not sshd or not shutil.which("ssh-keygen") or not shutil.which("ssh"):
        unavailable("SSH pinned-host loopback","OpenSSH server/client not provisioned",required);return
    def fixture():
        # Do not enable or reconfigure a machine's SSH service.
        with tempfile.TemporaryDirectory(prefix="ssh-",dir=ROOT) as td:
            d=Path(td);key=d/"key";wrong=d/"other";p=freeport();cfg=d/"sshd_config";log=d/"server.log"
            for k in (key,wrong): checked(["ssh-keygen","-q","-t","ed25519","-N","","-f",k])
            cfg.write_text(f'Port {p}\nListenAddress 127.0.0.1\nHostKey "{key.as_posix()}"\nPidFile "{(d/"sshd.pid").as_posix()}"\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication no\nPermitRootLogin no\nAllowTcpForwarding no\nPermitTTY no\n'+("UsePAM no\n" if os.name!="nt" else "")+'KexAlgorithms curve25519-sha256\n',encoding="utf-8")
            cmd=[sshd,"-D","-e","-f",str(cfg)]
            if os.environ.get("PQC_USE_SUDO")=="1" and os.name!="nt":cmd=["sudo","-n",*cmd]
            with log.open("wb") as stream:
                proc=subprocess.Popen(cmd,stdout=stream,stderr=stream)
                try:
                    wait_server(proc,p,log)
                    good=d/"known_hosts";bad=d/"wrong_hosts"
                    for f,k in ((good,key),(bad,wrong)):
                        pub=k.with_suffix(".pub").read_text().split();f.write_text(f"[127.0.0.1]:{p} {pub[0]} {pub[1]}\n")
                    args=["--authorized","--port",p]
                    verified=cli("verify-ssh","127.0.0.1",*args,"--known-hosts",good,as_json=True)
                    require(verified["status"]=="CLASSICAL_VERIFIED" and verified["host_key_verified"],"positive pinned-key SSH control failed")
                    rejected=cli("verify-ssh","127.0.0.1",*args,"--known-hosts",bad,code=2,as_json=True)
                    require(rejected["status"]=="NOT_VERIFIED" and not rejected["host_key_verified"] and rejected["reason"]=="host_key_verification_failed","mismatched host key rejection not established")
                    (ROOT/"ssh-evidence.json").write_text(json.dumps({"positive":verified,"negative":rejected},indent=2),encoding="utf-8")
                finally:stop(proc)
    try:fixture();record("SSH positive pinned host key and mismatch rejection","PASS")
    except Exception as e:
        # A failed positive control is not a successful negative security test.
        unavailable("SSH pinned-host loopback",f"{type(e).__name__}: {e}",required)
def docker(archive):
    require(shutil.which("docker"),"Docker unavailable")
    checked(["docker","pull","python:3.13-slim-trixie"],timeout=240)
    base=checked(["docker","image","inspect","--format","{{index .RepoDigests 0}}","python:3.13-slim-trixie"]).strip()
    require(re.search(r"@sha256:[0-9a-f]{64}$",base),"base digest absent")
    print("BASE DIGEST:",base)
    image=f"pqc-audit-local:{VERSION}"
    checked(["docker","build","--build-arg","BASE_IMAGE="+base,"--build-arg","SOURCE_REVISION="+os.environ.get("PQC_SOURCE_REVISION","8d3f333b700cdd5221ed0430bea60b21803cb772"),"-t",image,archive],timeout=600)
    flags=["docker","run","--rm","--network","none","--cap-drop","ALL","--security-opt","no-new-privileges","--read-only","--tmpfs","/tmp:rw,nosuid,nodev"]
    require(checked(flags+[image,"--version"]).strip()==VERSION,"wrong container version")
    require(checked(flags+["--entrypoint","id",image,"-u"]).strip()=="10001","container not non-root")
    checked(flags+[image,"inventory"])
    checked(flags+[image,"assess","--input","/opt/pqc/examples/synthetic-cbom.csv"])
    checked(flags+["--entrypoint","python","--mount",f"type=bind,src={archive},dst=/acceptance,readonly",image,"-m","unittest","discover","-s","/acceptance/tests","-v"])
    record("Docker built from verified distribution ZIP, no registry write, non-root offline smoke","PASS")

if __name__=="__main__":
    try:sys.exit(main())
    except Exception as e:
        record("fatal audit prerequisite","FAIL",f"{type(e).__name__}: {e}")
        sys.exit(finish())
