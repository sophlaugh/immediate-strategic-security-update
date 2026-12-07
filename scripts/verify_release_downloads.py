"""Retrieve public release assets, verify digests, install the exact wheel, and run acceptance tests."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import sys
import tempfile
import urllib.request
import zipfile

ROOT=Path(__file__).resolve().parents[1]
REPO="sophlaugh/immediate-strategic-security-update"
VERSION="0.1.1"
TAG="v"+VERSION
WHEEL=f"pqc_readiness-{VERSION}-py3-none-any.whl"
ZIP=f"Post-Quantum-Security-Transition-Toolkit-{TAG}.zip"
PDF="Post-Quantum-Security-Transition-White-Paper-Laughing.pdf"
MANIFEST="SHA256SUMS.txt"
NAMES={WHEEL,ZIP,PDF,MANIFEST}

def download(url):
    req=urllib.request.Request(url,headers={"User-Agent":"pqc-release-acceptance/0.1","Accept":"application/vnd.github+json" if "api.github.com" in url else "*/*"})
    with urllib.request.urlopen(req,timeout=90) as response:
        return response.read(20*1024*1024+1)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def main():
    metadata=os.environ.get("PQC_RELEASE_METADATA_FILE")
    release=json.loads(Path(metadata).read_text(encoding="utf-8") if metadata else download(f"https://api.github.com/repos/{REPO}/releases/tags/{TAG}"))
    assert release["tag_name"]==TAG
    assert not release["draft"] and not release["prerelease"]
    assets={a["name"]:a for a in release["assets"]}
    assert set(assets)==NAMES
    with tempfile.TemporaryDirectory(prefix="pqc-download-") as tmp:
        root=Path(tmp)
        for name in sorted(NAMES):
            a=assets[name]
            expected_url=f"https://github.com/{REPO}/releases/download/{TAG}/{name}"
            assert a["browser_download_url"]==expected_url
            data=download(expected_url)
            assert len(data)==a["size"] and sha(data)==a["digest"].removeprefix("sha256:"),name
            (root/name).write_bytes(data)
            print("PASS published asset digest:",name,flush=True)
        checks={}
        for line in (root/MANIFEST).read_text().splitlines():
            digest,name=line.split(maxsplit=1)
            checks[name.lstrip("*")]=digest
        assert set(checks)==NAMES-{MANIFEST}
        assert all(sha((root/name).read_bytes())==digest for name,digest in checks.items())
        with zipfile.ZipFile(root/ZIP) as z, zipfile.ZipFile(root/WHEEL) as w:
            assert z.testzip() is None and w.testzip() is None
            prefix=f"pqc-readiness-{VERSION}/"
            seen=set()
            for member in z.infolist():
                path=PurePosixPath(member.filename)
                assert member.filename.startswith(prefix) and not path.is_absolute() and ".." not in path.parts and "\\" not in member.filename
                assert member.filename not in seen
                seen.add(member.filename)
            for name in w.namelist():
                if name.startswith("pqc_readiness/") and name.endswith(".py"):
                    assert w.read(name)==z.read(prefix+"src/"+name)
            assert z.read(prefix+"docs/"+PDF)==(root/PDF).read_bytes()
            z.extractall(root)
        print("PASS ZIP/wheel consistency and standalone PDF equality",flush=True)
        archive=root/f"pqc-readiness-{VERSION}"
        subprocess.run([sys.executable, str(archive/"scripts/verify_resources.py")],check=True)
        subprocess.run([sys.executable,"-m","venv",str(root/"venv")],check=True)
        binpath=root/"venv"/("Scripts" if os.name=="nt" else "bin")
        python=binpath/("python.exe" if os.name=="nt" else "python")
        cli=binpath/("pqc-readiness.exe" if os.name=="nt" else "pqc-readiness")
        subprocess.run([str(python),"-m","pip","install","--no-index","--no-deps",str(root/WHEEL)],check=True)
        assert subprocess.check_output([str(cli),"--version"],text=True).strip()==VERSION
        subprocess.run([str(python),"-m","unittest","discover","-s",str(archive/"tests"),"-v"],check=True,cwd=root)
        subprocess.run([str(python),str(archive/"scripts/acceptance_release.py")],check=True,cwd=root,env={**os.environ,"PQC_EXPECT_VERSION":VERSION})
        print("PASS installed public release acceptance",flush=True)

if __name__=="__main__":
    main()
