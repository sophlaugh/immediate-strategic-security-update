#!/usr/bin/env python3
"""Unauthenticated, bounded public-endpoint transport diagnostics. No secrets or configuration changes."""
import os, re, shutil, socket, subprocess, tempfile
from pathlib import Path
from datetime import datetime, timezone

OPENSSL = os.environ.get("PQC_OPENSSL", "openssl")
HYBRIDS = "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024"
CLASSICAL = "X25519:P-256:P-384"
ENDPOINTS = ("github.com", "api.github.com", "raw.githubusercontent.com", "codeload.github.com")

def execute(args, seconds=12):
    try:
        p = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True, errors="replace", timeout=seconds)
        return p.returncode, p.stdout
    except subprocess.TimeoutExpired:
        return 124, "TIMEOUT"
    except OSError as exc:
        return 127, str(exc)

def match(pattern, text):
    m = re.search(pattern, text, re.M)
    return m.group(1).strip() if m else ""

def tls(host, label, groups=None):
    args = [OPENSSL, "s_client", "-connect", host+":443", "-servername", host,
            "-tls1_3", "-verify_hostname", host, "-verify_return_error", "-no_ign_eof"]
    if groups:
        args += ["-groups", groups]
    code, log = execute(args)
    group = match(r"^Negotiated TLS1\.3 group:\s*(.+)$", log)
    # OpenSSL reports classical TLS 1.3 groups as Peer Temp Key instead.
    if not group:
        group = match(r"^(?:Peer|Server) Temp Key:\s*(.+)$", log)
    cipher = match(r"^New, TLSv1\.3, Cipher is\s*(.+)$", log)
    verified = "Verify return code: 0 (ok)" in log
    sig = match(r"^Peer signature type:\s*(.+)$", log)
    if code == 0 and group and cipher and cipher != "(NONE)" and verified:
        category = "HYBRID_VERIFIED" if "MLKEM" in group.upper() else "CLASSICAL_VERIFIED"
        print(f"TLS {host} {label}: {category}; group={group}; cipher={cipher}; certificate+hostname=OK; peer_signature={sig or 'not reported'}", flush=True)
        return category
    error = next((line.strip() for line in log.splitlines() if any(q in line.lower() for q in ("error:", "timeout", "connection refused", "name resolution", "connect:errno", "alert", "verify error", "unknown group"))), "no verified completed handshake")
    print(f"TLS {host} {label}: NOT_VERIFIED; exit={code}; {error[:300]}", flush=True)
    return "NOT_VERIFIED"

def ssh_probe():
    if not shutil.which("ssh"):
        print("SSH: client missing")
        return
    code, listing = execute(["ssh", "-Q", "kex"])
    groups = [g for g in ("mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com") if g in listing.splitlines()]
    if not groups:
        print("SSH: no compatible hybrid groups in local client")
        return
    # Pinned GitHub Ed25519 public host key from official GitHub Docs.
    key = "github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n"
    with tempfile.TemporaryDirectory() as tmp:
        known = Path(tmp)/"known_hosts"; known.write_text(key)
        for host, port in (("github.com", "22"), ("ssh.github.com", "443")):
            cmd = ["ssh", "-F", "/dev/null", "-v", "-T", "-p", port,
                   "-o", "ConnectTimeout=8", "-o", "BatchMode=yes",
                   "-o", "PreferredAuthentications=none", "-o", "PubkeyAuthentication=no",
                   "-o", "IdentityAgent=none", "-o", "IdentityFile=none",
                   "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no",
                   "-o", "GlobalKnownHostsFile=/dev/null", "-o", f"UserKnownHostsFile={known}",
                   "-o", "HostKeyAlias=github.com", "-o", "HostKeyAlgorithms=ssh-ed25519",
                   "-o", "KexAlgorithms="+",".join(groups), "git@"+host]
            code, log = execute(cmd)
            group = match(r"^debug1: kex: algorithm: (.+)$", log)
            verified = "is known and matches the ED25519 host key" in log
            newkeys = "SSH2_MSG_NEWKEYS received" in log
            if group in groups and verified and newkeys:
                print(f"SSH {host}:{port}: HYBRID_VERIFIED; group={group}; pinned host key=OK; no account credentials offered", flush=True)
            else:
                error = next((l.strip() for l in log.splitlines() if any(q in l.lower() for q in ("unable to negotiate","could not resolve","connection refused","connection timed out","host key verification failed","timeout","connection closed"))), "no verified completed key exchange")
                print(f"SSH {host}:{port}: NOT_VERIFIED; exit={code}; {error[:300]}", flush=True)

def main():
    code, version = execute([OPENSSL, "version"])
    print("UTC:", datetime.now(timezone.utc).isoformat(), "runner:", os.environ.get("RUNNER_OS", "local"), flush=True)
    print(version.strip(), flush=True)
    if code != 0:
        raise SystemExit("OpenSSL missing")
    code, supported = execute([OPENSSL, "list", "-tls-groups"])
    if code != 0 or "X25519MLKEM768" not in supported:
        raise SystemExit("Required OpenSSL 3.5+ TLS group unavailable; no endpoint verdict")
    for host in ENDPOINTS:
        try:
            addresses = {a[4][0] for a in socket.getaddrinfo(host,443,type=socket.SOCK_STREAM)}
            print(f"DNS {host}: {len(addresses)} addresses", flush=True)
        except OSError as exc:
            print(f"DNS {host}: FAILED ({exc})", flush=True)
        pq = tls(host, "forced-hybrid", HYBRIDS)
        tls(host, "default")
        if pq != "HYBRID_VERIFIED":
            tls(host, "classical-control", CLASSICAL)
    ssh_probe()
    print("Probe complete; job completion is not synonymous with PQC support.", flush=True)
if __name__ == "__main__":
    main()
