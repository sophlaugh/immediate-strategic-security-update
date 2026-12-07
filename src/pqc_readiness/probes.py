"""Bounded, single-endpoint transport probes. No authentication or application traffic."""
import datetime as dt
import ipaddress
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

TLS_HYBRID = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")
TLS_CLASSICAL = ("X25519", "X448", "P-256", "P-384", "P-521", "secp256r1",
                 "secp384r1", "secp521r1", "prime256v1", "ffdhe2048",
                 "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192", "ECDH", "DH")
SSH_HYBRID = ("mlkem768x25519-sha256", "sntrup761x25519-sha512",
              "sntrup761x25519-sha512@openssh.com")
SSH_CLASSICAL = ("curve25519-sha256", "curve25519-sha256@libssh.org",
                 "curve448-sha512", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384",
                 "ecdh-sha2-nistp521", "diffie-hellman-group14-sha256",
                 "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512",
                 "diffie-hellman-group-exchange-sha256")

def timestamp():
    return dt.datetime.now(dt.timezone.utc).isoformat()

def run(args, timeout=12):
    """Run fixed argv, without shell or stdin; return local output for parsing only."""
    try:
        p = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, timeout=timeout, text=True,
                           errors="replace")
        return p.returncode, p.stdout
    except subprocess.TimeoutExpired:
        return 124, ""
    except OSError:
        return 127, ""

def endpoint(host, port):
    if not isinstance(host, str) or not host or len(host) > 253 or "%" in host:
        raise ValueError("host must be a single DNS hostname or IP address")
    if not 1 <= port <= 65535:
        raise ValueError("port must be between 1 and 65535")
    try:
        return str(ipaddress.ip_address(host)), True
    except ValueError:
        if not all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
                   for label in host.rstrip(".").split(".")):
            raise ValueError("host must be a single DNS hostname or IP address, not a URL or option")
        return host.rstrip(".").lower(), False

def capture(pattern, body):
    m = re.search(pattern, body, re.M)
    return m.group(1).strip() if m else None

def classify(group, hybrid, classical):
    if not group:
        return "NOT_VERIFIED"
    token = group.split(",")[0].strip().lower()
    if token in {g.lower() for g in hybrid}:
        return "HYBRID_VERIFIED"
    if token in {g.lower() for g in classical}:
        return "CLASSICAL_VERIFIED"
    return "UNKNOWN_GROUP_VERIFIED"

def reason(code, log):
    if code == 124:
        return "timeout"
    if code == 127:
        return "client_unavailable"
    for pattern, why in (
        ("host key verification failed", "host_key_verification_failed"),
        ("certificate verify failed", "certificate_verification_failed"),
        ("hostname mismatch", "hostname_mismatch"),
        ("unable to get local issuer", "certificate_verification_failed"),
        ("could not resolve", "dns_failure"), ("name resolution", "dns_failure"),
        ("connection refused", "connection_refused"), ("unknown group", "unsupported_local_group"),
        ("unable to negotiate", "negotiation_failed"), ("alert handshake failure", "negotiation_failed"),
    ):
        if pattern in log.lower():
            return why
    return "no_verified_completed_handshake"

def parse_tls(code, log):
    group = capture(r"^Negotiated TLS1\.3 group:\s*(.+)$", log)
    group = group or capture(r"^(?:Peer|Server) Temp Key:\s*(.+)$", log)
    cipher = capture(r"^New, TLSv1\.3, Cipher is\s*(.+)$", log)
    verified = bool(code == 0 and group and cipher and cipher != "(NONE)"
                    and "Verify return code: 0 (ok)" in log)
    return {"status": classify(group, TLS_HYBRID, TLS_CLASSICAL) if verified else "NOT_VERIFIED",
            "group": group if verified else None, "cipher": cipher if verified else None,
            "certificate_and_identity_verified": verified,
            "peer_signature": capture(r"^Peer signature type:\s*(.+)$", log) if verified else None,
            "reason": None if verified else reason(code, log)}

def tls(host, port=443, mode="default", timeout=12, ca_file=None):
    host, is_ip = endpoint(host, port)
    if not 1 <= timeout <= 60:
        raise ValueError("timeout must be between 1 and 60 seconds")
    if mode not in ("default", "hybrid", "classical"):
        raise ValueError("invalid TLS mode")
    connect = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    args = ["openssl", "s_client", "-connect", connect, "-tls1_3",
            "-verify_return_error", "-no_ign_eof"]
    args += ["-verify_ip", host] if is_ip else ["-servername", host, "-verify_hostname", host]
    if ca_file:
        if not Path(ca_file).is_file():
            raise ValueError("CA file must be an existing local file")
        args += ["-CAfile", str(Path(ca_file).resolve())]
    if mode == "hybrid":
        args += ["-groups", ":".join(TLS_HYBRID)]
    elif mode == "classical":
        args += ["-groups", "X25519:P-256:P-384"]
    code, log = run(args, timeout)
    result = parse_tls(code, log)
    return {"kind": "tls", "timestamp_utc": timestamp(), "host": host, "port": port,
            "mode": mode, "tls_version": "1.3", **result,
            "authentication_note": "Key exchange and certificate signature are separate; this is not certification."}

def parse_ssh(code, log):
    group = capture(r"^debug1: kex: algorithm: (.+)$", log)
    key = capture(r"^debug1: kex: host key algorithm: (.+)$", log)
    verified = bool(group and key and "SSH2_MSG_NEWKEYS received" in log
                    and re.search(r"is known and matches the .+ host key", log))
    return {"status": classify(group, SSH_HYBRID, SSH_CLASSICAL) if verified else "NOT_VERIFIED",
            "group": group if verified else None, "host_key_algorithm": key if verified else None,
            "host_key_verified": verified, "reason": None if verified else reason(code, log)}

def ssh(host, known_hosts, port=22, timeout=12, mode="default"):
    host, _ = endpoint(host, port)
    if not 1 <= timeout <= 60:
        raise ValueError("timeout must be between 1 and 60 seconds")
    if mode not in ("default", "hybrid"):
        raise ValueError("invalid SSH mode")
    source = Path(known_hosts)
    if not source.is_file() or source.stat().st_size > 1024 * 1024:
        raise ValueError("known_hosts must be an independently verified local file, at most 1 MiB")
    # An isolated copy avoids using or modifying the normal user known_hosts.
    with tempfile.TemporaryDirectory(prefix="pqc-ssh-") as tmp:
        pinned = Path(tmp) / "known_hosts"
        pinned.write_bytes(source.read_bytes())
        args = ["ssh", "-F", os.devnull, "-v", "-T", "-N", "-p", str(port),
                "-o", f"ConnectTimeout={timeout}", "-o", "BatchMode=yes",
                "-o", "PreferredAuthentications=none", "-o", "PubkeyAuthentication=no",
                "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
                "-o", "GSSAPIAuthentication=no", "-o", "HostbasedAuthentication=no",
                "-o", "IdentityAgent=none", "-o", "IdentityFile=none",
                "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no",
                "-o", f"GlobalKnownHostsFile={os.devnull}",
                "-o", f"UserKnownHostsFile={pinned}", "-o", "ClearAllForwardings=yes",
                "-o", "ProxyCommand=none", "-o", "ProxyJump=none"]
        if mode == "hybrid":
            code, log = run(["ssh", "-Q", "kex"], timeout)
            groups = [g for g in SSH_HYBRID if g in log.splitlines()]
            if code or not groups:
                return {"kind": "ssh", "timestamp_utc": timestamp(), "host": host, "port": port,
                        "mode": mode, "status": "NOT_VERIFIED", "group": None,
                        "host_key_verified": False, "reason": "no_supported_local_hybrid_group"}
            args += ["-o", "KexAlgorithms=" + ",".join(groups)]
        code, log = run(args + ["-l", "pqc-probe", host], timeout)
    return {"kind": "ssh", "timestamp_utc": timestamp(), "host": host, "port": port,
            "mode": mode, **parse_ssh(code, log),
            "authentication_note": "No account credentials offered; no authenticated login or remote command."}

def tls_group_inventory(executable):
    """Enumerate groups from stdout only; fail closed on unsupported/ambiguous output."""
    unavailable = {"status": "unavailable", "values": []}
    try:
        p = subprocess.run([executable, "list", "-tls-groups"],
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=12, text=True,
                           errors="replace")
    except (OSError, subprocess.TimeoutExpired):
        return unavailable
    # Apple LibreSSL 3.3.6 reports an invalid command on stderr and returns 0.
    # Do not interpret diagnostic/help text as TLS groups, even on a zero exit.
    if p.returncode != 0 or p.stderr.strip() or not p.stdout.strip():
        return unavailable
    groups = [x.strip() for x in re.split(r"[:\r\n]+", p.stdout) if x.strip()]
    if not groups or not all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", g) for g in groups):
        return unavailable
    return {"status": "available", "values": groups}


def inventory():
    results = {}
    for key, command in (("openssl_version", ["openssl", "version"]),
                         ("tls_client_groups", ["openssl", "list", "-tls-groups"]),
                         ("ssh_version", ["ssh", "-V"]), ("ssh_client_groups", ["ssh", "-Q", "kex"])):
        executable = shutil.which(command[0])
        if not executable:
            results[key] = {"status": "unavailable", "values": []}
        elif key == "tls_client_groups":
            results[key] = tls_group_inventory(executable)
        else:
            code, output = run(command)
            values = output.splitlines()
            results[key] = {"status": "available" if code == 0 else "unavailable",
                            "values": [x.strip() for x in values if x.strip()] if code == 0 else []}
    return {"kind": "inventory", "timestamp_utc": timestamp(), "results": results,
            "scope": "Local client capability only; not evidence of remote negotiation or deployed dependencies."}
