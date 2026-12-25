"""Find cryptography in one authorized folder. Read-only; no network; key material is never reported."""
import base64
import binascii
import csv
import hashlib
import os
from pathlib import Path
import re
import stat
from .assessment import EXPOSURE, FIELDS_CURRENT, SENSITIVITY
from .common import MAX_RECORDS, csv_safe
from .libraries import libraries
from .probes import timestamp

MAX_FILE = 2 * 1024 * 1024
MAX_FILES = 200_000
MAX_FINDINGS = MAX_RECORDS
MAX_ENTRIES = 100_000
SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__"}
KEYSTORES = {".jks", ".p12", ".pfx", ".keystore", ".bcfks"}
SOURCE_EXT = {".py", ".js", ".mjs", ".ts", ".tsx", ".jsx", ".go", ".java", ".kt", ".c", ".h",
              ".cc", ".cpp", ".hpp", ".cs", ".rs", ".rb", ".php", ".swift", ".scala"}
CONFIG_EXT = {".conf", ".cnf", ".cfg", ".config", ".ini", ""}

KEY_OIDS = {"1.2.840.113549.1.1.1": "RSA", "1.2.840.113549.1.1.10": "RSA", "1.2.840.10040.4.1": "DSA",
            "1.3.101.110": "X25519", "1.3.101.111": "X448", "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448"}
CURVES = {"1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521",
          "1.3.132.0.33": "P-224", "1.3.132.0.10": "secp256k1"}
NIST = "2.16.840.1.101.3.4."
PQ_OIDS = {NIST + "3.17": "ML-DSA-44", NIST + "3.18": "ML-DSA-65", NIST + "3.19": "ML-DSA-87",
           NIST + "4.1": "ML-KEM-512", NIST + "4.2": "ML-KEM-768", NIST + "4.3": "ML-KEM-1024",
           **{f"{NIST}3.{n}": "SLH-DSA" for n in range(20, 32)}}
KEY_OIDS.update(PQ_OIDS)
SIG_OIDS = {"1.2.840.113549.1.1.4": ("RSA", "MD5"), "1.2.840.113549.1.1.5": ("RSA", "SHA-1"),
            "1.2.840.113549.1.1.10": ("RSA", ""), "1.2.840.113549.1.1.11": ("RSA", "SHA-256"),
            "1.2.840.113549.1.1.12": ("RSA", "SHA-384"), "1.2.840.113549.1.1.13": ("RSA", "SHA-512"),
            "1.2.840.10045.4.1": ("ECDSA", "SHA-1"), "1.2.840.10045.4.3.2": ("ECDSA", "SHA-256"),
            "1.2.840.10045.4.3.3": ("ECDSA", "SHA-384"), "1.2.840.10045.4.3.4": ("ECDSA", "SHA-512"),
            "1.3.101.112": ("Ed25519", ""), "1.3.101.113": ("Ed448", ""),
            **{k: (v, "") for k, v in PQ_OIDS.items()}}

GROUPS = {"x25519": "X25519", "x448": "X448", "p-256": "P-256", "prime256v1": "P-256", "secp256r1": "P-256",
          "p-384": "P-384", "secp384r1": "P-384", "p-521": "P-521", "secp521r1": "P-521",
          "x25519mlkem768": "X25519MLKEM768", "secp256r1mlkem768": "SecP256r1MLKEM768",
          "secp384r1mlkem1024": "SecP384r1MLKEM1024", "mlkem512": "ML-KEM-512", "mlkem768": "ML-KEM-768",
          "mlkem1024": "ML-KEM-1024", **{f"ffdhe{n}": f"DH-{n}" for n in (2048, 3072, 4096, 6144, 8192)}}
SSH_NAMES = (("curve25519", "X25519"), ("curve448", "X448"), ("mlkem768x25519", "mlkem768x25519-sha256"),
             ("sntrup761x25519", "sntrup761x25519-sha512"), ("nistp256", "P-256"), ("nistp384", "P-384"),
             ("nistp521", "P-521"), ("group14-", "DH-2048"), ("group15-", "DH-3072"), ("group16-", "DH-4096"),
             ("group17-", "DH-6144"), ("group18-", "DH-8192"), ("group1-", "DH-1024"), ("group-exchange", "DH"),
             ("ed25519", "Ed25519"), ("ssh-dss", "DSA"), ("rsa", "RSA"))
PROTOCOLS = {"sslv2": "SSL 2.0", "sslv3": "SSL 3.0", "tlsv1": "TLS 1.0", "tlsv1.0": "TLS 1.0", "tlsv1.1": "TLS 1.1", "tlsv1.2": "TLS 1.2"}
CIPHERS = (("aes128", "AES-128"), ("aes192", "AES-192"), ("aes256", "AES-256"), ("chacha20", "ChaCha20"),
           ("3des", "3DES"), ("des-cbc3", "3DES"), ("arcfour", "RC4"), ("rc4", "RC4"))

CODE = (
    ("RSA", "unknown", r"rsa\.generate_private_key|RSA\.generate\(|rsa\.GenerateKey|getInstance\(\s*\"RSA|"
     r"generateKeyPair(?:Sync)?\(\s*['\"]rsa|RSA_generate_key|EVP_PKEY_RSA|\bRSA\.Create\(|RsaPrivateKey::new|RSA-OAEP"),
    ("RSA", "signature", r"['\"][RP]S(?:256|384|512)['\"]|RSASSA-PKCS1|SHA(?:1|256|384|512)withRSA"),
    ("ECDSA", "signature", r"ec\.generate_private_key|ecdsa\.GenerateKey|getInstance\(\s*\"EC(?:DSA)?\"|"
     r"generateKeyPair(?:Sync)?\(\s*['\"]ec['\"]|EC_KEY_new|\bECDsa\.Create|['\"]ES(?:256|384|512)['\"]|withECDSA"),
    ("ECDH", "key-establishment", r"ec\.ECDH\(|createECDH\(|ECDH_compute_key|getInstance\(\s*\"ECDH|ECDiffieHellman\.Create"),
    ("X25519", "key-establishment", r"X25519PrivateKey|ecdh\.X25519\(|EVP_PKEY_X25519|getInstance\(\s*\"X25519|"
     r"generateKeyPair(?:Sync)?\(\s*['\"]x25519|crypto_box_keypair"),
    ("Ed25519", "signature", r"Ed25519PrivateKey|ed25519\.GenerateKey|EVP_PKEY_ED25519|getInstance\(\s*\"Ed25519|"
     r"generateKeyPair(?:Sync)?\(\s*['\"]ed25519|crypto_sign_keypair"),
    ("DH", "key-establishment", r"dh\.generate_parameters|DH_generate_(?:key|parameters)|createDiffieHellman\("),
)
CODE = tuple((a, p, re.compile(r)) for a, p, r in CODE)
PQ_CODE = re.compile(r"(?<![A-Za-z0-9])ML[-_]?(KEM|DSA)[-_]?(512|768|1024|44|65|87)(?!\d)", re.I)
PEM_CERT = re.compile(r"-----BEGIN (?:TRUSTED |X509 )?CERTIFICATE-----([A-Za-z0-9+/=\s]+)-----END")
PEM_PUBLIC = re.compile(r"-----BEGIN (PUBLIC KEY|(?:NEW )?CERTIFICATE REQUEST)-----([A-Za-z0-9+/=\s]+)-----END")
PEM_KEY = re.compile(r"-----BEGIN (?:(RSA|EC|DSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----")
SSH_KEY = re.compile(r"(?:^|\s)((?:ssh|ecdsa-sha2|sk-ssh|sk-ecdsa-sha2)-[a-z0-9@.-]+) (AAAA[A-Za-z0-9+/=]+)")

def tlv(data, pos):
    """Read one DER element: (tag, content start, content end). Bounds are always checked."""
    if pos + 2 > len(data):
        raise ValueError("truncated DER")
    tag, length, pos = data[pos], data[pos + 1], pos + 2
    if length & 0x80:
        count = length & 0x7F
        if not 1 <= count <= 4 or pos + count > len(data):
            raise ValueError("unsupported DER length")
        length, pos = int.from_bytes(data[pos:pos + count], "big"), pos + count
    if pos + length > len(data):
        raise ValueError("truncated DER")
    return tag, pos, pos + length

def children(data, start, end):
    out = []
    while start < end:
        tag, s, e = tlv(data, start)
        out.append((tag, s, e))
        start = e
    return out

def oid(raw):
    values, n = [], 0
    for byte in raw:
        n = n << 7 | byte & 0x7F
        if not byte & 0x80:
            values.append(n)
            n = 0
    if not values:
        raise ValueError("empty OID")
    first = min(values[0] // 40, 2)
    return ".".join(map(str, [first, values[0] - 40 * first] + values[1:]))

def public_key(der, span):
    """Name the algorithm in a SubjectPublicKeyInfo element."""
    algorithm, key = children(der, span[1], span[2])[:2]
    ids = children(der, algorithm[1], algorithm[2])
    name = oid(der[ids[0][1]:ids[0][2]])
    if name == "1.2.840.10045.2.1":
        return CURVES.get(oid(der[ids[1][1]:ids[1][2]]), "ECC") if len(ids) > 1 and ids[1][0] == 6 else "ECC"
    if KEY_OIDS.get(name) == "RSA":
        modulus = children(der, *tlv(der, key[1] + 1)[1:])[0]
        return f"RSA-{int.from_bytes(der[modulus[1]:modulus[2]], 'big').bit_length()}"
    return KEY_OIDS.get(name, "")

def parse_certificate(der):
    """Algorithm facts only. Subject and issuer names are not read into the result."""
    tag, s, e = tlv(der, 0)
    if tag != 0x30:
        raise ValueError("not a certificate")
    tbs, sigalg = children(der, s, e)[:2]
    parts = children(der, tbs[1], tbs[2])
    if parts and parts[0][0] == 0xA0:
        parts = parts[1:]
    if len(parts) < 6:
        raise ValueError("incomplete certificate")
    until = children(der, parts[3][1], parts[3][2])[1]
    text = der[until[1]:until[2]].decode("ascii")
    if until[0] == 0x17:
        text = ("19" if int(text[:2]) >= 50 else "20") + text
    label = public_key(der, parts[5])
    sig = children(der, sigalg[1], sigalg[2])[0]
    family, digest = SIG_OIDS.get(oid(der[sig[1]:sig[2]]), ("", ""))
    return {"algorithm": label, "signed_with": family, "digest": digest,
            "self_issued": der[parts[2][1]:parts[2][2]] == der[parts[4][1]:parts[4][2]], "fingerprint": hashlib.sha256(der).hexdigest(),
            "expires": f"{text[:4]}-{text[4:6]}-{text[6:8]}"}

def ssh_public_key(name, blob):
    if "rsa" not in name:
        return ssh_algorithm(name)
    raw = base64.b64decode(blob + "=" * (-len(blob) % 4))
    fields, pos = [], 0
    while pos + 4 <= len(raw) and len(fields) < 3:
        size = int.from_bytes(raw[pos:pos + 4], "big")
        fields.append(raw[pos + 4:pos + 4 + size])
        pos += 4 + size
    return f"RSA-{int.from_bytes(fields[2], 'big').bit_length()}" if len(fields) == 3 else "RSA"

def ssh_algorithm(name):
    name = name.lower()
    # The hybrid names also contain "x25519", so they are matched by their own prefix first.
    for prefix in ("mlkem768x25519", "sntrup761x25519"):
        if name.startswith(prefix):
            return dict(SSH_NAMES)[prefix]
    return next((label for token, label in SSH_NAMES if token in name), "")

def _certificates(ders):
    for der in ders:
        try:
            c = parse_certificate(der)
        except (ValueError, IndexError, UnicodeDecodeError):
            yield "certificate", "", "unknown", 0, "documented", "certificate could not be parsed"
            continue
        note = f"signed with {c['signed_with'] or 'an unrecognized algorithm'}"
        note += f" and {c['digest']}" if c["digest"] else ""
        purpose = "key-establishment" if c["algorithm"].startswith(("ML-KEM", "X25519", "X448")) else "signature"
        yield "certificate", c["algorithm"], purpose, 0, "documented", f"{note}; expires {c['expires']}; SHA-256 fingerprint starts {c['fingerprint'][:16]}"
        # Trust in a self-issued root does not rest on its own signature, so its hash is not a finding.
        if c["digest"] in ("MD5", "SHA-1") and not c["self_issued"]:
            yield "certificate signature", c["digest"], "hash", 0, "documented", "outdated signature hash"
        # A post-quantum key signed by a classical authority is still a classical trust chain.
        if c["algorithm"].startswith(("ML-", "SLH-")) and c["signed_with"] in ("RSA", "ECDSA", "Ed25519", "Ed448"):
            yield "issuer signature", c["signed_with"], "signature", 0, "documented", "classical issuer above a post-quantum key"

def _public_keys(text):
    """Bare public keys and certificate requests."""
    for kind, body in PEM_PUBLIC.findall(text):
        request = kind != "PUBLIC KEY"
        label = "certificate request" if request else "public key file"
        try:
            der = base64.b64decode("".join(body.split()), validate=True)
            top = tlv(der, 0)
            if request:
                info = children(der, top[1], top[2])[0]
                top = children(der, info[1], info[2])[2]
            algorithm = public_key(der, top)
        except (ValueError, IndexError):
            yield label, "", "unknown", 0, "documented", "key could not be parsed"
            continue
        yield label, algorithm, "signature" if request else "unknown", 0, "documented", "public key algorithm"

def _config(line, number):
    words = line.split("#", 1)[0].strip().rstrip(";")
    m = re.match(r"(KexAlgorithms|HostKeyAlgorithms|PubkeyAcceptedAlgorithms|CASignatureAlgorithms)[\s=]+(\S+)", words, re.I)
    if m and not m[2].startswith("-"):
        kex = m[1].lower() == "kexalgorithms"
        for name in m[2].lstrip("+^").split(","):
            yield "SSH setting", ssh_algorithm(name), "key-establishment" if kex else "signature", number, "documented", f"{m[1]} lists {name}"
        return
    m = re.match(r"(?:ssl_ecdh_curve|ssl_conf_command\s+Groups|SSLOpenSSLConfCmd\s+(?:Groups|Curves)|Groups\s*=|Curves\s*=)\s*[\"']?([\w:.*?/ -]+)", words, re.I)
    if m:
        for name in re.split(r"[:/\s]+", m[1]):
            label = GROUPS.get(name.strip("*?").lower())
            if label:
                yield "TLS setting", label, "key-establishment", number, "documented", f"key exchange group {name}"
        return
    m = re.match(r"(Ciphers|ssl_ciphers|SSLCipherSuite|CipherString)[\s=]+[\"']?(.+)", words, re.I)
    if m:
        for name in re.split(r"[:,\s]+", m[2]):
            plain = re.sub(r"aes_(\d+)", r"aes\1", name.lower())
            label = next((v for token, v in CIPHERS if token in plain), None)
            if label and not name.startswith(("!", "-")):
                yield ("SSH setting" if m[1].lower() == "ciphers" else "TLS setting"), label, "encryption", number, "documented", f"cipher list includes {name}"
        return
    m = re.match(r"(?:ssl_protocols|SSLProtocol)\s+(.+)", words, re.I)
    if m:
        names = [name.lstrip("+").lower() for name in m[1].split()]
        for name in m[1].split():
            # TLS 1.2 beside TLS 1.3 is ordinary. TLS 1.2 alone leaves no route to post-quantum key exchange.
            if name.lstrip("+").lower() == "tlsv1.2" and "tlsv1.3" in names:
                continue
            if name.lstrip("+").lower() in PROTOCOLS:
                yield "TLS setting", PROTOCOLS[name.lstrip("+").lower()], "other", number, "documented", f"protocol {name} is enabled"

def _defaults(text, name):
    """Point out settings left to a default. Saying nothing would look like a clean result."""
    # Blank lines are dropped so that a file full of them cannot stall the search.
    active = "\n".join(filter(None, (line.split("#", 1)[0].strip() for line in text.splitlines())))
    if name.lower() == "sshd_config" and not re.search(r"^KexAlgorithms\s", active, re.I | re.M):
        yield "SSH setting", "", "key-establishment", 0, "documented", "KexAlgorithms is not set in this file, so the software default applies"
    if re.search(r"^(?:listen\s[^;\n]*\bssl\b|SSLEngine\s+on)", active, re.I | re.M) and not re.search(
            r"^(?:ssl_ecdh_curve|ssl_conf_command\s+Groups|SSLOpenSSLConfCmd\s+(?:Groups|Curves))\s", active, re.I | re.M):
        yield "TLS setting", "", "key-establishment", 0, "documented", "no key exchange group is set in this file, so the software default applies"

def decode(data):
    """Return text, or None for a binary file. Windows tools often write UTF-16."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", "replace")
    return None if b"\x00" in data[:8192] else data.decode("utf-8-sig", "replace")

def scan_text(text, suffix, name="", *, counts=None):
    ders = []
    for block in PEM_CERT.findall(text):
        try:
            ders.append(base64.b64decode("".join(block.split()), validate=True))
        except binascii.Error:
            ders.append(b"")
    yield from _certificates(ders)
    yield from _public_keys(text)
    if suffix in CONFIG_EXT:
        yield from _defaults(text, name)
    lines = text.splitlines()
    for number, line in enumerate(lines, 1):
        if len(line) > 20_000:
            if counts is not None:
                counts["lines_skipped"] += 1
            continue
        m = PEM_KEY.search(line)
        if m and suffix not in SOURCE_EXT:
            label = {"RSA": "RSA", "EC": "ECC", "DSA": "DSA"}.get(m[1], "")
            yield "private key file", label, "unknown", number, "documented", "header line only; key material not read into results"
        for name, blob in SSH_KEY.findall(line):
            try:
                yield "SSH public key", ssh_public_key(name, blob), "signature", number, "documented", name
            except (ValueError, binascii.Error):
                yield "SSH public key", "", "signature", number, "documented", "key could not be parsed"
        if suffix in CONFIG_EXT:
            yield from _config(line, number)
        if suffix in SOURCE_EXT and not line.lstrip().startswith(("#", "//", "*", "/*")):
            for label, purpose, pattern in CODE:
                if pattern.search(line):
                    yield "source code", label, purpose, number, "candidate", "pattern match; confirm by reading the code"
            for kind, size in PQ_CODE.findall(line):
                yield ("source code", f"ML-{kind.upper()}-{size}", "key-establishment" if kind.upper() == "KEM" else "signature",
                       number, "candidate", "pattern match; confirm by reading the code")

def clean(text):
    return "".join(c if c.isprintable() else "?" for c in text)

def discover(root, owner="", sensitivity="unknown", exposure="unknown", years=None, scope_label=""):
    base = Path(root).resolve()
    if not base.is_dir():
        raise ValueError("root must be an existing folder")
    if sensitivity not in SENSITIVITY or exposure not in EXPOSURE:
        raise ValueError("invalid sensitivity or exposure")
    if years is not None and not 0 <= years <= 200:
        raise ValueError("confidentiality years out of range")
    counts = {"files_examined": 0, "too_large": 0, "binary": 0, "unreadable": 0, "links_and_special": 0, "folders_unreadable": 0, "lines_skipped": 0}
    found, skipped, truncated, entries, not_examined = {}, set(), False, 0, []
    def failed(_):
        counts["folders_unreadable"] += 1
    for folder, dirs, files in os.walk(base, followlinks=False, onerror=failed):
        skipped.update(d for d in dirs if d in SKIP_DIRS)
        counts["links_and_special"] += sum(os.path.islink(os.path.join(folder, d)) for d in dirs)
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            if counts["files_examined"] >= MAX_FILES or len(found) >= MAX_FINDINGS:
                truncated = True
                break
            path = Path(folder) / name
            relative = clean(path.relative_to(base).as_posix())
            suffix = path.suffix.lower()
            try:
                info = path.lstat()
                if not stat.S_ISREG(info.st_mode):
                    counts["links_and_special"] += 1
                    continue
                if suffix in KEYSTORES:
                    hits = [("keystore", "", "unknown", 0, "documented", "container present; not opened")]
                elif info.st_size > MAX_FILE:
                    counts["too_large"] += 1
                    not_examined.append(f"{relative}: over the size limit")
                    continue
                else:
                    data = path.read_bytes()
                    text = decode(data)
                    if suffix in {".der", ".cer", ".crt"} and data[:1] == b"\x30":
                        hits = list(_certificates([data]))
                    elif text is None:
                        counts["binary"] += 1
                        continue
                    else:
                        hits = [*libraries(name, text), *scan_text(text, suffix, name, counts=counts)]
            except OSError:
                counts["unreadable"] += 1
                not_examined.append(f"{relative}: could not be read")
                continue
            counts["files_examined"] += 1
            for kind, algorithm, purpose, line, state, note in hits:
                key = (relative, kind, algorithm, purpose)
                if entries >= MAX_ENTRIES or key not in found and len(found) >= MAX_FINDINGS:
                    truncated = True
                    break
                entries += 1
                # Entries stay separate: two certificates in one file can have different owners and dates.
                found.setdefault(key, {"location": relative, "kind": kind, "algorithm": algorithm, "purpose": purpose,
                                       "evidence_state": state, "entries": []})["entries"].append(
                    {"line": line or None, "detail": clean(note)[:300]})
        if truncated:
            break
    assets = []
    for key, f in found.items():
        f["asset_id"] = "SCAN-" + hashlib.sha256("\x00".join(key).encode()).hexdigest()[:12]
        first, several = f["entries"][0], len(f["entries"])
        where = f["location"] + (f":{first['line']}" if first["line"] else "")
        detail = first["detail"] if several == 1 else f"{several} separate entries, each listed in the discovery record"
        assets.append(dict(zip(FIELDS_CURRENT, (
            f["asset_id"], owner, f"{f['kind']} in {f['location']}"[:2000], f["algorithm"], f["purpose"], sensitivity,
            exposure, years, f"{f['evidence_state']}: {where}; {detail}"[:2000], "unknown", f["evidence_state"]))))
    return {"kind": "discovery", "schema_version": 2, "timestamp_utc": timestamp(),
            "scope_label": clean(scope_label or base.name)[:200], "counts": counts,
            "folders_skipped": sorted(skipped), "truncated": truncated,
            "not_examined": not_examined[:1000],
            "findings": list(found.values()), "assets": assets,
            "scope": "Files in one authorized folder. Findings show where to look, not everything that exists.",
            "not_covered": ["network services and live connections", "compiled programs and firmware", "keystore contents",
                            "IPsec, Wi-Fi and cloud key services", "libraries that are not listed in a recognized dependency file",
                            "Windows registry settings and settings pulled in from other files"]}

def write_cbom(assets, output):
    with Path(output).open("x", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, FIELDS_CURRENT)
        writer.writeheader()
        writer.writerows({k: csv_safe(v) for k, v in row.items()} for row in assets)
