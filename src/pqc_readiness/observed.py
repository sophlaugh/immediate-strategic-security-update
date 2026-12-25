"""Turn verified connection checks into inventory records. The checks themselves are run separately."""
import csv
import hashlib
from pathlib import Path
import re
from .assessment import FIELDS_CURRENT, read_inventory
from .common import MAX_RECORDS, csv_safe, load_json
from .discovery import CIPHERS, GROUPS, ssh_algorithm

def signature_algorithm(name):
    text = (name or "").lower().replace("_", "").replace("-", "")
    m = re.search(r"mldsa(44|65|87)", text)
    if m:
        # A composite must not be recorded as plain ML-DSA. The FAQ rules them out for certificates.
        composite = re.search(r"rsa|ecdsa|secp|brainpool|ed25519|ed448|p256|p384|p521", text.replace(m[0], ""))
        return f"ML-DSA-{m[1]}" + (" with ECDSA or RSA" if composite else "")
    for token, label in (("secp256k1", "secp256k1"), ("secp256", "P-256"), ("secp384", "P-384"), ("secp521", "P-521"), ("ed25519", "Ed25519"),
                         ("ed448", "Ed448"), ("slhdsa", "SLH-DSA"), ("rsa", "RSA"), ("ecdsa", "ECDSA"), ("dsa", "DSA")):
        if token in text:
            return label
    return ""

def records(path, owner="", sensitivity="unknown", exposure="unknown", years=None):
    d = load_json(path, "connection check")
    if d.get("kind") not in ("tls", "ssh"):
        raise ValueError("needs a result from verify-tls or verify-ssh")
    if d.get("status") == "NOT_VERIFIED" or not d.get("group"):
        raise ValueError(f"{Path(path).name}: the connection was not verified, so it is not an observation")
    if d.get("mode") != "default":
        raise ValueError(f"{Path(path).name}: '{d.get('mode')}' mode restricts what is offered. Use a default-mode check to record ordinary behavior")
    service, facts = f"{d['kind'].upper()} service at {d['host']}:{d['port']}", []
    if d["kind"] == "tls":
        group = next((GROUPS[t] for t in re.split(r"[,\s]+", d["group"].lower()) if t in GROUPS), "")
        cipher = re.sub(r"aes_(\d+)", r"aes\1", (d.get("cipher") or "").lower())
        facts = [(group, "key-establishment", f"negotiated {d['group']}"),
                 (signature_algorithm(d.get("peer_signature")), "signature", f"server signed with {d.get('peer_signature') or 'an unreported algorithm'}"),
                 (next((v for t, v in CIPHERS if t in cipher), ""), "encryption", f"cipher {d.get('cipher')}")]
    else:
        facts = [(ssh_algorithm(d["group"]), "key-establishment", f"negotiated {d['group']}"),
                 (ssh_algorithm(d.get("host_key_algorithm") or ""), "signature", f"host key {d.get('host_key_algorithm')}")]
    out = []
    for algorithm, purpose, detail in facts:
        # The algorithm is left out, so the same record shows what replaced it when the service is checked again.
        key = f"{service}\0{purpose}"
        out.append(dict(zip(FIELDS_CURRENT, ("OBS-" + hashlib.sha256(key.encode()).hexdigest()[:12], owner, service, algorithm, purpose,
                        sensitivity, exposure, years, f"observed: {d['timestamp_utc'][:16]} UTC, one connection; {detail}; record {d.get('record_id', 'not recorded')}",
                        "unknown", "observed"))))
    return out

def add_observations(inputs, output, cbom=None, **context):
    rows = read_inventory(cbom) if cbom else []
    for path in inputs:
        rows += records(path, **context)
    ids = [r["asset_id"] for r in rows]
    if len(ids) != len(set(ids)):
        raise ValueError("this service and use is already in the inventory, or was checked twice. Start from an inventory without the earlier observation")
    if len(rows) > MAX_RECORDS:
        raise ValueError(f"maximum {MAX_RECORDS:,} inventory records")
    with Path(output).open("x", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, FIELDS_CURRENT)
        writer.writeheader()
        writer.writerows({k: csv_safe(r[k]) for k in FIELDS_CURRENT} for r in rows)
    return len(rows)
