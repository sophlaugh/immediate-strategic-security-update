"""Explicit inventory and explainable prioritization: no autonomous network or file scanning."""
import csv
import hashlib
import json
from pathlib import Path
import re
from . import cnsa
from .probes import timestamp

FIELDS = ("asset_id", "owner", "dependency", "algorithm", "purpose", "sensitivity",
          "exposure", "confidentiality_years", "evidence", "migration_status")
SENSITIVITY = {"low": 0, "moderate": 1, "high": 2, "critical": 3, "unknown": 2}
EXPOSURE = {"isolated": 0, "internal": 1, "external": 2, "unknown": 2}
CLASSICAL = {"rsa", "rsa-2048", "rsa-3072", "rsa-4096", "ecc", "ecdsa", "ecdh",
             "x25519", "ed25519", "dh", "dsa", "p-256", "p-384", "p-521", "secp256r1"}
PQC = {"ml-kem-512", "ml-kem-768", "ml-kem-1024", "ml-dsa-44", "ml-dsa-65",
       "ml-dsa-87", "slh-dsa", "x25519mlkem768", "secp256r1mlkem768",
       "secp384r1mlkem1024", "mlkem768x25519-sha256"}
SYMMETRIC = {"aes-128", "aes-192", "aes-256", "sha-256", "sha-384", "sha-512", "chacha20"}
PURPOSE = {"key-establishment", "signature", "encryption", "hash", "other", "unknown"}

def read_inventory(path):
    p = Path(path)
    if p.stat().st_size > 10 * 1024 * 1024:
        raise ValueError("inventory exceeds 10 MiB")
    with p.open(encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f, strict=True)
        if reader.fieldnames != list(FIELDS):
            raise ValueError("CSV header must match the supplied CBOM template exactly")
        rows, seen = [], set()
        for i, row in enumerate(reader, 2):
            if None in row or any(v is None for v in row.values()):
                raise ValueError(f"row {i}: incorrect number of columns")
            row = {k: v.strip() for k, v in row.items()}
            if not any(row.values()):
                continue
            if any(len(v) > 2000 or "\x00" in v for v in row.values()):
                raise ValueError(f"row {i}: overlong or invalid field")
            if not row["asset_id"] or row["asset_id"] in seen:
                raise ValueError(f"row {i}: missing or duplicate asset ID")
            if row["sensitivity"] not in SENSITIVITY or row["exposure"] not in EXPOSURE or row["purpose"] not in PURPOSE:
                raise ValueError(f"row {i}: invalid sensitivity, exposure or purpose")
            try:
                years = int(row["confidentiality_years"]) if row["confidentiality_years"] else None
            except ValueError as e:
                raise ValueError(f"row {i}: confidentiality years must be a whole number or blank") from e
            if years is not None and not 0 <= years <= 200:
                raise ValueError(f"row {i}: confidentiality years out of range")
            row["confidentiality_years"] = years
            seen.add(row["asset_id"])
            rows.append(row)
            if len(rows) > 10000:
                raise ValueError("maximum 10,000 inventory records")
    return rows

def generate_cbom(path):
    return {"kind": "cbom", "schema_version": 1, "timestamp_utc": timestamp(),
            "assets": read_inventory(path), "scope": "User-supplied inventory; not an automated discovery or verified CBOM."}

def evaluate_asset(row):
    a = row["algorithm"].lower()
    purpose = row["purpose"]
    if a in CLASSICAL or cnsa.is_classical(a):
        classification, points = "quantum-vulnerable-public-key", 4
    elif a in cnsa.LEGACY:
        classification, points = "legacy-replace", 4
    elif a in PQC or a.startswith("sntrup761x25519"):
        classification, points = "pqc-or-hybrid-listed-not-verified", 1
    elif a in SYMMETRIC:
        classification, points = "symmetric-or-hash-review", 1
    else:
        classification, points = "unknown-review-required", 3
    years = row["confidentiality_years"]
    retention = (2 if years is None or years >= 10 else 1 if years >= 3 else 0) if purpose in ("key-establishment", "encryption", "unknown") else 0
    score = points + SENSITIVITY[row["sensitivity"]] + EXPOSURE[row["exposure"]] + retention
    priority = "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"
    if not row["evidence"]:
        priority = "high" if priority in ("low", "medium") else priority
    action = {"quantum-vulnerable-public-key": "Inventory actual use and plan standards-based migration.",
              "pqc-or-hybrid-listed-not-verified": "Verify negotiated or deployed parameters and authentication separately.",
              "legacy-replace": "Disable or replace; outdated regardless of quantum computing.",
              "symmetric-or-hash-review": "Review key size, purpose, lifecycle and applicable policy.",
              "unknown-review-required": "Identify the actual algorithm and collect evidence."}[classification]
    status, basis = cnsa.judge(a)
    return {"asset_id": row["asset_id"], "owner": row["owner"], "algorithm": row["algorithm"],
            "purpose": purpose, "classification": classification, "score": score,
            "priority": priority, "evidence_state": "reported" if row["evidence"] else "missing",
            "action": action, "dependency": row["dependency"], "evidence": row["evidence"],
            "cnsa_status": status, "cnsa_basis": basis}

def assess(path):
    rows = read_inventory(path)
    return {"kind": "assessment", "schema_version": 1, "timestamp_utc": timestamp(),
            "scope": "Heuristic triage of user-supplied records, not validated risk or compliance.",
            "scoring": "Algorithm 1–4 + sensitivity 0–3 + exposure 0–2 + confidentiality 0–2 for confidentiality-related purpose; missing evidence priority floor high.",
            "cnsa_source": cnsa.SOURCE,
            "findings": sorted((evaluate_asset(row) for row in rows), key=lambda x: (("critical", "high", "medium", "low").index(x["priority"]), -x["score"], x["asset_id"]))}

def integrity(manifest, root):
    base = Path(root).resolve()
    manifest = Path(manifest)
    if not base.is_dir() or manifest.stat().st_size > 1024 * 1024:
        raise ValueError("invalid root or manifest exceeds 1 MiB")
    rows, seen = [], set()
    for line in manifest.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        match = re.fullmatch(r"([0-9a-fA-F]{64}) [ *](.+)", line)
        if not match:
            raise ValueError("invalid SHA-256 manifest line")
        digest, name = match.groups()
        relative = Path(name)
        if relative.is_absolute() or ".." in relative.parts or "\\" in name or name in seen:
            raise ValueError("unsafe or duplicate manifest path")
        seen.add(name)
        path = (base / relative).resolve()
        if not path.is_relative_to(base):
            raise ValueError("manifest path escapes root")
        status = "missing"
        if path.is_file():
            h = hashlib.sha256()
            with path.open("rb") as f:
                for chunk in iter(lambda: f.read(1024 * 1024), b""):
                    h.update(chunk)
            status = "match" if h.hexdigest() == digest.lower() else "mismatch"
        rows.append({"file": name, "status": status, "expected_sha256": digest.lower()})
    if not rows:
        raise ValueError("empty checksum manifest")
    return {"kind": "integrity", "timestamp_utc": timestamp(), "files": rows,
            "all_match": all(r["status"] == "match" for r in rows),
            "scope": "Integrity against the supplied manifest, not publisher authentication."}
