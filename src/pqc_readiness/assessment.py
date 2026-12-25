"""Explainable prioritization of a recorded inventory. Nothing here scans files or networks."""
from collections import Counter
import csv
import hashlib
import io
from pathlib import Path
import re
from . import cnsa
from .common import MAX_CSV_BYTES, MAX_RECORDS, csv_original, load_json
from .probes import timestamp

FIELDS = ("asset_id", "owner", "dependency", "algorithm", "purpose", "sensitivity",
          "exposure", "confidentiality_years", "evidence", "migration_status")
# Inventories written before 0.2.0 have no evidence_state column and are still accepted.
FIELDS_CURRENT = FIELDS + ("evidence_state",)
SENSITIVITY = {"low": 0, "moderate": 1, "high": 2, "critical": 3, "unknown": 2}
EXPOSURE = {"isolated": 0, "internal": 1, "external": 2, "unknown": 2}
PURPOSE = {"key-establishment", "signature", "encryption", "hash", "other", "unknown"}
EVIDENCE_STATES = {
    "unknown": "No evidence recorded",
    "candidate": "Possible use; a person has not confirmed it",
    "documented": "A file or document says so",
    "observed": "Seen in operation by an authorized check",
    "validated": "Independently confirmed",
}
PRIORITIES = ("critical", "high", "medium", "low")
APPROVALS = ("draft", "reviewed", "approved", "superseded")
CLASSES = {  # policy status: (classification, points, action)
    "legacy": ("legacy-replace", 4, "Disable or replace; outdated regardless of quantum computing."),
    "replace": ("quantum-vulnerable-public-key", 4, "Inventory actual use and plan standards-based migration."),
    "size-unknown": ("quantum-vulnerable-public-key", 4, "Record the size or curve, then plan standards-based migration."),
    "purpose-unknown": ("quantum-vulnerable-public-key", 4, "Record what it is used for, then plan standards-based migration."),
    "cnsa-1.0-interim": ("quantum-vulnerable-public-key", 4, "Inventory actual use and plan standards-based migration."),
    "protocol-upgrade": ("protocol-review", 3, "Enable TLS 1.3 where possible and record systems that cannot move."),
    "undetermined": ("unknown-review-required", 3, "Identify the algorithm and what it is used for, and collect evidence."),
    "purpose-mismatch": ("unknown-review-required", 3, "Check the recorded purpose, then the algorithm's eligibility for it."),
    "hybrid-review": ("pqc-or-hybrid-listed-not-verified", 1, "Verify negotiated or deployed parameters and authentication separately."),
    "pqc-other-parameter": ("pqc-or-hybrid-listed-not-verified", 1, "Verify negotiated or deployed parameters and authentication separately."),
    "restricted-use": ("restricted-use-review", 1, "Confirm that the use is one the policy allows."),
    "cnsa-2.0-parameter": ("listed-not-verified", 1, "Verify that the implementation is validated and in use."),
    "not-listed": ("symmetric-or-hash-review", 1, "Review key size, purpose, lifecycle and applicable policy."),
}

def _inventory_bytes(path):
    p = Path(path)
    if p.stat().st_size > MAX_CSV_BYTES:
        raise ValueError(f"inventory exceeds {MAX_CSV_BYTES // 2**20} MiB")
    with p.open("rb") as source:
        raw = source.read(MAX_CSV_BYTES + 1)
    if len(raw) > MAX_CSV_BYTES:
        raise ValueError("inventory exceeds size limit")
    return raw

def read_inventory(path):
    return _parse_inventory(_inventory_bytes(path))

def _parse_inventory(raw):
    with io.TextIOWrapper(io.BytesIO(raw), encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f, strict=True)
        if reader.fieldnames not in (list(FIELDS), list(FIELDS_CURRENT)):
            raise ValueError("CSV header must match the supplied CBOM template exactly")
        rows, seen = [], set()
        for i, row in enumerate(reader, 2):
            if None in row or any(v is None for v in row.values()):
                raise ValueError(f"row {i}: incorrect number of columns")
            row = {k: csv_original(v.strip()) for k, v in row.items()}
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
            state = row.get("evidence_state") or ("candidate" if row["evidence"].startswith("candidate:") else
                                                  "documented" if row["evidence"] else "unknown")
            if state not in EVIDENCE_STATES:
                raise ValueError(f"row {i}: evidence state must be one of {', '.join(EVIDENCE_STATES)}")
            if state != "unknown" and not row["evidence"]:
                raise ValueError(f"row {i}: evidence state '{state}' needs an evidence reference")
            row["evidence_state"] = state
            seen.add(row["asset_id"])
            rows.append(row)
            if len(rows) > MAX_RECORDS:
                raise ValueError(f"maximum {MAX_RECORDS:,} inventory records")
    return rows

def generate_cbom(path):
    return {"kind": "cbom", "schema_version": 2, "timestamp_utc": timestamp(),
            "assets": read_inventory(path), "scope": "Recorded inventory; not an independently verified CBOM."}

def evaluate_asset(row):
    policy = cnsa.judge(row["algorithm"], row["purpose"])
    classification, points, action = CLASSES[policy["status"]]
    years, private = row["confidentiality_years"], row["purpose"] in ("key-establishment", "encryption", "unknown")
    parts = {"algorithm": points, "sensitivity": SENSITIVITY[row["sensitivity"]], "exposure": EXPOSURE[row["exposure"]],
             "confidentiality": (2 if years is None or years >= 10 else 1 if years >= 3 else 0) if private else 0}
    score = sum(parts.values())
    priority = "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"
    reason = f"Score {score}: " + ", ".join(f"{k} {v}" for k, v in parts.items()) + "."
    if row["evidence_state"] == "unknown" and priority in ("medium", "low"):
        priority, reason = "high", reason + " Raised to high because no evidence is recorded."
    missing = [label for label, gap in (
        ("owner", not row["owner"]), ("evidence", row["evidence_state"] == "unknown"),
        ("confirmation", row["evidence_state"] == "candidate"), ("purpose", row["purpose"] == "unknown"),
        ("sensitivity", row["sensitivity"] == "unknown"), ("exposure", row["exposure"] == "unknown"),
        ("confidentiality period", private and years is None)) if gap]
    if any(m in missing for m in ("sensitivity", "exposure", "confidentiality period")):
        reason += " Provisional: unknown context was scored cautiously."
    return {**row, "classification": classification, "score": score, "score_parts": parts, "priority": priority,
            "priority_reason": reason, "action": action, "missing": missing, "cnsa_status": policy["status"],
            "cnsa_basis": policy["basis"], "cnsa_provision": policy["provision"]}

def adds_detail(before, after):
    """True when a reviewer filled in something discovery left open, without contradicting it."""
    old, new = before["algorithm"].lower(), after["algorithm"].lower()
    sized = {"rsa": r"rsa-\d+", "dh": r"dh-\d+", "dsa": r"dsa-\d+"}.get(old)
    curve = old in ("ecc", "ecdsa", "ecdh") and re.fullmatch(r"p-\d+|secp\d+[rk]1|brainpool.*", new)
    algorithm = old == new or not old or bool(sized and re.fullmatch(sized, new)) or bool(curve)
    purpose = before["purpose"] in (after["purpose"], "unknown")
    return algorithm and purpose and before["dependency"] == after["dependency"]

def coverage(rows, discovery=None):
    """State how complete the evidence is. Silence is reported as 'not recorded', never as complete."""
    if discovery is None:
        return {"status": "not-recorded", "reasons": ["No discovery record was supplied, so nobody can tell from this file what was examined."],
                "limits": []}
    d = load_json(discovery, "discovery record")
    if d.get("kind") != "discovery" or d.get("schema_version") != 2 or not isinstance(d.get("counts"), dict):
        raise ValueError("--discovery needs a discovery record from this version of the toolkit")
    counts, ids = d["counts"], {r["asset_id"] for r in rows}
    assets = d.get("assets")
    if not isinstance(assets, list) or any(not isinstance(r, dict) or not r.get("asset_id") for r in assets):
        raise ValueError("invalid discovery assets")
    indexed = {r["asset_id"]: r for r in assets}
    found = set(indexed)
    if len(found) != len(assets):
        raise ValueError("duplicate discovery asset ID")
    # Ownership, validation and business context may change during review.
    # The identity of the recorded use must still reconcile with discovery.
    changed = sum(not adds_detail(indexed[row["asset_id"]], row) for row in rows if row["asset_id"] in indexed)
    skipped_lines = counts.get("lines_skipped", 0)
    reasons = [text for hit, text in (
        (d["truncated"], "The search stopped at a collection limit, so more findings may exist."),
        (counts["folders_unreadable"], f"Folders that could not be read: {counts['folders_unreadable']}."),
        (counts["unreadable"], f"Files that could not be read: {counts['unreadable']}."),
        (counts["too_large"], f"Files over the size limit and not examined: {counts['too_large']}."),
        (found - ids, f"Discovered records missing from the inventory: {len(found - ids)}."),
        (skipped_lines, f"Lines over the inspection limit: {skipped_lines}."),
        (changed, f"Discovered uses changed in the inventory: {changed}. Reconcile them with the source."),
        (ids and not found, "The discovery record contains no findings matching this inventory."),
        (not counts["files_examined"], "No files were examined.")) if hit]
    limits = [f"Not examined by design: binary files, {counts['binary']}; links and special files, {counts['links_and_special']}."]
    if d["folders_skipped"]:
        limits.append("Folders skipped by design: " + ", ".join(d["folders_skipped"]) + ".")
    limits.append("Not covered: " + "; ".join(d["not_covered"]) + ".")
    return {"status": "incomplete" if reasons else "complete-within-scope", "reasons": reasons, "limits": limits,
            "scope_label": d["scope_label"], "collected_utc": d["timestamp_utc"], "discovery_record_id": d.get("record_id"),
            "counts": counts, "records_added_after_discovery": len(ids - found)}

def summarize(findings):
    def count(field, values):
        n = Counter(f[field] for f in findings)
        return {v: n[v] for v in values}
    vulnerable = [f for f in findings if f["cnsa_status"] in cnsa.QUANTUM_VULNERABLE]
    unconfirmed = [f for f in vulnerable if f["evidence_state"] in ("candidate", "unknown")]
    return {"records": len(findings), "priority": count("priority", PRIORITIES),
            "policy_status": count("cnsa_status", cnsa.LABELS), "evidence_state": count("evidence_state", EVIDENCE_STATES),
            "migration_status": dict(sorted(Counter(f["migration_status"] or "not recorded" for f in findings).items())),
            "quantum_vulnerable_with_evidence": len(vulnerable) - len(unconfirmed),
            "quantum_vulnerable_unconfirmed": len(unconfirmed),
            "without_owner": sum("owner" in f["missing"] for f in findings)}

def check_assessment(data):
    """Refuse inconsistent v2 reports before rendering any management conclusions."""
    rows = data.get("findings")
    if not isinstance(rows, list) or any(not isinstance(r, dict) for r in rows):
        raise ValueError("invalid assessment findings")
    if len({r["asset_id"] for r in rows}) != len(rows):
        raise ValueError("duplicate assessment record")
    cover = data["coverage"]
    if cover["status"] not in ("complete-within-scope", "incomplete", "not-recorded") or (
            (cover["status"] == "complete-within-scope") != (cover["reasons"] == [])):
        raise ValueError("inconsistent assessment coverage")
    if any(r["priority"] not in PRIORITIES or r["cnsa_status"] not in cnsa.LABELS
           or r["evidence_state"] not in EVIDENCE_STATES for r in rows):
        raise ValueError("unrecognized assessment category")
    if data["summary"] != summarize(rows):
        raise ValueError("assessment summary does not match findings, rerun assess")

def assess(path, discovery=None, engagement="", assessor="", reviewer="", approval="draft", supersedes=""):
    if approval not in APPROVALS:
        raise ValueError("invalid approval status")
    if approval in ("reviewed", "approved") and not reviewer.strip():
        raise ValueError(f"approval status '{approval}' needs a named reviewer")
    raw = _inventory_bytes(path)
    rows = _parse_inventory(raw)
    findings = sorted((evaluate_asset(row) for row in rows),
                      key=lambda x: (PRIORITIES.index(x["priority"]), -x["score"], x["evidence_state"] == "candidate", x["asset_id"]))
    return {"kind": "assessment", "schema_version": 2, "timestamp_utc": timestamp(),
            "scope": "Heuristic triage of recorded evidence, not validated risk or compliance.",
            "governance": {"engagement": engagement, "assessor": assessor, "reviewer": reviewer,
                           "approval": approval, "supersedes": supersedes},
            "inventory_sha256": hashlib.sha256(raw).hexdigest(),
            "policy": cnsa.policy_reference(), "coverage": coverage(rows, discovery),
            "scoring": "Algorithm 1–4 + sensitivity 0–3 + exposure 0–2 + confidentiality 0–2 for confidentiality-related purpose; missing evidence priority floor high.",
            "summary": summarize(findings),
            "findings": findings}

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
