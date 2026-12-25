"""Track what is being done about each record, and check those claims against the newest assessment."""
from collections import Counter
import csv
import datetime as dt
from pathlib import Path
from .assessment import PRIORITIES, check_assessment
from .common import MAX_CSV_BYTES, MAX_RECORDS, csv_original, csv_safe, load_json
from .probes import timestamp

COLUMNS = ("action_id", "asset_id", "what", "priority", "starting_algorithm", "current_algorithm", "found_in_latest",
           "target", "owner", "phase", "target_date", "blocked_by", "acceptance_criteria", "rollback_plan",
           "acceptance_authority", "accepted_on", "acceptance_evidence", "exception_approver", "exception_expires", "notes")
PHASES = {
    "not-started": "Nothing decided yet", "engineering": "Requirements and design", "procurement": "Waiting on purchase or supplier",
    "scheduled": "Change approved and dated", "installed": "Changed, not yet accepted", "accepted": "Tested and signed off",
    "exception": "Approved to stay as it is until a date", "no-action": "Reviewed; nothing to change",
}
OPEN = ("not-started", "engineering", "procurement", "scheduled", "installed")
DATES = ("target_date", "accepted_on", "exception_expires")

def assessment(path):
    data = load_json(path, "assessment")
    if data.get("kind") != "assessment" or data.get("schema_version") != 2:
        raise ValueError("needs an assessment from version 0.2.0 or later")
    check_assessment(data)
    return data

def read_register(path):
    source = Path(path)
    if source.stat().st_size > MAX_CSV_BYTES:
        raise ValueError("register is too large")
    with source.open(encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f, strict=True)
        if reader.fieldnames != list(COLUMNS):
            raise ValueError("register header must match the one this toolkit writes")
        rows, assets, actions = [], set(), set()
        for i, row in enumerate(reader, 2):
            if None in row or any(v is None for v in row.values()):
                raise ValueError(f"register row {i}: incorrect number of columns")
            row = {k: csv_original(v.strip()) for k, v in row.items()}
            if not any(row.values()):
                continue
            if not row["asset_id"] or row["asset_id"] in assets or not row["action_id"] or row["action_id"] in actions:
                raise ValueError(f"register row {i}: missing or repeated action or asset ID")
            if row["phase"] not in PHASES:
                raise ValueError(f"register row {i}: phase must be one of {', '.join(PHASES)}")
            for field in DATES:
                try:
                    row[field] and dt.date.fromisoformat(row[field])
                except ValueError as e:
                    raise ValueError(f"register row {i}: {field} must look like 2027-06-30") from e
            assets.add(row["asset_id"])
            actions.add(row["action_id"])
            rows.append(row)
            if len(rows) > 2 * MAX_RECORDS:
                raise ValueError("register has too many rows")
    return rows

def register(assessment_path, output, previous=None):
    """Start a register, or refresh one. What people typed is never changed, and no row is dropped."""
    data = assessment(assessment_path)
    rows = read_register(previous) if previous else []
    known, latest = {r["asset_id"]: r for r in rows}, {f["asset_id"]: f for f in data["findings"]}
    number = max([int(r["action_id"][4:]) for r in rows if r["action_id"].startswith("MIG-") and r["action_id"][4:].isdecimal()] or [0])
    for f in data["findings"]:
        row = known.get(f["asset_id"])
        if row is None:
            number += 1
            row = dict.fromkeys(COLUMNS, "")
            row.update(action_id=f"MIG-{number:05d}", asset_id=f["asset_id"], what=f["dependency"],
                       starting_algorithm=f["algorithm"], owner=f["owner"], phase="not-started")
            rows.append(row)
        row.update(priority=f["priority"], current_algorithm=f["algorithm"])
    for row in rows:
        row["found_in_latest"] = "yes" if row["asset_id"] in latest else "no"
    with Path(output).open("x", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, COLUMNS)
        writer.writeheader()
        writer.writerows({k: csv_safe(v) for k, v in r.items()} for r in rows)
    return {"rows": len(rows), "new": len(rows) - len(known)}

def check(row, finding, today, complete):
    """Return what is wrong or missing for one action, in plain words."""
    issues, phase, day = [], row["phase"], today.isoformat()
    def need(condition, text):
        if condition:
            issues.append(text)
    urgent = finding is not None and finding["priority"] in ("critical", "high")
    still_there = finding is not None and finding["algorithm"].lower() == row["starting_algorithm"].lower()
    if phase in OPEN:
        need(not row["owner"] and (urgent or phase != "not-started"), "No owner.")
        need(not row["target_date"] and (urgent or phase in ("scheduled", "installed")), "No target date.")
        need(row["target_date"] and row["target_date"] < day, "Overdue.")
        need(finding is None and complete, "No longer found. Confirm the change, then record acceptance.")
    if phase in ("scheduled", "installed", "accepted"):
        need(not row["acceptance_criteria"], "No acceptance criteria.")
        need(not row["rollback_plan"], "No rollback plan.")
    if phase == "accepted":
        for field, label in (("accepted_on", "acceptance date"), ("acceptance_evidence", "acceptance evidence"),
                             ("acceptance_authority", "acceptance authority")):
            need(not row[field], f"Accepted without {'an ' + label}.")
        need(row["accepted_on"] > day, "Acceptance date is in the future.")
        need(row["acceptance_authority"] and row["acceptance_authority"].lower() == row["owner"].lower(),
             "Accepted by its own owner. Someone independent should sign.")
        need(still_there, "Marked accepted, but the newest assessment still finds the original algorithm.")
        need(finding is None and not complete, "Cannot confirm removal, because the newest assessment is incomplete.")
    if phase == "exception":
        need(not row["exception_approver"], "Exception without an approver.")
        need(not row["exception_expires"], "Exception without an end date.")
        need(row["exception_expires"] and row["exception_expires"] < day, "Exception has expired.")
    need(phase == "no-action" and not row["notes"], "No reason given for taking no action.")
    return issues

def progress(register_path, assessment_path, as_of=None):
    data, rows = assessment(assessment_path), read_register(register_path)
    today = dt.date.fromisoformat(as_of) if as_of else dt.datetime.now(dt.timezone.utc).date()
    latest, complete = {f["asset_id"]: f for f in data["findings"]}, data["coverage"]["status"] == "complete-within-scope"
    actions = []
    for row in rows:
        finding = latest.get(row["asset_id"])
        actions.append({"action_id": row["action_id"], "asset_id": row["asset_id"], "what": row["what"],
                        "priority": finding["priority"] if finding else "not in latest", "owner": row["owner"], "phase": row["phase"],
                        "target_date": row["target_date"], "issues": check(row, finding, today, complete)})
    known = {r["asset_id"] for r in rows}
    for f in data["findings"]:
        if f["asset_id"] not in known:
            actions.append({"action_id": "", "asset_id": f["asset_id"], "what": f["dependency"], "priority": f["priority"],
                            "owner": f["owner"], "phase": "not in register", "target_date": "", "issues": ["Not in the register."]})
    order = PRIORITIES + ("not in latest",)
    actions.sort(key=lambda x: (not x["issues"], order.index(x["priority"]), x["action_id"]))
    phases = Counter(x["phase"] for x in actions)
    return {"kind": "progress", "schema_version": 1, "timestamp_utc": timestamp(), "as_of": today.isoformat(),
            "assessment_record_id": data.get("record_id"), "coverage_status": data["coverage"]["status"],
            "scope": "Compares recorded plans with the newest assessment. It does not test any system.",
            "summary": {"actions": len(actions), "phases": {p: phases[p] for p in (*PHASES, "not in register") if phases[p]},
                        "accepted_and_consistent": sum(x["phase"] == "accepted" and not x["issues"] for x in actions),
                        "accepted_with_issues": sum(x["phase"] == "accepted" and bool(x["issues"]) for x in actions),
                        "overdue": sum("Overdue." in x["issues"] for x in actions),
                        "with_issues": sum(bool(x["issues"]) for x in actions)},
            "actions": actions}

WATCHED = ("algorithm", "cnsa_status", "priority", "evidence_state", "owner", "migration_status")

def compare(before_path, after_path):
    before, after = assessment(before_path), assessment(after_path)
    old, new = ({f["asset_id"]: f for f in d["findings"]} for d in (before, after))
    cautions = []
    for label, d in (("earlier", before), ("later", after)):
        if d["coverage"]["status"] != "complete-within-scope":
            cautions.append(f"The {label} assessment's coverage is {d['coverage']['status']}, so records may be missing from it.")
    if before["timestamp_utc"] > after["timestamp_utc"]:
        cautions.append("The assessment given as earlier was made after the other one.")
    if before["policy"]["policy_id"] != after["policy"]["policy_id"]:
        cautions.append("The two used different policy registers, so some changes come from the rules and not from your systems.")
    if before.get("tool", {}).get("version") != after.get("tool", {}).get("version"):
        cautions.append("The two used different toolkit versions, which can change what is found.")
    if before["coverage"].get("scope_label") != after["coverage"].get("scope_label"):
        cautions.append("The two name different scopes.")
    def brief_row(f, change, details=""):
        return {"change": change, "asset_id": f["asset_id"], "what": f["dependency"], "algorithm": f["algorithm"],
                "priority": f["priority"], "details": details}
    changes = [brief_row(new[i], "added") for i in sorted(new.keys() - old.keys())]
    changes += [brief_row(old[i], "no longer found") for i in sorted(old.keys() - new.keys())]
    for i in sorted(old.keys() & new.keys()):
        moved = [f"{k}: {old[i][k] or 'blank'} to {new[i][k] or 'blank'}" for k in WATCHED if old[i][k] != new[i][k]]
        if moved:
            changes.append(brief_row(new[i], "changed", "; ".join(moved)))
    def total(d):
        s = d["summary"]
        return {"records": s["records"], "quantum_vulnerable_with_evidence": s["quantum_vulnerable_with_evidence"],
                "quantum_vulnerable_unconfirmed": s["quantum_vulnerable_unconfirmed"], **s["priority"]}
    count = Counter(c["change"] for c in changes)
    return {"kind": "comparison", "schema_version": 1, "timestamp_utc": timestamp(),
            "scope": "'No longer found' means the later assessment did not find it. That is not proof of removal.",
            "before": {"record_id": before.get("record_id"), "timestamp_utc": before["timestamp_utc"], **total(before)},
            "after": {"record_id": after.get("record_id"), "timestamp_utc": after["timestamp_utc"], **total(after)},
            "cautions": cautions, "summary": {k: count[k] for k in ("added", "no longer found", "changed")},
            "unchanged": len(old.keys() & new.keys()) - count["changed"], "changes": changes}
