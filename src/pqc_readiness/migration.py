"""Track what is being done about each record, and check those claims against the newest assessment."""
from collections import Counter
import csv
import datetime as dt
from pathlib import Path
from . import cnsa
from .assessment import PRIORITIES, check_assessment
from .common import MAX_CSV_BYTES, MAX_RECORDS, csv_original, csv_safe, load_json
from .probes import timestamp

COLUMNS = ("action_id", "asset_id", "what", "priority", "starting_algorithm", "starting_purpose", "current_algorithm", "found_in_latest",
           "target", "owner", "phase", "target_date", "blocked_by", "acceptance_criteria", "rollback_plan",
           "acceptance_authority", "accepted_on", "acceptance_evidence", "exception_approver", "exception_expires", "reopens", "notes")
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
        rows, actions = [], set()
        for i, row in enumerate(reader, 2):
            if None in row or any(v is None for v in row.values()):
                raise ValueError(f"register row {i}: incorrect number of columns")
            row = {k: csv_original(v.strip()) for k, v in row.items()}
            if not any(row.values()):
                continue
            if not row["asset_id"] or not row["action_id"] or row["action_id"] in actions:
                raise ValueError(f"register row {i}: missing asset ID, or missing or repeated action ID")
            if row["phase"] not in PHASES:
                raise ValueError(f"register row {i}: phase must be one of {', '.join(PHASES)}")
            for field in DATES:
                try:
                    row[field] and dt.date.fromisoformat(row[field])
                except ValueError as e:
                    raise ValueError(f"register row {i}: {field} must look like 2027-06-30") from e
            actions.add(row["action_id"])
            rows.append(row)
            if len(rows) > 2 * MAX_RECORDS:
                raise ValueError("register has too many rows")
    active(rows)
    return rows

def active(rows):
    """Return the one open or latest action for each asset, after checking the chain of reopened actions."""
    by_action, replaced = {r["action_id"]: r for r in rows}, {}
    for row in rows:
        if row["reopens"]:
            earlier = by_action.get(row["reopens"])
            if earlier is None or earlier["asset_id"] != row["asset_id"] or earlier["phase"] != "accepted" or row["reopens"] in replaced:
                raise ValueError(f"{row['action_id']}: 'reopens' must name one earlier accepted action for the same asset, used once")
            replaced[row["reopens"]] = row["action_id"]
    heads, linked = {}, 0
    for row in rows:
        if row["action_id"] not in replaced:
            if row["asset_id"] in heads:
                raise ValueError(f"asset {row['asset_id']} has two current actions")
            heads[row["asset_id"]] = row
            while row:
                linked, row = linked + 1, by_action.get(row["reopens"])
    if linked != len(rows):
        raise ValueError("the register has actions that reopen each other")
    return heads

def register(assessment_path, output, previous=None):
    """Start a register, or refresh one. What people typed is never changed, and no row is dropped.

    When the newest assessment contradicts an acceptance, that row is left exactly as it was signed
    and a new action that points back to it is opened.
    """
    data = assessment(assessment_path)
    rows = read_register(previous) if previous else []
    known, latest = active(rows), {f["asset_id"]: f for f in data["findings"]}
    number = max([int(r["action_id"][4:]) for r in rows if r["action_id"].startswith("MIG-") and r["action_id"][4:].isdecimal()] or [0])
    before, reopened, gathered = len(rows), 0, evidence_date(data)
    today = dt.datetime.now(dt.timezone.utc).date().isoformat()
    for f in data["findings"]:
        row = known.get(f["asset_id"])
        reason = contradiction(row, f) if row and row["phase"] == "accepted" and not predates(row, gathered, today) else ""
        if row is None or reason:
            signed = row
            number += 1
            row = dict.fromkeys(COLUMNS, "")
            row.update(action_id=f"MIG-{number:05d}", asset_id=f["asset_id"], what=f["dependency"],
                       starting_algorithm=f["algorithm"], starting_purpose=f["purpose"], owner=f["owner"], phase="not-started")
            if signed:
                reopened += 1
                row.update(reopens=signed["action_id"], owner=signed["owner"] or f["owner"],
                           notes=f"Reopened from {signed['action_id']} by the assessment of {data['timestamp_utc'][:10]}. {reason}")
            rows.append(row)
            known[f["asset_id"]] = row
        row.update(priority=f["priority"], current_algorithm=f["algorithm"])
    for row in known.values():
        row["found_in_latest"] = "yes" if row["asset_id"] in latest else "no"
    with Path(output).open("x", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, COLUMNS)
        writer.writeheader()
        writer.writerows({k: csv_safe(v) for k, v in r.items()} for r in rows)
    return {"rows": len(rows), "new": len(rows) - before - reopened, "reopened": reopened}

# A replacement in one of these states contradicts a claim that the work is finished.
UNRESOLVED = cnsa.QUANTUM_VULNERABLE | {"legacy", "protocol-upgrade", "purpose-mismatch"}

def evidence_date(data):
    """The day the evidence was gathered: the search if there was one, otherwise the assessment."""
    return str(data["coverage"].get("collected_utc") or data["timestamp_utc"])[:10]

def predates(row, gathered, today):
    """True when the evidence is older than the acceptance, so it can neither support nor contradict it."""
    return gathered < row["accepted_on"] <= today

def contradiction(row, finding):
    """Say how a finding disproves an acceptance. Blank means it does not. A missing record disproves nothing."""
    # A listed algorithm whose use is not recorded is a doubt, not a contradiction.
    unrecorded = finding is not None and finding["cnsa_status"] == "undetermined" and finding["cnsa_provision"]
    if finding is None or unrecorded or finding["cnsa_status"] == "cnsa-2.0-parameter":
        return ""
    if finding["algorithm"].lower() == row["starting_algorithm"].lower():
        return "Marked accepted, but the newest assessment still finds the original algorithm."
    if finding["cnsa_status"] in UNRESOLVED:
        return (f"Marked accepted, but the replacement is not acceptable. {finding['algorithm'] or 'No algorithm recorded'}: "
                f"{cnsa.LABELS[finding['cnsa_status']]}.")
    return ""

def confirmation(row, finding, coverage, older):
    """Say why an accepted action is not confirmed. Blank means the assessment supports it.

    The original algorithm being gone is never enough. The same record must show an acceptable
    replacement doing the same job, seen in use or validated, in a search that was complete.
    """
    if older:
        return "The newest evidence was gathered before this was accepted. Run a new assessment."
    if finding is None:
        return "The record is no longer found. That does not show what replaced it."
    if finding["purpose"] in ("unknown", "other") and finding["cnsa_provision"]:
        return "The purpose of the replacement is not recorded."
    if finding["cnsa_status"] != "cnsa-2.0-parameter":
        return f"The replacement, {finding['algorithm'] or 'not identified'}, needs review: {cnsa.LABELS[finding['cnsa_status']]}."
    if row["starting_purpose"] in ("", "unknown", "other"):
        return "The purpose of the original algorithm was not recorded, so nobody can tell whether the replacement covers it."
    if finding["purpose"] != row["starting_purpose"]:
        return f"The original was used for {row['starting_purpose']}, but the replacement is recorded for {finding['purpose']}."
    if finding["dependency"] != row["what"]:
        return "The record now describes something else, so the replacement cannot be matched to the original."
    if finding["evidence_state"] not in ("observed", "validated"):
        return f"The replacement is not verified. Its evidence is '{finding['evidence_state']}', not observed or validated."
    if coverage != "complete-within-scope":
        return f"Remaining use of the original cannot be ruled out, because coverage is {coverage.replace('-', ' ')}."
    return ""

def check(row, finding, today, complete, older):
    """Return what is wrong or missing for one action, in plain words."""
    issues, phase, day = [], row["phase"], today.isoformat()
    def need(condition, text):
        if condition:
            issues.append(text)
    urgent = finding is not None and finding["priority"] in ("critical", "high")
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
        disproved = "" if older else contradiction(row, finding)
        need(disproved, disproved + " Refresh the register to reopen this action.")
        need(finding is None and not complete and not older, "Cannot confirm removal, because the newest assessment is incomplete.")
    if phase == "exception":
        need(not row["exception_approver"], "Exception without an approver.")
        need(not row["exception_expires"], "Exception without an end date.")
        need(row["exception_expires"] and row["exception_expires"] < day, "Exception has expired.")
    if phase == "no-action":
        need(not row["notes"], "No reason given for taking no action.")
        need(finding is not None and finding["cnsa_status"] in UNRESOLVED,
             "Marked no action, but it still needs migration. Use an exception with an approver and an end date.")
    return issues

def progress(register_path, assessment_path, as_of=None):
    data, rows = assessment(assessment_path), read_register(register_path)
    today = dt.date.fromisoformat(as_of) if as_of else dt.datetime.now(dt.timezone.utc).date()
    latest, complete = {f["asset_id"]: f for f in data["findings"]}, data["coverage"]["status"] == "complete-within-scope"
    actions, current = [], active(rows)
    for row in current.values():
        finding = latest.get(row["asset_id"])
        older = row["phase"] == "accepted" and predates(row, evidence_date(data), today.isoformat())
        issues = check(row, finding, today, complete, older)
        actions.append({"action_id": row["action_id"], "asset_id": row["asset_id"], "what": row["what"],
                        "priority": finding["priority"] if finding else "not in latest", "owner": row["owner"], "phase": row["phase"],
                        "target_date": row["target_date"], "reopens": row["reopens"], "issues": issues,
                        "unconfirmed": confirmation(row, finding, data["coverage"]["status"], older) if row["phase"] == "accepted" and not issues else ""})
    for f in data["findings"]:
        if f["asset_id"] not in current:
            actions.append({"action_id": "", "asset_id": f["asset_id"], "what": f["dependency"], "priority": f["priority"],
                            "owner": f["owner"], "phase": "not in register", "target_date": "", "reopens": "", "issues": ["Not in the register."], "unconfirmed": ""})
    order = PRIORITIES + ("not in latest",)
    actions.sort(key=lambda x: (not x["issues"], not x["unconfirmed"], order.index(x["priority"]), x["action_id"]))
    phases = Counter(x["phase"] for x in actions)
    return {"kind": "progress", "schema_version": 2, "timestamp_utc": timestamp(), "as_of": today.isoformat(),
            "assessment_record_id": data.get("record_id"), "coverage_status": data["coverage"]["status"],
            "scope": "Compares recorded plans with the newest assessment. It does not test any system.",
            "summary": {"actions": len(actions), "phases": {p: phases[p] for p in (*PHASES, "not in register") if phases[p]},
                        "accepted_confirmed": sum(x["phase"] == "accepted" and not x["issues"] and not x["unconfirmed"] for x in actions),
                        "accepted_unconfirmed": sum(bool(x["unconfirmed"]) for x in actions),
                        "accepted_with_issues": sum(x["phase"] == "accepted" and bool(x["issues"]) for x in actions),
                        "reopened": sum(bool(x["reopens"]) for x in actions),
                        "overdue": sum("Overdue." in x["issues"] for x in actions),
                        "with_issues": sum(bool(x["issues"]) for x in actions)},
            "actions": actions,
            # Acceptances that later evidence contradicted, exactly as they were signed.
            "superseded_acceptances": [{**{k: r[k] for k in ("action_id", "asset_id", "what", "starting_algorithm", "starting_purpose", "current_algorithm", "acceptance_criteria",
                                        "acceptance_authority", "accepted_on", "acceptance_evidence")}, "reopened_as": next(x["action_id"] for x in rows if x["reopens"] == r["action_id"])}
                                       for r in rows if r is not current[r["asset_id"]]]}

WATCHED = ("dependency", "algorithm", "purpose", "cnsa_status", "priority", "evidence_state", "sensitivity", "exposure",
           "confidentiality_years", "owner", "migration_status")

def shown(value):
    return "blank" if value in (None, "") else value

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
        moved = [f"{k}: {shown(old[i][k])} to {shown(new[i][k])}" for k in WATCHED if old[i][k] != new[i][k]]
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
