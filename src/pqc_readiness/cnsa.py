"""Look up named algorithms in the versioned policy register. A comparison, not a compliance decision."""
from importlib.resources import files
import json
import re

POLICY = json.loads(files(__package__).joinpath("policy/cnsa.json").read_text(encoding="utf-8"))
LABELS = POLICY["statuses"]
QUANTUM_VULNERABLE = frozenset({"replace", "size-unknown", "purpose-unknown", "cnsa-1.0-interim"})
_ENTRIES = [(re.compile(e["match"]), e) for e in POLICY["entries"]]

def policy_reference():
    return {"policy_id": POLICY["policy_id"], "title": POLICY["title"], "applies_to": POLICY["applies_to"],
            "sources": [f"{s['document']}, {s['version']} ({s['date']})" for s in POLICY["sources"].values()]}

def judge(algorithm, purpose="unknown"):
    """Return status, basis and the provision relied on for one algorithm in one use."""
    name = algorithm.strip().lower()
    for pattern, entry in _ENTRIES:
        m = pattern.fullmatch(name)
        if not m or "minimum_size" in entry and int(m[2]) < entry["minimum_size"]:
            continue
        source = POLICY["sources"][entry["source"]]
        status, basis = entry["status"], entry["basis"]
        allowed = entry.get("purposes")
        if allowed and purpose in ("unknown", "other"):
            # A default result must not credit an algorithm with a use that nobody recorded.
            status = entry.get("if_unrecorded", status)
            basis = f"Listed only for {' or '.join(allowed)}. The specific purpose is not recorded, so eligibility is unconfirmed. " + basis
            basis = basis.replace(" for this purpose", "")
        elif allowed and purpose not in allowed:
            # A quantum-vulnerable algorithm stays counted as vulnerable when its use is not permitted.
            status = entry.get("if_not_permitted", "purpose-mismatch")
            basis = f"Listed only for {' or '.join(allowed)}, but recorded for {purpose}."
            if status in QUANTUM_VULNERABLE:
                basis += " Interim status does not apply, and a quantum computer could break it."
        return {"status": status, "basis": basis, "provision": f"{source['document']}: {entry['provision']}"}
    basis = "This name is not in the policy register." if name and name != "unknown" else "The algorithm has not been identified."
    return {"status": "undetermined", "basis": basis, "provision": ""}
