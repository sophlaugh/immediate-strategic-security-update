"""A one-page summary, with a register behind it, built from an assessment. No scripts or remote content."""
from html import escape
from pathlib import Path
from . import cnsa
from .assessment import EVIDENCE_STATES, PRIORITIES, check_assessment
from .common import load_json

AUDIENCES = ("technical", "management", "external")
TONE = {"legacy": "f", "replace": "a", "size-unknown": "a", "purpose-unknown": "a", "cnsa-1.0-interim": "b", "protocol-upgrade": "b",
        "undetermined": "c", "purpose-mismatch": "c", "hybrid-review": "d", "restricted-use": "d",
        "pqc-other-parameter": "d", "not-listed": "c", "cnsa-2.0-parameter": "e"}
CSS = """:root{color-scheme:light}*{box-sizing:border-box}body{margin:0;background:#eef1f4;color:#17212b;
font:15px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif}main{max-width:980px;margin:0 auto;background:#fff;padding:36px 44px}
h1{font-size:27px;line-height:1.2;margin:0 0 4px;overflow-wrap:anywhere}h2{font-size:18px;margin:22px 0 6px}p{margin:0 0 8px;max-width:78ch}
.sub{color:#52606d}.stop{background:#5b1033;color:#fff;padding:12px 16px;margin:14px 0}.stop b{display:block;font-size:17px}
.ok{border:1px solid #9fb0bf;padding:10px 16px;margin:14px 0}.n{display:flex;flex-wrap:wrap;gap:8px 28px;margin:16px 0 6px}
.n div{flex:1 1 140px}.n b{display:block;font-size:32px;line-height:1.1}.n span{color:#52606d;font-size:13px;display:block}
.bar{display:flex;height:18px;margin:10px 0 8px;gap:2px}.key{list-style:none;padding:0;margin:0;columns:2;column-gap:32px;font-size:14px}
.key li{display:flex;gap:8px;align-items:baseline;break-inside:avoid;padding:1px 0}.key b{min-width:2em;text-align:right}
i{flex:none;width:11px;height:11px;display:inline-block}.f{background:#5b1033}.a{background:#c23b3f}.b{background:#c9791b}
.c{background:#8693a0}.d{background:#3b76b0}.e{background:#1f7a54}ol{margin:0;padding-left:22px}.w{overflow-x:auto}
table{border-collapse:collapse;width:100%;min-width:640px;font-size:13px}th,td{text-align:left;vertical-align:top;padding:6px 10px 6px 0;border-bottom:1px solid #d9dfe5}
th{color:#52606d;font-weight:600}td{overflow-wrap:break-word}.t{min-width:0;font-size:14px}footer{margin-top:16px;padding-top:10px;border-top:1px solid #d9dfe5;color:#52606d;font-size:12px}
footer p{max-width:none;margin:0 0 4px}.back{margin-top:44px;padding-top:28px;border-top:3px solid #17212b}
@media(max-width:600px){main{padding:24px 18px}h1{font-size:23px}.key{columns:1}}
@page{size:letter;margin:13mm}@page register{size:letter landscape;margin:12mm}@media print{body{background:#fff;font-size:11px;line-height:1.35}p{max-width:none;margin-bottom:4px}.stop,.ok{padding:7px 12px;margin:8px 0}.stop b{font-size:13px}.n{margin:8px 0 2px;gap:4px 14px}.n div{flex-basis:90px}.n span{font-size:10.5px}.bar{height:12px;margin:5px 0}footer{font-size:9.5px;margin-top:8px;padding-top:6px}main{padding:0;max-width:none}h1{font-size:19px}h2{font-size:13px;margin:9px 0 3px}
.n b{font-size:21px}.key{font-size:10.5px}table{min-width:0;font-size:9.5px}.t{font-size:10.5px}.t td,.t th{padding:3px 8px 3px 0}.back{page:register;break-before:page;margin:0;padding:0;border:0}
tr{break-inside:avoid}.bar,i,.stop{print-color-adjust:exact;-webkit-print-color-adjust:exact}}"""

def e(value):
    return escape(str(value if value is not None else ""))

def short(value, size):
    text = str(value or "")
    return e(text if len(text) <= size else text[:size - 1] + "…")

def records(n):
    return "1 record" if n == 1 else f"{n:,} records"

def table(heads, rows, css=""):
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>" for row in rows)
    return f'<div class="w"><table class="{css}"><thead><tr>{"".join(f"<th>{h}</th>" for h in heads)}</tr></thead><tbody>{body}</tbody></table></div>'

def banner(cover, records):
    reasons = " ".join(e(r) for r in cover["reasons"])
    if not records:
        warning = " INCOMPLETE ASSESSMENT. " + reasons if cover["status"] != "complete-within-scope" else ""
        return f'<div class="stop"><b>NO RECORDS: NO CONCLUSION</b>An empty inventory says nothing about readiness.{warning}</div>'
    if cover["status"] == "incomplete":
        return f'<div class="stop"><b>INCOMPLETE ASSESSMENT</b>{reasons} Resolve this before drawing an overall conclusion.</div>'
    if cover["status"] == "not-recorded":
        return f'<div class="stop"><b>INCOMPLETE ASSESSMENT: COVERAGE NOT RECORDED</b>{reasons}</div>'
    return (f'<div class="ok"><b>Coverage: complete within the stated scope.</b> {cover["counts"]["files_examined"]:,} files examined. '
            "The scope has limits, which are listed after this page.</div>")

def brief(path, output, title="Post-quantum readiness brief", audience="technical", progress=None):
    data = load_json(path, "brief input")
    if data.get("kind") != "assessment" or data.get("schema_version") != 2:
        raise ValueError("brief needs an assessment produced by this version of the toolkit")
    if audience not in AUDIENCES:
        raise ValueError("invalid audience")
    check_assessment(data)
    plan = load_json(progress, "progress record") if progress else None
    if plan and plan.get("schema_version") != 2:
        raise ValueError("the progress record came from another version of the toolkit. Run progress again")
    if plan and (plan.get("kind") != "progress" or not data.get("record_id") or plan.get("assessment_record_id") != data["record_id"]):
        raise ValueError("the progress record belongs to a different assessment")
    rows, total, cover, gov = data["findings"], data["summary"], data["coverage"], data["governance"]
    open_audience, technical = audience != "external", audience == "technical"
    def where(r):
        # A discovered record names a file, which only the technical edition shows.
        return r["dependency"] if technical or not r["asset_id"].startswith("SCAN-") else r["dependency"].split(" in ", 1)[0]
    status, evidence, priority = total["policy_status"], total["evidence_state"], total["priority"]
    figures = ((total["records"], "records", ""),
               (total["quantum_vulnerable_with_evidence"], "quantum-vulnerable, with evidence", ""),
               (total["quantum_vulnerable_unconfirmed"], "possibly quantum-vulnerable, not confirmed", ""),
               (status["legacy"], "outdated protocols, ciphers or hashes", ""),
               (priority["critical"] + priority["high"], "critical or high priority", f"{priority['critical']} critical, {priority['high']} high"))
    bar = "".join(f'<span class="{TONE[s]}" style="flex:{n}"></span>' for s, n in status.items() if n)
    key = "".join(f'<li><i class="{TONE[s]}"></i><b>{n}</b> {e(cnsa.LABELS[s])}</li>' for s, n in status.items() if n)
    states = "; ".join(f"{n} {s}" for s, n in evidence.items() if n) or "none"
    top = ""
    if open_audience and rows:
        top = "<h2>First five by priority</h2>" + table(("Priority", "What", "Algorithm", "Owner", "Next step"), (
            (e(r["priority"].capitalize()), short(where(r), 60), short(r["algorithm"] or "Not identified", 28),
             short(r["owner"] or "Unassigned", 28), short(r["action"], 90)) for r in rows[:5]), "t")
    asks = []
    if cover["status"] != "complete-within-scope":
        asks.append("Close the coverage gaps named at the top of this page.")
    if total["without_owner"]:
        asks.append(f"Name an owner: {records(total['without_owner'])} without one.")
    if evidence["candidate"] + evidence["unknown"]:
        asks.append(f"Confirm the evidence: {records(evidence['candidate'] + evidence['unknown'])} unconfirmed or without any.")
    provisional = sum("Provisional:" in r["priority_reason"] for r in rows)
    if provisional:
        asks.append(f"Add sensitivity, exposure and confidentiality: {records(provisional)} with a provisional priority.")
    if status["legacy"]:
        asks.append("Remove outdated protocols, ciphers and hashes, and test the change before production.")
    if total["quantum_vulnerable_with_evidence"]:
        asks.append("Ask each supplier in writing for its post-quantum upgrade date.")
    if plan and plan["summary"]["with_issues"]:
        asks.append(f"Resolve migration issues: {plan['summary']['with_issues']:,} actions, {plan['summary']['overdue']:,} of them overdue.")
    if plan and plan["summary"]["accepted_unconfirmed"]:
        asks.append(f"Confirm what replaced the original algorithm in {plan['summary']['accepted_unconfirmed']:,} accepted actions.")
    p = data["policy"]
    tool = data.get("tool", {})
    names = "".join(f"{label}: {short(gov[k] or 'not recorded', 60)}. " for k, label in (
        ("engagement", "Engagement"), ("assessor", "Assessor"), ("reviewer", "Reviewer"))) if open_audience else ""
    page = f"""<h1>{short(title, 110)}</h1><p class="sub">{e(gov['approval'].upper())} · {e(audience)} edition · recorded {e(data['timestamp_utc'][:16].replace('T', ' '))} UTC</p>
{banner(cover, total['records'])}
<div class="n">{''.join(f'<div><b>{n:,}</b><span>{t}</span><span>{x}</span></div>' for n, t, x in figures)}</div>
<h2>How the records compare with CNSA</h2>
<p>CNSA 2.0 is the algorithm suite the National Security Agency sets for National Security Systems. Others can use it as a benchmark.</p>
<div class="bar" aria-hidden="true">{bar}</div><ul class="key">{key}</ul>
<h2>How strong the evidence is</h2><p>{e(states)}. "Documented" means a file or document says so. It does not show what is running.</p>
{top}<h2>Decisions to make now</h2><ol>{''.join(f'<li>{a}</li>' for a in asks) or '<li>Review the register and set the next assessment date.</li>'}</ol>
<footer><p>{names}Produced by pqc-readiness {e(tool.get('version', 'unknown'))}. Record {e(data.get('record_id', 'not recorded'))}. Policy register {e(p['policy_id'])}. Inventory SHA-256 {e(data['inventory_sha256'][:16])}.</p>
<p>This is recorded evidence put in order. It is not a certification, a compliance finding or a measure of overall readiness.</p></footer>"""
    back = "<h2>What this assessment covers</h2>"
    if open_audience and cover.get("scope_label"):
        back += f"<p>Examined: {e(cover['scope_label'])}, collected {e(cover['collected_utc'][:10])}.</p>"
    if cover.get("records_added_after_discovery"):
        back += f'<p>Inventory records added outside discovery: {int(cover["records_added_after_discovery"]):,}.</p>'
    notes = cover["reasons"] + cover["limits"] if open_audience else cover["reasons"] + cover["limits"][:1]
    back += "<ul>" + "".join(f"<li>{e(x)}</li>" for x in notes) + "</ul>"
    if plan:
        s = plan["summary"]
        back += (f"<h2>Migration progress on {e(plan['as_of'])}</h2><p>{s['accepted_confirmed']:,} of {s['actions']:,} actions are accepted, and this assessment shows an "
                 f"acceptable replacement. {s['accepted_unconfirmed']:,} are accepted but the replacement is not confirmed. {s['accepted_with_issues']:,} are marked accepted but have a problem. {s['reopened']:,} were accepted before and have been reopened. {s['overdue']:,} are overdue.</p>")
        back += "<p>By phase: " + e("; ".join(f"{n} {k}" for k, n in s["phases"].items())) + ".</p>"
        troubled = [x for x in plan["actions"] if x["issues"] or x["unconfirmed"]]
        if open_audience and troubled:
            back += table(("Action", "Record", "Priority", "Owner", "Phase", "Target date", "What needs attention"), (
                (e(x["action_id"] or "None"), e(x["asset_id"]), e(x["priority"].capitalize()), e(x["owner"] or "Unassigned"), e(x["phase"]),
                 e(x["target_date"] or "None"), e(" ".join(x["issues"]) or x["unconfirmed"])) for x in troubled))
    if audience == "external":
        back += "<p>Asset names, owners, locations and evidence are withheld from this edition.</p>"
    else:
        listed = {level: sum(r["priority"] == level for r in rows) for level in PRIORITIES}
        back += "<h2>Migration status</h2><p>" + e("; ".join(f"{n} {s}" for s, n in total["migration_status"].items()) or "none") + ".</p>"
        back += (f"<h2>Register</h2><p>Every record is listed, highest priority first: {listed['critical']} critical, {listed['high']} high, "
                 f"{listed['medium']} medium and {listed['low']} low, {len(rows)} in all.</p>")
        heads = ["ID", "Priority", "What", "Algorithm", "Policy comparison", "Evidence", "Owner", "Migration", "Still needed"]
        if technical:
            heads += ["Why this priority", "Evidence reference"]
        back += table(heads, ([e(r["asset_id"]), e(r["priority"].capitalize()), e(where(r)), e(r["algorithm"] or "Not identified"),
                               e(cnsa.LABELS[r["cnsa_status"]]), e(r["evidence_state"].capitalize()), e(r["owner"] or "Unassigned"),
                               e(r["migration_status"] or "Not recorded"), e(", ".join(r["missing"]) or "Nothing")]
                              + ([e(r["priority_reason"]), e(r["evidence"] or "None")] if technical else []) for r in rows))
        back += "<h2>Evidence words</h2><ul>" + "".join(f"<li><b>{e(k.capitalize())}:</b> {e(v)}.</li>" for k, v in EVIDENCE_STATES.items()) + "</ul>"
    back += "<h2>Policy sources</h2><ul>" + "".join(f"<li>{e(x)}</li>" for x in p["sources"]) + "</ul>"
    body = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{short(title, 110)}</title><style>{CSS}</style></head><body><main>
{page}
<div class="back">{back}</div></main></body></html>
"""
    with Path(output).open("x", encoding="utf-8") as f:
        f.write(body)
