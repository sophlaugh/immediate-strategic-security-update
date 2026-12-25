"""One self-contained page for decision makers, built from an assessment. No scripts or remote content."""
from html import escape
import json
from pathlib import Path
from . import cnsa

ORDER = ("legacy", "replace", "cnsa-1.0-interim", "undetermined", "hybrid-review",
         "pqc-other-parameter", "not-listed", "cnsa-2.0-firmware-only", "cnsa-2.0-parameter")
TONE = {"legacy": "f", "replace": "a", "cnsa-1.0-interim": "b", "undetermined": "c", "hybrid-review": "d",
        "pqc-other-parameter": "d", "not-listed": "c", "cnsa-2.0-firmware-only": "e", "cnsa-2.0-parameter": "e"}
CSS = """:root{color-scheme:light}*{box-sizing:border-box}body{margin:0;background:#eef1f4;color:#17212b;
font:16px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif}main{max-width:960px;margin:0 auto;background:#fff;padding:44px 48px}
h1{font-size:30px;line-height:1.2;margin:0 0 6px}h2{font-size:20px;margin:36px 0 10px}p{margin:0 0 12px;max-width:70ch}
.sub{color:#52606d}.n{display:flex;flex-wrap:wrap;gap:12px 40px;margin:28px 0 8px}.n div{flex:1 1 150px}
.n b{display:block;font-size:38px;line-height:1.1}.n span{color:#52606d;font-size:14px}
.bar{display:flex;height:22px;margin:20px 0 12px;gap:2px}.key{list-style:none;padding:0;margin:0}
.key li{display:flex;gap:10px;align-items:baseline;padding:3px 0}.key b{min-width:2.2em;text-align:right}
i{flex:none;width:12px;height:12px;display:inline-block}.f{background:#5b1033}.a{background:#c23b3f}.b{background:#c9791b}.c{background:#8693a0}
.d{background:#3b76b0}.e{background:#1f7a54}.w{overflow-x:auto}table{border-collapse:collapse;width:100%;min-width:680px;font-size:14px}
th,td{text-align:left;vertical-align:top;padding:9px 12px 9px 0;border-bottom:1px solid #d9dfe5}th{color:#52606d;font-weight:600}
td{overflow-wrap:anywhere;min-width:90px}footer{margin-top:36px;padding-top:16px;border-top:1px solid #d9dfe5;color:#52606d;font-size:14px}
@media(max-width:600px){main{padding:28px 18px}h1{font-size:25px}}@media print{body,main{background:#fff;padding:0}
.bar,i{print-color-adjust:exact;-webkit-print-color-adjust:exact}tr{break-inside:avoid}}"""

def brief(path, output, title="Post-quantum readiness brief"):
    source = Path(path)
    if source.stat().st_size > 20 * 1024 * 1024:
        raise ValueError("brief input exceeds 20 MiB")
    data = json.loads(source.read_text(encoding="utf-8"))
    rows = data.get("findings") if isinstance(data, dict) and data.get("kind") == "assessment" else None
    if not isinstance(rows, list) or any(not isinstance(r, dict) or "cnsa_status" not in r for r in rows):
        raise ValueError("brief needs an assessment produced by this version of the toolkit")
    def e(value):
        return escape(str(value if value is not None else ""))
    count = {s: 0 for s in ORDER}
    for r in rows:
        if r["cnsa_status"] not in count:
            raise ValueError("unrecognized status in assessment")
        count[r["cnsa_status"]] += 1
    vulnerable = count["replace"] + count["cnsa-1.0-interim"]
    guessed = sum(str(r.get("evidence", "")).startswith("candidate:") for r in rows)
    ranked = sorted(rows, key=lambda r: (ORDER.index(r["cnsa_status"]), -int(r.get("score", 0)), str(r.get("asset_id"))))
    act = [r for r in ranked if r["cnsa_status"] in ("legacy", "replace", "cnsa-1.0-interim", "undetermined")]
    figures = ((len(rows), "places cryptography was recorded"), (vulnerable, "rely on quantum-vulnerable algorithms"),
               (count["legacy"], "use outdated protocols or hashes"), (count["cnsa-2.0-parameter"], "name a CNSA 2.0 parameter"))
    bar = "".join(f'<span class="{TONE[s]}" style="flex:{count[s]}"></span>' for s in ORDER if count[s])
    key = "".join(f'<li><i class="{TONE[s]}"></i><b>{count[s]}</b> {e(cnsa.LABELS[s])}</li>' for s in ORDER if count[s])
    table = "".join(
        f"<tr><td>{e(r.get('dependency'))}</td><td>{e(r.get('algorithm')) or 'Unknown'}</td><td>{e(cnsa.LABELS[r['cnsa_status']])}</td>"
        f"<td>{e(r.get('owner')) or 'Unassigned'}</td><td>{e(r.get('evidence')) or 'None recorded'}</td></tr>" for r in act[:200])
    more = f"<p>{len(act) - 200} further records are in the assessment file.</p>" if len(act) > 200 else ""
    body = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{e(title)}</title><style>{CSS}</style></head><body><main>
<h1>{e(title)}</h1><p class="sub">Assessment recorded {e(str(data.get('timestamp_utc', 'unknown'))[:16].replace('T', ' '))} UTC</p>
<div class="n">{''.join(f'<div><b>{n}</b><span>{t}</span></div>' for n, t in figures)}</div>
<h2>How the records compare with CNSA</h2>
<p>CNSA 2.0 is the algorithm suite the National Security Agency sets for National Security Systems. Other organizations can use it as a benchmark; it is not their legal deadline.</p>
<div class="bar" aria-hidden="true">{bar}</div><ul class="key">{key}</ul>
<h2>What needs attention</h2>
<p>Outdated items come first, then algorithms a quantum computer could break, then items nobody has identified yet.{f" Records from source code that need a person to confirm them: {guessed}." if guessed else ""}</p>
<div class="w"><table><thead><tr><th>Where</th><th>Algorithm</th><th>Status</th><th>Owner</th><th>Evidence</th></tr></thead><tbody>{table}</tbody></table></div>{more}
<h2>Decisions to make now</h2>
<ol><li>Name an owner for every record marked Unassigned.</li><li>Add sensitivity, exposure and years of confidentiality, then run the assessment again so the order reflects your mission.</li>
<li>Disable outdated protocols, and test the change before production.</li><li>Ask each supplier for its post-quantum upgrade date in writing.</li>
<li>Record anything that cannot be upgraded in a mitigation plan.</li></ol>
<footer><p>This brief organizes recorded evidence. It is not a certification, a compliance finding or a complete inventory. A listed parameter does not show that an implementation is validated or in use.</p>
<p>Basis: {e(data.get('cnsa_source', cnsa.SOURCE))}. Handle as sensitive: it describes where protections are weakest.</p></footer>
</main></body></html>
"""
    with Path(output).open("x", encoding="utf-8") as f:
        f.write(body)
