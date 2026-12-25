"""Command entry point; no network access without an explicit --authorized flag."""
import argparse
import csv
import io
import json
from pathlib import Path
import sys
import unicodedata
from . import __version__
from . import assessment as a
from . import brief as b
from . import cyclonedx, migration as m, observed
from . import discovery as d
from . import probes as p
from .common import csv_safe, load_json, stamp

def write_output(data, output=None):
    text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    if output:
        # Do not silently overwrite existing evidence.
        with Path(output).open("x", encoding="utf-8") as f:
            f.write(text)
    else:
        print(text, end="")

def report(path, fmt, output):
    data = load_json(path, "report input")
    if data.get("kind") not in {"assessment", "cbom", "discovery", "progress", "comparison", "tls", "ssh", "integrity", "inventory"}:
        raise ValueError("unrecognized report object")
    if data["kind"] == "assessment" and data.get("schema_version") == 2:
        a.check_assessment(data)
    if fmt == "json":
        return write_output(data, output)
    rows = next((data[k] for k in ("findings", "assets", "files", "actions", "changes") if k in data), [data])
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise ValueError("invalid report records")
    completeness = data.get("coverage", {}).get("status") if data["kind"] == "assessment" else None
    if completeness:
        metadata = {"assessment_coverage": completeness, "assessment_id": data.get("record_id", ""),
                    "tool_version": data.get("tool", {}).get("version", ""),
                    "policy_id": data.get("policy", {}).get("policy_id", ""),
                    "inventory_sha256": data.get("inventory_sha256", "")}
        if fmt == "csv":
            rows = [{**row, **metadata} for row in rows] or [
                {**metadata, "report_notice": "NO RECORDS: NO CONCLUSION"}]
    if fmt == "csv":
        fields = list(dict.fromkeys(k for row in rows for k in row))
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow([csv_safe(k) for k in fields])
        w.writerows([[csv_safe(row.get(k)) for k in fields] for row in rows])
        text = buf.getvalue()
    else:
        # Plain text avoids interpreting user-entered content as HTML/Markdown.
        lines = [f"PQC READINESS — {data['kind'].upper()}", f"UTC: {data.get('timestamp_utc', 'unknown')}",
                 f"Scope: {data.get('scope', data.get('authentication_note', 'Point-in-time observation'))}"]
        if completeness:
            lines += [f"Coverage: {completeness.upper()}"] + data["coverage"]["reasons"]
            lines += [f"{k}: {v}" for k, v in metadata.items() if k != "assessment_coverage"]
            if not rows:
                lines.append("NO RECORDS: NO CONCLUSION")
        if "tool" in data:
            lines.append(f"Produced by: {data['tool'].get('name')} {data['tool'].get('version')}")
        for i, row in enumerate(rows, 1):
            lines += ["", f"Record {i}"] + [f"{k}: {str(v)}" for k, v in row.items()]
        text = "\n".join(lines) + "\n"
        text = "".join(c if c in "\n\t" or not unicodedata.category(c).startswith("C") else "?" for c in text)
    if output:
        with Path(output).open("x", encoding="utf-8", newline="") as f:
            f.write(text)
    else:
        print(text, end="")

def main(argv=None):
    parser = argparse.ArgumentParser(prog="pqc-readiness", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    subs = parser.add_subparsers(dest="command", required=True)
    inv = subs.add_parser("inventory", help="local OpenSSL/SSH client capability only")
    for name, port in (("verify-tls", 443), ("verify-ssh", 22)):
        x = subs.add_parser(name, help="single authorized endpoint; no credentials")
        x.add_argument("host")
        x.add_argument("--port", type=int, default=port)
        x.add_argument("--timeout", type=int, default=12)
        x.add_argument("--authorized", action="store_true", required=True,
                       help="confirm you are authorized to connect to this endpoint")
        x.add_argument("--mode", choices=["default", "hybrid"] + (["classical"] if name == "verify-tls" else []), default="default")
        if name == "verify-tls":
            x.add_argument("--ca-file", help="optional user-selected trusted CA file")
        else:
            x.add_argument("--known-hosts", required=True, help="independently verified host key file")
    for name in ("generate-cbom", "assess"):
        x = subs.add_parser(name, help="validate and process explicit CBOM CSV")
        x.add_argument("--input", required=True)
    x.add_argument("--discovery", help="discovery record for this inventory, so the assessment can state its coverage")
    x.add_argument("--engagement", default="", help="authorized project or engagement reference")
    x.add_argument("--assessor", default="", help="person or role that made the assessment")
    x.add_argument("--reviewer", default="", help="person or role that reviewed it")
    x.add_argument("--approval", choices=a.APPROVALS, default="draft")
    x.add_argument("--supersedes", default="", help="record ID of the assessment this one replaces")
    x = subs.add_parser("verify-integrity", help="verify SHA-256 file manifest")
    x.add_argument("--manifest", required=True)
    x.add_argument("--root", required=True)
    x = subs.add_parser("report", help="export previously generated evidence")
    x.add_argument("--input", required=True)
    x.add_argument("--format", choices=("json", "csv", "text"), default="text")
    x = subs.add_parser("discover", help="find cryptography in one authorized folder; read-only, no network")
    x.add_argument("--root", required=True)
    x.add_argument("--authorized", action="store_true", required=True, help="confirm you are authorized to examine this folder")
    x.add_argument("--cbom", help="also write a new CBOM CSV ready for assess")
    x.add_argument("--owner", default="", help="owner to record for every finding")
    x.add_argument("--sensitivity", choices=tuple(a.SENSITIVITY), default="unknown")
    x.add_argument("--exposure", choices=tuple(a.EXPOSURE), default="unknown")
    x.add_argument("--confidentiality-years", type=int)
    x.add_argument("--scope-label", default="", help="name for what was examined; defaults to the folder name")
    x = subs.add_parser("brief", help="turn an assessment into a one-page summary with a register behind it")
    x.add_argument("--input", required=True)
    x.add_argument("--title", default="Post-quantum readiness brief")
    x.add_argument("--audience", choices=b.AUDIENCES, default="technical",
                   help="technical: everything; management: no file locations or evidence; external: totals only")
    x.add_argument("--progress", help="progress record for this assessment, to add migration progress")
    x = subs.add_parser("observed", help="add verified connection checks to an inventory")
    x.add_argument("--input", required=True, action="append", help="result from verify-tls or verify-ssh; repeat for several")
    x.add_argument("--cbom", help="inventory CSV to add them to; it is not changed")
    x.add_argument("--owner", default="")
    x.add_argument("--sensitivity", choices=tuple(a.SENSITIVITY), default="unknown")
    x.add_argument("--exposure", choices=tuple(a.EXPOSURE), default="unknown")
    x.add_argument("--confidentiality-years", type=int)
    x = subs.add_parser("register", help="start or refresh a migration register from an assessment")
    x.add_argument("--assessment", required=True)
    x.add_argument("--previous", help="existing register to refresh; it is not changed")
    x = subs.add_parser("progress", help="check a migration register against the newest assessment")
    x.add_argument("--register", required=True)
    x.add_argument("--assessment", required=True)
    x.add_argument("--as-of", help="date to measure from, such as 2027-06-30; defaults to today")
    x = subs.add_parser("compare", help="show what changed between two assessments")
    x.add_argument("--before", required=True)
    x.add_argument("--after", required=True)
    x = subs.add_parser("export-cyclonedx", help="write an assessment as a CycloneDX 1.6 bill of materials")
    x.add_argument("--input", required=True)
    for name, x in subs.choices.items():
        x.add_argument("--output", required=name in ("brief", "register", "observed"), help="new output file; existing files are never overwritten")
    args = parser.parse_args(argv)
    try:
        if args.command == "inventory":
            data = p.inventory()
        elif args.command == "verify-tls":
            data = p.tls(args.host, args.port, args.mode, args.timeout, args.ca_file)
        elif args.command == "verify-ssh":
            data = p.ssh(args.host, args.known_hosts, args.port, args.timeout, args.mode)
        elif args.command == "generate-cbom":
            data = a.generate_cbom(args.input)
        elif args.command == "assess":
            data = a.assess(args.input, args.discovery, args.engagement, args.assessor, args.reviewer, args.approval, args.supersedes)
            if data["coverage"]["status"] != "complete-within-scope":
                print(f"pqc-readiness: notice: coverage is {data['coverage']['status']}. " + " ".join(data["coverage"]["reasons"]), file=sys.stderr)
        elif args.command == "verify-integrity":
            data = a.integrity(args.manifest, args.root)
        elif args.command == "discover":
            data = d.discover(args.root, args.owner, args.sensitivity, args.exposure, args.confidentiality_years, args.scope_label)
            if args.cbom:
                d.write_cbom(data["assets"], args.cbom)
        elif args.command == "brief":
            b.brief(args.input, args.output, args.title, args.audience, args.progress)
            return 0
        elif args.command == "observed":
            total = observed.add_observations(args.input, args.output, args.cbom, owner=args.owner, sensitivity=args.sensitivity,
                                              exposure=args.exposure, years=args.confidentiality_years)
            print(f"pqc-readiness: wrote {total} records", file=sys.stderr)
            return 0
        elif args.command == "register":
            done = m.register(args.assessment, args.output, args.previous)
            print(f"pqc-readiness: wrote {done['rows']} actions, {done['new']} of them new and {done['reopened']} reopened", file=sys.stderr)
            return 0
        elif args.command == "export-cyclonedx":
            write_output(cyclonedx.export(args.input), args.output)
            return 0
        elif args.command == "progress":
            data = m.progress(args.register, args.assessment, args.as_of)
        elif args.command == "compare":
            data = m.compare(args.before, args.after)
        else:
            report(args.input, args.format, args.output)
            return 0
        write_output(stamp(data), args.output)
        if data.get("status") == "NOT_VERIFIED" or data.get("all_match") is False:
            return 2
        return 0
    except (ValueError, OSError, KeyError, TypeError, csv.Error) as exc:
        print(f"pqc-readiness: {exc}", file=sys.stderr)
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
