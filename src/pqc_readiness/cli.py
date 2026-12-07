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
from . import probes as p

def write_output(data, output=None):
    text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    if output:
        # Do not silently overwrite existing evidence.
        with Path(output).open("x", encoding="utf-8") as f:
            f.write(text)
    else:
        print(text, end="")

def csv_safe(value):
    text = "" if value is None else str(value)
    return "'" + text if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r")) else text

def report(path, fmt, output):
    if Path(path).stat().st_size > 10 * 1024 * 1024:
        raise ValueError("report input exceeds 10 MiB")
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("kind") not in {"assessment", "cbom", "tls", "ssh", "integrity", "inventory"}:
        raise ValueError("unrecognized report object")
    if fmt == "json":
        return write_output(data, output)
    rows = next((data[k] for k in ("findings", "assets", "files") if k in data), [data])
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise ValueError("invalid report records")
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
    x = subs.add_parser("verify-integrity", help="verify SHA-256 file manifest")
    x.add_argument("--manifest", required=True)
    x.add_argument("--root", required=True)
    x = subs.add_parser("report", help="export previously generated evidence")
    x.add_argument("--input", required=True)
    x.add_argument("--format", choices=("json", "csv", "text"), default="text")
    for x in subs.choices.values():
        x.add_argument("--output", help="new output file; existing files are never overwritten")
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
            data = a.assess(args.input)
        elif args.command == "verify-integrity":
            data = a.integrity(args.manifest, args.root)
        else:
            report(args.input, args.format, args.output)
            return 0
        write_output(data, args.output)
        if data.get("status") == "NOT_VERIFIED" or data.get("all_match") is False:
            return 2
        return 0
    except (ValueError, OSError, KeyError, TypeError, csv.Error) as exc:
        print(f"pqc-readiness: {exc}", file=sys.stderr)
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
