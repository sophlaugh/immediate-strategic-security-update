"""Shared limits, provenance and spreadsheet-safe text."""
import json
from pathlib import Path
import uuid
from . import __version__

MAX_RECORDS = 10_000
# Each stage accepts anything the stage before it can write within MAX_RECORDS.
MAX_CSV_BYTES = 256 * 1024 * 1024
MAX_JSON_BYTES = 1024 * 1024 * 1024

def stamp(data):
    """Identify the output and the exact software version that produced it."""
    data["record_id"] = str(uuid.uuid4())
    data["tool"] = {"name": "pqc-readiness", "version": __version__}
    return data

def load_json(path, label):
    source = Path(path)
    if source.stat().st_size > MAX_JSON_BYTES:
        raise ValueError(f"{label} exceeds {MAX_JSON_BYTES // 2**20} MiB")
    data = json.loads(source.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"unrecognized {label}")
    return data

def csv_safe(value):
    """Stop a spreadsheet from reading a cell as a formula."""
    text = "" if value is None else str(value)
    return "'" + text if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r")) else text

def csv_original(text):
    """Undo csv_safe, so evidence is unchanged after a round trip."""
    return text[1:] if text.startswith("'") and csv_safe(text[1:]) == text else text
