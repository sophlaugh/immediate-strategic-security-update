#!/usr/bin/env python3
"""Offline tests for the checked-in public briefing. No network, secrets or installations."""
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import unquote, urlparse

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / 'README.md').read_text(encoding='utf-8')
MANIFEST = json.loads((ROOT / 'docs/nsa/sources.json').read_text())
errors = []

def check(condition, label):
    if not condition:
        errors.append(label)
    print(('PASS ' if condition else 'FAIL ') + label)

def local_path(value):
    path = (ROOT / unquote(value)).resolve()
    return path if path.is_relative_to(ROOT) else None

def image_valid(path):
    if not path or not path.is_file():
        return False
    data = path.read_bytes()
    return ((data.startswith(b'\xff\xd8\xff') and data.endswith(b'\xff\xd9')) or
            (data.startswith(b'\x89PNG\r\n\x1a\n') and data.endswith(b'IEND\xaeB`\x82')))

items = MANIFEST['publications']
check(len(items) == 5 and len({i['file'] for i in items}) == 5, 'five distinct NSA PDF records')
sums = {}
for line in (ROOT / 'docs/nsa/SHA256SUMS.txt').read_text().splitlines():
    digest, name = line.split(maxsplit=1)
    sums[name.lstrip('*')] = digest
check(set(sums) == {Path(i['file']).name for i in items}, 'checksum manifest covers all PDFs')
for i in items:
    p = local_path(i['file'])
    if not p or not p.is_file():
        check(False, i['file'] + ' exists')
        continue
    b = p.read_bytes()
    check(b.startswith(b'%PDF-') and b'%%EOF' in b[-2048:], p.name + ' PDF signature')
    check(hashlib.sha256(b).hexdigest() == i['sha256'] == sums.get(p.name), p.name + ' SHA-256')
    check(i['official_url'] in README and urlparse(i['official_url']).hostname == 'media.defense.gov', p.name + ' official source reference')
    check(image_valid(local_path(i['cover'])), p.name + ' cover image signature')
check(image_valid(ROOT/'assets/security-briefing.jpg'), 'author banner image signature')
check(image_valid(ROOT/'assets/nsa/pqc-resource-hub.jpg'), 'NSA reading thumbnail image signature')
for target in sorted(set(re.findall(r'(?:href|src)="([^"]+)"', README) + re.findall(r'\]\(([^)]+)\)', README))):
    parsed = urlparse(target)
    if parsed.scheme or target.startswith('#'):
        prefix = 'https://github.com/sophlaugh/immediate-strategic-security-update/raw/refs/heads/main/'
        if target.startswith(prefix):
            p = local_path(target.removeprefix(prefix))
            check(bool(p and p.is_file()), 'download target ' + target.removeprefix(prefix))
        continue
    p = local_path(parsed.path)
    check(bool(p and p.exists()), 'local reference ' + target)
images = re.findall(r'<img[^>]+src="([^"]+)"', README)
check(all(not urlparse(i).scheme and image_valid(local_path(i)) for i in images), 'all README images stored locally and have valid signatures')
check(not list(ROOT.rglob('*.docx')) and not re.search(r'Post_Quantum_Security_Public_Technical_Briefing\.docx', README), 'unpublished Word paper excluded from working tree and README')
# Only compare expected file names, never emit potentially sensitive content.
allowed_pdfs = {local_path(i['file']) for i in items}
check(set(ROOT.rglob('*.pdf')) == allowed_pdfs, 'only the five authorized government PDFs in working tree')
if errors:
    raise SystemExit(f'{len(errors)} failed check(s)')
print('All resource checks passed.')
