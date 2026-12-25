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
check(not list(ROOT.rglob('*.docx')) and not re.search(r'Post_Quantum_Security_Public_Technical_Briefing\.docx', README), 'unpublished Word drafts excluded from working tree and README')
# Only allow explicitly approved publication files, never emit their content.
approved_paper = local_path('docs/Post-Quantum-Security-Transition-White-Paper-Laughing.pdf')
approved_digest = '510138e86caa86397072f91473765aa366fcc35cb5fd9444fbd0ec9c4f4c0ee3'
check(bool(approved_paper and approved_paper.is_file()), 'author-approved white paper exists')
if approved_paper and approved_paper.is_file():
    paper_data = approved_paper.read_bytes()
    check(paper_data.startswith(b'%PDF-') and b'%%EOF' in paper_data[-2048:], 'approved white paper PDF signature')
    check(hashlib.sha256(paper_data).hexdigest() == approved_digest, 'approved white paper SHA-256')
check(approved_digest in README, 'approved white paper checksum published in README')
check(image_valid(ROOT/'assets/white-paper-cover.jpg'), 'approved white paper cover signature')
allowed_pdfs = {local_path(i['file']) for i in items} | {approved_paper}
# Pin the approved citizen edition before trusting its list of filenames.
citizen_manifest = ROOT / 'citizens/SHA256SUMS.txt'
citizen_digest = 'ad33d7c3214f9a8eedac49803fd2d0eb5088da657d86e9970d2f12aeef6164a7'
citizen_archive = ROOT / 'citizens/Citizens-Toolkit.zip'
archive_digest = '5871d4ab258bfe7948da1b68814d6185a636ef8ee4742c620f28c53c3ceec3a3'
check(hashlib.sha256(citizen_archive.read_bytes()).hexdigest() == archive_digest,
      'approved citizen ZIP SHA-256')
manifest_ok = hashlib.sha256(citizen_manifest.read_bytes()).hexdigest() == citizen_digest
check(manifest_ok, 'approved citizen PDF manifest SHA-256')
if manifest_ok:
    for entry in citizen_manifest.read_text(encoding='utf-8').splitlines():
        digest, filename = entry.split('  ', 1)
        pdf = local_path('citizens/' + filename)
        check(bool(pdf and pdf.is_file() and hashlib.sha256(pdf.read_bytes()).hexdigest() == digest),
              'approved citizen PDF SHA-256 ' + filename)
        allowed_pdfs.add(pdf)
field_index = (ROOT / 'citizens/README.md').read_text(encoding='utf-8')
download_root = 'https://github.com/sophlaugh/immediate-strategic-security-update/raw/refs/heads/main/citizens/'
for pdf in sorted((ROOT / 'citizens').glob('*.pdf')):
    check(download_root + pdf.name + ')' in field_index, 'field guide index includes ' + pdf.name)
check(image_valid(ROOT / 'assets/field-guides.jpg'), 'field guide banner signature')
check(set(ROOT.rglob('*.pdf')) == allowed_pdfs, 'only approved government, author and citizen PDFs in working tree')
if errors:
    raise SystemExit(f'{len(errors)} failed check(s)')
print('All resource checks passed.')
