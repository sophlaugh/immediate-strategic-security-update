"""Write an assessment as a CycloneDX 1.6 cryptography bill of materials for other security tools."""
import re
import uuid
from . import __version__, cnsa
from .migration import assessment

USES = {"signature": ("signature", ["sign", "verify"]), "key-establishment": ("key-agree", ["keyderive"]),
        "encryption": ("pke", ["encrypt", "decrypt"])}
LEVEL = {"ml-kem-512": 1, "ml-kem-768": 3, "ml-kem-1024": 5, "ml-dsa-44": 2, "ml-dsa-65": 3, "ml-dsa-87": 5,
         "aes-128": 1, "aes-192": 3, "aes-256": 5}

def crypto(algorithm, purpose):
    a = algorithm.lower()
    m = re.fullmatch(r"(ssl|tls) (\d\.\d)", a)
    if m:
        return {"assetType": "protocol", "protocolProperties": {"type": "tls" if m[1] == "tls" else "other", "version": m[2]}}
    primitive, functions, extra = "unknown", ["unknown"], {}
    size = re.search(r"-(\d+)$", a)
    if re.search(r"mlkem|.kyber|\+ml-kem", a) and not a.startswith("crystals") or a.startswith("sntrup"):
        primitive, functions = "combiner", ["encapsulate", "decapsulate"]
    elif a.startswith("ml-kem"):
        primitive, functions = "kem", ["encapsulate", "decapsulate"]
    elif a.startswith(("ml-dsa", "slh-dsa", "lms", "xmss", "ed25519", "ed448", "eddsa", "ecdsa", "dsa", "hss", "fn-dsa", "falcon", "hashml-dsa", "bls")):
        primitive, functions = USES["signature"]
    elif a.startswith(("x25519", "x448", "dh", "ecdh")):
        primitive, functions = USES["key-establishment"]
    elif a.startswith("rsa"):
        primitive, functions = {"signature": USES["signature"], "unknown": ("unknown", ["unknown"])}.get(purpose, USES["encryption"])
    elif re.match(r"p-\d|secp|ecc|brainpool", a):
        primitive, functions = USES.get(purpose, ("unknown", ["unknown"])) if purpose != "encryption" else ("unknown", ["unknown"])
        if a != "ecc":
            extra["curve"] = algorithm
            size = None
    elif a.startswith(("aes", "3des", "des")):
        primitive, functions = "block-cipher", ["encrypt", "decrypt"]
    elif a.startswith(("chacha20", "rc4")):
        primitive, functions = "stream-cipher", ["encrypt", "decrypt"]
    elif a.startswith(("sha", "md5")):
        primitive, functions = "hash", ["digest"]
    if size:
        extra["parameterSetIdentifier"] = size[1]
    if a in LEVEL:
        extra["nistQuantumSecurityLevel"] = LEVEL[a]
    elif cnsa.judge(algorithm, purpose)["status"] in cnsa.QUANTUM_VULNERABLE:
        extra["nistQuantumSecurityLevel"] = 0  # the same decision the assessment makes
    return {"assetType": "algorithm", "algorithmProperties": {"primitive": primitive, **extra, "cryptoFunctions": functions}}

def export(path):
    data = assessment(path)
    components = []
    for f in data["findings"]:
        library = re.match(r"software library (\S+) in ", f["dependency"])
        notes = {"what": f["dependency"], "purpose": f["purpose"], "policy": data["policy"]["policy_id"], "policy_status": f["cnsa_status"],
                 "priority": f["priority"], "evidence_state": f["evidence_state"], "evidence": f["evidence"],
                 "owner": f["owner"], "migration_status": f["migration_status"]}
        item = {"type": "library" if library else "cryptographic-asset", "bom-ref": f["asset_id"],
                "name": library[1] if library else f["algorithm"] or "unidentified"}
        if not library:
            item["cryptoProperties"] = crypto(f["algorithm"], f["purpose"])
        item["properties"] = [{"name": f"pqc-readiness:{k}", "value": str(v)} for k, v in notes.items() if v]
        components.append(item)
    try:
        serial = uuid.UUID(str(data.get("record_id")))
    except ValueError:
        serial = uuid.uuid4()
    return {"$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json", "bomFormat": "CycloneDX", "specVersion": "1.6",
            "serialNumber": f"urn:uuid:{serial}", "version": 1,
            "metadata": {"timestamp": data["timestamp_utc"],
                         "tools": {"components": [{"type": "application", "name": "pqc-readiness", "version": __version__}]},
                         "properties": [{"name": "pqc-readiness:coverage", "value": data["coverage"]["status"]}]},
            "components": components,
            # Never "complete": the toolkit cannot know that nothing was missed.
            "compositions": [{"aggregate": "incomplete" if data["coverage"]["status"] == "incomplete" else "unknown",
                              "assemblies": [c["bom-ref"] for c in components]}]}
