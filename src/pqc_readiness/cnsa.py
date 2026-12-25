"""Compare named algorithms with the published CNSA tables. A lookup, not a compliance decision."""
import re

SOURCE = "NSA, Immediate Actions to Push Toward Post-Quantum (December 2026), Tables I and II; CNSA 2.0 FAQ v2.2"
LABELS = {
    "cnsa-2.0-parameter": "Listed in CNSA 2.0",
    "cnsa-2.0-firmware-only": "CNSA 2.0, firmware and software signing only",
    "hybrid-review": "Hybrid: check for NSA guidance",
    "pqc-other-parameter": "Post-quantum, outside CNSA 2.0",
    "cnsa-1.0-interim": "Quantum-vulnerable, CNSA 1.0 interim",
    "replace": "Quantum-vulnerable, outside CNSA 1.0",
    "legacy": "Outdated: replace",
    "not-listed": "Not a CNSA 2.0 parameter",
    "undetermined": "Not yet identified",
}
LEGACY = {"ssl 2.0", "ssl 3.0", "tls 1.0", "tls 1.1", "md5", "sha-1"}
HYBRID_1024 = {"secp384r1mlkem1024"}
OTHER_PQC = re.compile(r"(ml-kem-(512|768)|ml-dsa-(44|65)|slh-dsa.*|.*mlkem768.*|sntrup761.*)")
CLASSICAL = re.compile(r"(rsa|dh|dsa|ecc|ecdsa|ecdh)(-\d+)?|x25519|x448|ed25519|ed448|"
                       r"p-(192|224|256|384|521)|secp\d+[rk]1|brainpool.*")

def is_classical(name):
    return bool(CLASSICAL.fullmatch(name.lower()))

def judge(algorithm):
    """Return (status, reason) for one algorithm name."""
    a = algorithm.strip().lower()
    if not a:
        return "undetermined", "The algorithm has not been identified."
    if a in LEGACY:
        return "legacy", "Outdated regardless of quantum computing."
    if a in {"ml-kem-1024", "ml-dsa-87", "aes-256", "sha-384", "sha-512"}:
        return "cnsa-2.0-parameter", "Parameter appears in Table I. Implementation, validation and use still need review."
    if a in {"lms", "xmss"}:
        return "cnsa-2.0-firmware-only", "Table I allows this for signing firmware and software."
    if a in HYBRID_1024:
        return "hybrid-review", "Contains ML-KEM-1024. The FAQ accepts only hybrids that NSA has identified."
    if OTHER_PQC.fullmatch(a):
        return "pqc-other-parameter", "Post-quantum or hybrid, but not a CNSA 2.0 parameter set."
    size = re.fullmatch(r"(rsa|dh)-(\d+)", a)
    if a in {"p-384", "secp384r1"} or size and int(size[2]) >= 3072:
        return "cnsa-1.0-interim", "Matches a Table II size. Still breakable by a quantum computer; plan its replacement."
    if a in {"rsa", "dh", "ecc", "ecdsa", "ecdh"}:
        return "replace", "Quantum-vulnerable. The size or curve was not identified, so interim status is unknown."
    if is_classical(a):
        return "replace", "Quantum-vulnerable, and not a Table II parameter."
    if a in {"aes-128", "aes-192", "sha-256", "chacha20"}:
        return "not-listed", "Not a Table I parameter. This matters for National Security Systems."
    return "undetermined", "This name is not in the tool's lookup table."
