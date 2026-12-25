"""Recognize software libraries that provide cryptography, from the files that list dependencies."""
import json
import re

KNOWN = {
    "python": "cryptography pycryptodome pycryptodomex pycrypto pynacl pyopenssl paramiko rsa ecdsa pyjwt python-jose jwcrypto m2crypto asyncssh liboqs-python",
    "npm": "node-forge elliptic jsonwebtoken jose tweetnacl libsodium-wrappers crypto-js @noble/curves @noble/ed25519 @noble/post-quantum node-rsa ssh2 openpgp jsrsasign sshpk",
    "maven": "bcprov-jdk15on bcprov-jdk18on bcpkix-jdk15on bcpkix-jdk18on bctls-jdk18on conscrypt-openjdk-uber jjwt jjwt-api nimbus-jose-jwt java-jwt jsch sshd-core tink",
    "go": "golang.org/x/crypto github.com/cloudflare/circl github.com/golang-jwt/jwt filippo.io/edwards25519 github.com/lestrrat-go/jwx",
    "cargo": "ring rustls openssl rsa p256 p384 ecdsa ed25519-dalek x25519-dalek ml-kem ml-dsa aws-lc-rs jsonwebtoken russh native-tls",
    "ruby": "jwt rbnacl net-ssh openssl ed25519",
    "nuget": "bouncycastle.cryptography portable.bouncycastle ssh.net nsec.cryptography system.identitymodel.tokens.jwt",
}
KNOWN = {k: frozenset(v.split()) for k, v in KNOWN.items()}
LOCK = re.compile(r'^name = "([^"]+)"\s*\nversion = "([^"]+)"', re.M)

def listed(name, text):
    """Yield (ecosystem, package, version text) for each dependency a file lists."""
    low = name.lower()
    if re.fullmatch(r"requirements.*\.(txt|in)|constraints.*\.txt", low):
        for m in re.finditer(r"^\s*([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*([=<>~!][^#;\n]*)?", text, re.M):
            yield "python", m[1], (m[2] or "").strip()
    elif low in ("poetry.lock", "uv.lock", "cargo.lock"):
        for m in LOCK.finditer(text):
            yield ("cargo" if low == "cargo.lock" else "python"), m[1], m[2]
    elif low == "pyproject.toml":
        for m in re.finditer(r'["\']([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*([=<>~!][^"\';]*)?["\']\s*[,\]]', text):
            yield "python", m[1], (m[2] or "").strip()
    elif low == "cargo.toml":
        for m in re.finditer(r'^([\w-]+)\s*=\s*(?:"([^"]+)"|\{[^}\n]*?version\s*=\s*"([^"]+)")', text, re.M):
            yield "cargo", m[1], m[2] or m[3]
    elif low in ("package.json", "package-lock.json"):
        try:
            data = json.loads(text)
        except (ValueError, RecursionError):
            return
        if not isinstance(data, dict):
            return
        for key in ("dependencies", "devDependencies", "optionalDependencies"):
            if isinstance(data.get(key), dict):
                for package, value in data[key].items():
                    yield "npm", package, str(value.get("version", "") if isinstance(value, dict) else value)
        if isinstance(data.get("packages"), dict):
            for path, value in data["packages"].items():
                if "node_modules/" in path and isinstance(value, dict):
                    yield "npm", path.rsplit("node_modules/", 1)[1], str(value.get("version", ""))
    elif low == "go.mod":
        for m in re.finditer(r"^\s*(?:require\s+)?([\w.-]+\.[a-z]+/\S+)\s+(v\S+)", text, re.M):
            yield "go", re.sub(r"/v\d+$", "", m[1]), m[2]
    elif low == "pom.xml":
        for m in re.finditer(r"<artifactId>\s*([^<\s]+)\s*</artifactId>(?:\s*<version>\s*([^<\s]+)\s*</version>)?", text):
            yield "maven", m[1], m[2] or ""
    elif low == "gemfile.lock":
        for m in re.finditer(r"^    ([\w-]+) \(([^)]+)\)", text, re.M):
            yield "ruby", m[1], m[2]
    elif low.endswith((".csproj", ".fsproj", ".vbproj")) or low == "directory.packages.props":
        for m in re.finditer(r'<Package(?:Reference|Version)\s[^>]*?Include="([^"]+)"(?:[^>]*?Version="([^"]+)")?', text):
            yield "nuget", m[1], m[2] or ""

def libraries(name, text):
    seen = set()
    for ecosystem, package, version in listed(name, text):
        key = re.sub(r"[-_.]+", "-", package.lower()) if ecosystem == "python" else package.lower()
        if key in KNOWN[ecosystem] and (key, version) not in seen:
            seen.add((key, version))
            yield (f"software library {package}", "", "unknown", 0, "documented",
                   f"{ecosystem} package, version {version or 'not stated'}; it provides cryptography, and how it is used decides the algorithm")
