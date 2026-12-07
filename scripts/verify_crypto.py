#!/usr/bin/env python3
"""Local-only functional smoke tests. OpenSSL 3.5+; no real keys or remote hosts."""
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path

def run(*args, expect=0, timeout=15):
    result = subprocess.run(list(args), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, timeout=timeout)
    if (result.returncode == 0) != (expect == 0):
        raise RuntimeError(f'{args[0:2]} unexpected exit code {result.returncode}: {result.stdout.decode(errors="replace")[-700:]}')
    return result.stdout.decode(errors='replace')

if not shutil.which('openssl'):
    raise SystemExit('OpenSSL required')
print(run('openssl', 'version').strip())
with tempfile.TemporaryDirectory(prefix='pqc-selftest-') as tmp:
    p = Path(tmp)
    def f(name): return str(p/name)
    # Key encapsulation: matching shared secrets; never print key material.
    run('openssl','genpkey','-algorithm','ML-KEM-1024','-out',f('kem.pem'))
    run('openssl','pkey','-in',f('kem.pem'),'-pubout','-out',f('kem.pub'))
    run('openssl','pkeyutl','-encap','-pubin','-inkey',f('kem.pub'),'-out',f('ct'),'-secret',f('sender'))
    run('openssl','pkeyutl','-decap','-inkey',f('kem.pem'),'-in',f('ct'),'-secret',f('recipient'))
    assert len((p/'sender').read_bytes()) == 32 and (p/'sender').read_bytes() == (p/'recipient').read_bytes()
    modified = bytearray((p/'ct').read_bytes()); modified[0] ^= 1
    (p/'modified-ct').write_bytes(modified)
    run('openssl','pkeyutl','-decap','-inkey',f('kem.pem'),'-in',f('modified-ct'),'-secret',f('modified-secret'))
    assert (p/'modified-secret').read_bytes() != (p/'sender').read_bytes()
    print('PASS ML-KEM-1024 encapsulation/decapsulation and implicit rejection')
    # Signature positive and negative tests.
    (p/'message').write_bytes(b'Public synthetic test fixture.')
    (p/'tampered').write_bytes(b'Changed synthetic test fixture.')
    run('openssl','genpkey','-algorithm','ML-DSA-87','-out',f('sign.pem'))
    run('openssl','pkey','-in',f('sign.pem'),'-pubout','-out',f('sign.pub'))
    run('openssl','pkeyutl','-sign','-rawin','-inkey',f('sign.pem'),'-in',f('message'),'-out',f('sig'))
    verify = ('openssl','pkeyutl','-verify','-rawin','-pubin','-inkey',f('sign.pub'),'-sigfile',f('sig'))
    run(*verify,'-in',f('message'))
    run(*verify,'-in',f('tampered'),expect=1)
    print('PASS ML-DSA-87 valid signature and tamper rejection')
    # Local TLS using lab certificates (RSA auth, hybrid key establishment).
    run('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
        '-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost',
        '-keyout',f('tls.key'),'-out',f('tls.crt'))
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]
    server = subprocess.Popen(['openssl','s_server','-accept',f'127.0.0.1:{port}',
        '-cert',f('tls.crt'),'-key',f('tls.key'),'-tls1_3','-groups','X25519MLKEM768','-www'],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(.5)
        assert server.poll() is None, 'local TLS server failed to start'
        client=('openssl','s_client','-connect',f'127.0.0.1:{port}','-servername','localhost',
                '-tls1_3','-groups','X25519MLKEM768','-CAfile',f('tls.crt'),'-verify_return_error')
        out=run(*client,'-verify_hostname','localhost')
        assert 'Negotiated TLS1.3 group: X25519MLKEM768' in out and 'Verify return code: 0 (ok)' in out
        run(*client,'-verify_hostname','wrong.invalid',expect=1)
        print('PASS TLS 1.3 X25519MLKEM768 and trusted hostname; hostname mismatch rejected')
        print('NOTE RSA certificate authentication remains classical; this is not CNSA 2.0 compliance.')
    finally:
        server.terminate()
        try: server.wait(timeout=5)
        except subprocess.TimeoutExpired: server.kill(); server.wait()
if shutil.which('ssh'):
    print(run('ssh','-V').strip())
    kex=run('ssh','-Q','kex').splitlines()
    assert 'mlkem768x25519-sha256' in kex or 'sntrup761x25519-sha512' in kex
    print('PASS SSH client advertises a hybrid key exchange (local capability only; no SSH session tested)')
else:
    print('SKIP OpenSSH not installed')
print('Local cryptographic smoke tests passed.')
