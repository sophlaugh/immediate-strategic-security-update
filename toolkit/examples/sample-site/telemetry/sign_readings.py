"""Fictional program for practice. It shows the kind of code the scanner points to."""
from cryptography.hazmat.primitives.asymmetric import rsa

def new_signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)
