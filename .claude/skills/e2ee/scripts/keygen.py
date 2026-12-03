#!/usr/bin/env python3
"""Create an X25519 (ECC) key pair.

Usage: keygen.py [--out PATH] [--force]

Writes the private key (PEM, mode 0600) to PATH (default ~/.config/cyphai/agent_x25519.pem)
and the public key to PATH + ".pub". Prints ONLY the public key and its fingerprint.
"""
import argparse
import hashlib
import os

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

DEFAULT_OUT = os.path.expanduser("~/.config/cyphai/agent_x25519.pem")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=DEFAULT_OUT)
    ap.add_argument("--force", action="store_true", help="overwrite an existing key (old key is lost)")
    args = ap.parse_args()

    out = os.path.abspath(args.out)
    pub_path = out + ".pub"
    if os.path.exists(out) and not args.force:
        raise SystemExit("key exists at %s; pass --force to replace it" % out)

    os.makedirs(os.path.dirname(out), mode=0o700, exist_ok=True)
    priv = X25519PrivateKey.generate()
    pem_priv = priv.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    pem_pub = priv.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)

    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if args.force else os.O_EXCL)
    fd = os.open(out, flags, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem_priv)
    os.chmod(out, 0o600)
    with open(pub_path, "wb") as f:
        f.write(pem_pub)

    raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    print("Public key (share this):")
    print(pem_pub.decode().strip())
    print("Fingerprint:", hashlib.sha256(raw).hexdigest()[:16])


if __name__ == "__main__":
    main()
