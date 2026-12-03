#!/usr/bin/env python3
"""End-to-end encryption helper: X25519 ECDH -> HKDF-SHA256 -> AES-256-GCM.

Usage:
    e2ee.py [--format asc|mime] PEER_PUBLIC_KEY MESSAGE

PEER_PUBLIC_KEY  PEM text, a path to a PEM file, or the base64 of the raw 32-byte key.
MESSAGE          plaintext to encrypt, an E2EE block to decrypt, "-" (stdin) or "@file".

If MESSAGE is an E2EE block it is decrypted and the plaintext goes to stdout.
Otherwise MESSAGE is encrypted and the block goes to stdout.

The private key is read from $CYPHAI_PRIVATE_KEY, or ~/.config/cyphai/agent_x25519.pem.
It is never printed. The ECDH shared secret is never printed or stored.
"""
import argparse
import base64
import hashlib
import hmac
import os
import shutil
import string
import subprocess
import sys
import textwrap

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_pem_private_key,
    load_pem_public_key,
)

DEFAULT_KEY_FILE = os.path.expanduser("~/.config/cyphai/agent_x25519.pem")
BEGIN = "-----BEGIN E2EE MESSAGE-----"
END = "-----END E2EE MESSAGE-----"
MIME_TYPE = "application/x-cyphai-e2ee"
HKDF_INFO = b"cyphai-e2ee-v1"
VERSION = "1"


def fail(msg):
    sys.stderr.write("e2ee: " + msg + "\n")
    sys.exit(1)


def fingerprint(pub):
    raw = pub.public_bytes(Encoding.Raw, PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


# 64 distinct emoji: each one stands for 6 bits of an emoji print.
EMOJI = [
    "🍎", "🍐", "🍊", "🍋", "🍌", "🍉", "🍇", "🍓", "🫐", "🍒", "🍑", "🥭", "🍍", "🥥", "🥝", "🍅",
    "🥕", "🌽", "🌶", "🥔", "🍄", "🥜", "🌰", "🍞", "🧀", "🍖", "🍗", "🥩", "🍔", "🍕", "🌭", "🌮",
    "🌯", "🥗", "🍝", "🍜", "🍲", "🍣", "🍦", "🍩", "🍪", "🎂", "🍫", "🍬", "🍭", "🥧", "☕", "🍵",
    "🌵", "🌲", "🌳", "🌴", "🌱", "🌸", "🌻", "🌙", "⭐", "🔥", "💧", "🌈", "⚡", "❄", "🪨", "🌍",
]
assert len(EMOJI) == 64 and len(set(EMOJI)) == 64


def uuid_fingerprint(raw):
    """128-bit fingerprint of the raw PUBLIC key, shown in UUID layout (8-4-4-4-12 hex).
    First 16 bytes of SHA-256. Not an RFC 4122 UUID: no version or variant bits are set."""
    h = hashlib.sha256(raw).hexdigest()[:32]
    return "%s-%s-%s-%s-%s" % (h[:8], h[8:12], h[12:16], h[16:20], h[20:])


NAMES_FILE = os.environ.get(
    "CYPHAI_NAMES_FILE",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "references", "fnames.txt"))


def key_name(raw):
    """Readable label for a raw PUBLIC key: 'Firstname L', where the first name comes from the
    references/fnames.txt dictionary and L is one of the 26 letters A-Z, both chosen from the
    key's SHA-256. The same key always gives the same label on both sides. Display only: the
    UUID fingerprint is the value to compare. Returns None if the dictionary is missing."""
    try:
        with open(NAMES_FILE, encoding="utf-8") as f:
            fnames = [line.strip() for line in f if line.strip()]
    except OSError:
        return None
    if not fnames:
        return None
    digest = hashlib.sha256(raw).digest()
    first = fnames[int.from_bytes(digest[0:4], "big") % len(fnames)]
    letter = string.ascii_uppercase[digest[4] % 26]
    return "%s %s." % (first, letter)


def emoji_print(raw):
    """8 emoji from SHA-256 of raw PUBLIC key bytes. Never uses the ECDH secret or derived keys."""
    bits = int.from_bytes(hashlib.sha256(b"cyphai-fp-v1" + raw).digest()[:6], "big")  # 48 bits = 8 emoji
    return " ".join(EMOJI[(bits >> (42 - 6 * i)) & 0x3F] for i in range(8))


def emoji8(six_bytes):
    """Render 6 bytes as 8 emoji (48 bits, 6 bits per emoji)."""
    bits = int.from_bytes(six_bytes, "big")
    return " ".join(EMOJI[(bits >> (42 - 6 * i)) & 0x3F] for i in range(8))


def channel_tag(priv, peer_pub):
    """6-byte check value for the pair. Both sides get the same bytes, and a third party with
    different keys gets different ones. It is HMAC-SHA256 over both public keys, keyed by a
    separate key derived from the ECDH secret. The secret and that key are never printed or
    stored, and the AES key is not reused."""
    shared = priv.exchange(peer_pub)  # never leaves this process
    mac_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                   info=b"cyphai-fp-hmac-v1").derive(shared)
    data = b"".join(sorted([raw_public(priv.public_key()), raw_public(peer_pub)]))
    return hmac.new(mac_key, data, hashlib.sha256).digest()[:6]


def channel_signature(priv, peer_pub):
    return emoji8(channel_tag(priv, peer_pub))


def raw_public(pub):
    return pub.public_bytes(Encoding.Raw, PublicFormat.Raw)


def load_private(path):
    if not os.path.isfile(path):
        fail("private key not found; run keygen.py first")
    if os.stat(path).st_mode & 0o077:
        fail("refusing: private key is readable by others; run chmod 600 on it")
    with open(path, "rb") as f:
        key = load_pem_private_key(f.read(), password=None)
    if not isinstance(key, X25519PrivateKey):
        fail("private key is not X25519")
    return key


def load_peer_public(arg):
    text = arg
    if os.path.isfile(arg):
        with open(arg, "r") as f:
            text = f.read()
    text = text.strip()
    try:
        if "BEGIN PUBLIC KEY" in text:
            key = load_pem_public_key(text.encode())
        else:
            raw = base64.b64decode(text, validate=True)
            key = X25519PublicKey.from_public_bytes(raw)
    except Exception as exc:  # noqa: BLE001 - report any parse failure uniformly
        fail("bad peer public key: %s" % exc)
    if not isinstance(key, X25519PublicKey):
        fail("peer public key is not X25519")
    return key


def derive_key(priv, peer_pub, nonce):
    shared = priv.exchange(peer_pub)  # never leaves this process
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=nonce, info=HKDF_INFO).derive(shared)


def canonical_header(sender, recipient):
    # Bound into the AEAD as associated data, so header tampering fails authentication.
    return ("Version: %s\nSender: %s\nRecipient: %s" % (VERSION, sender, recipient)).encode()


def parse_block(text):
    """Return (headers dict, body string) for an E2EE block, or None if text is not one."""
    t = text.strip()
    if t.startswith(BEGIN):
        t = t[len(BEGIN):].split(END)[0]
    elif t.lower().startswith("content-type: " + MIME_TYPE):
        pass
    else:
        return None
    lines = [l.strip() for l in t.strip().splitlines()]
    if "" not in lines:
        fail("malformed E2EE block: no blank line before body")
    cut = lines.index("")
    headers = {}
    for line in lines[:cut]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return headers, "".join(lines[cut + 1:])


def file_aad(filename):
    """Extra associated data that binds the file name to the ciphertext."""
    return b"" if filename is None else b"\nFile: " + filename.encode("utf-8")


def encrypt(priv, peer_pub, plaintext, fmt, filename=None):
    own_pub = priv.public_key()
    own_fp = fingerprint(own_pub)
    peer_fp = fingerprint(peer_pub)
    nonce = os.urandom(12)
    key = derive_key(priv, peer_pub, nonce)
    if filename is not None and (filename != filename.strip() or "\n" in filename or "\r" in filename or not filename):
        fail("file name must not be empty, have surrounding spaces, or contain line breaks")
    aad = canonical_header(own_fp, peer_fp) + file_aad(filename)  # binds direction and file name
    sealed = AESGCM(key).encrypt(nonce, plaintext, aad)
    body = textwrap.fill(base64.b64encode(nonce + sealed).decode(), 64)
    tag = channel_tag(priv, peer_pub)
    file_line = "" if filename is None else "file: %s\n" % filename
    head = "Version: %s\n%sChannel: %s %s" % (VERSION, file_line, tag.hex(), emoji8(tag))
    if fmt == "mime":
        return "Content-Type: %s; version=%s\nContent-Transfer-Encoding: base64\n%s\n\n%s\n" % (
            MIME_TYPE, VERSION, head, body)
    return "%s\n%s\n\n%s\n%s\n" % (BEGIN, head, body, END)


def is_own_block(priv, peer_pub, headers, body):
    """True if the block was encrypted by our own key (direction own -> peer). Used so that
    our own outbound blocks are recognised, not reported as tampered."""
    own_fp = fingerprint(priv.public_key())
    peer_fp = fingerprint(peer_pub)
    try:
        raw = base64.b64decode(body, validate=True)
    except Exception:  # noqa: BLE001
        return False
    if len(raw) < 12 + 16:
        return False
    nonce, sealed = raw[:12], raw[12:]
    key = derive_key(priv, peer_pub, nonce)
    aad = canonical_header(own_fp, peer_fp) + file_aad(headers.get("file"))
    try:
        AESGCM(key).decrypt(nonce, sealed, aad)
        return True
    except InvalidTag:
        return False


def decrypt(priv, peer_pub, headers, body):
    own_pub = priv.public_key()
    own_fp = fingerprint(own_pub)
    peer_fp = fingerprint(peer_pub)
    if headers.get("version") != VERSION:
        fail("unsupported or missing E2EE version")
    if "channel" in headers:
        # Channel: "<hex> [<emoji>]". Only a pair holding both keys can compute it.
        parts = headers["channel"].split()
        tag = channel_tag(priv, peer_pub)
        if not parts or parts[0] != tag.hex():
            fail("block is not on this channel")
        if len(parts) > 1 and " ".join(parts[1:]) != emoji8(tag):
            fail("channel emoji do not match this channel")
    else:
        # Legacy: "Sender: <hex> [<emoji>]" and "Recipient: <hex> [<emoji>]".
        sender = headers.get("sender", "").split()
        recipient = headers.get("recipient", "").split()
        if not sender or not recipient or sender[0] != peer_fp or recipient[0] != own_fp:
            fail("block is not from the expected peer to this key")
        if len(sender) > 1 and " ".join(sender[1:]) != emoji_print(raw_public(peer_pub)):
            fail("sender emoji print does not match the peer's public key")
        if len(recipient) > 1 and " ".join(recipient[1:]) != emoji_print(raw_public(own_pub)):
            fail("recipient emoji print does not match this key")
    # Direction is always peer -> own, and is authenticated here through the AEAD.
    aad = canonical_header(peer_fp, own_fp) + file_aad(headers.get("file"))
    try:
        raw = base64.b64decode(body, validate=True)
    except Exception:  # noqa: BLE001
        fail("malformed E2EE body")
    if len(raw) < 12 + 16:
        fail("malformed E2EE body: too short")
    nonce, sealed = raw[:12], raw[12:]
    key = derive_key(priv, peer_pub, nonce)
    try:
        return AESGCM(key).decrypt(nonce, sealed, aad)
    except InvalidTag:
        fail("authentication failed: wrong key or tampered message")


def copy_clipboard(text):
    """Copy text to the system clipboard with the first tool found. Returns True on success.
    Only the cipher text is copied, never a decrypted message or a key."""
    for cmd in (["wl-copy"], ["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"],
                ["pbcopy"], ["clip"]):
        if shutil.which(cmd[0]) is None:
            continue
        try:
            subprocess.run(cmd, input=text.encode("utf-8"), check=True, timeout=5)
            return True
        except (subprocess.SubprocessError, OSError):
            continue
    return False


def read_message(arg):
    if arg == "-":
        return sys.stdin.buffer.read()
    if arg.startswith("@"):
        with open(arg[1:], "rb") as f:
            return f.read()
    return arg.encode("utf-8")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--format", choices=["asc", "mime"], default="asc", help="output format when encrypting")
    ap.add_argument("--no-clipboard", action="store_true", help="do not copy the cipher text to the clipboard")
    ap.add_argument("--signature", action="store_true",
                    help="print the channel signature for this peer and exit (show it at channel start)")
    ap.add_argument("--keys", action="store_true",
                    help="print both public keys with emoji prints and the channel signature (compare with /keys in cyphai.py)")
    ap.add_argument("peer_public_key")
    ap.add_argument("--file", metavar="PATH",
                    help="encrypt the bytes of PATH as a file; its base name is sent and authenticated")
    ap.add_argument("message", nargs="?")
    args = ap.parse_args()

    priv = load_private(os.environ.get("CYPHAI_PRIVATE_KEY", DEFAULT_KEY_FILE))
    peer_pub = load_peer_public(args.peer_public_key)
    if args.keys:
        own_pub = priv.public_key()
        for label, pub in (("own", own_pub), ("peer", peer_pub)):
            raw = raw_public(pub)
            pem = pub.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
            print("%s: %s  fingerprint: %s\n%s" % (label, key_name(raw) or "(no name dictionary)",
                                                   uuid_fingerprint(raw), pem.strip()))
        print("channel signature (compare with the other side): " + channel_signature(priv, peer_pub))
        return
    if args.signature:
        print("channel signature: " + channel_signature(priv, peer_pub))
        return
    filename = None
    if args.file:
        if args.message is not None:
            ap.error("give either --file PATH or a message, not both")
        with open(args.file, "rb") as f:
            data = f.read()
        filename = os.path.basename(args.file)
    else:
        if args.message is None:
            ap.error("message is required unless --signature is given")
        data = read_message(args.message)

    parsed = parse_block(data.decode("utf-8", "replace"))
    if parsed is None:
        out = encrypt(priv, peer_pub, data, args.format, filename=filename)
        sys.stdout.write(out)
        if not args.no_clipboard and not copy_clipboard(out):
            sys.stderr.write("e2ee: clipboard not copied (no wl-copy, xclip, xsel, pbcopy or clip found)\n")
    else:
        headers, body = parsed
        # Inbound: copy the received cipher text, then output the plaintext.
        if not args.no_clipboard and not copy_clipboard(data.decode("utf-8", "replace")):
            sys.stderr.write("e2ee: clipboard not copied (no wl-copy, xclip, xsel, pbcopy or clip found)\n")
        sys.stdout.buffer.write(decrypt(priv, peer_pub, headers, body))


if __name__ == "__main__":
    main()
