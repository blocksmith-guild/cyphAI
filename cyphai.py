#!/usr/bin/env python3
"""cyphai: cypher'd chat with AI. Talk to the agent over E2EE.

  encrypt  plain text on stdin  -> E2EE block, encrypted to the agent's public key
  decrypt  E2EE block on stdin  -> plain text, decrypted with the user's private key

Keys (in ~/.config/cyphai):
  user_x25519.pem       user private key (read only, never printed)
  agent_x25519.pem.pub  agent public key

Usage:
  ./cyphai.py encrypt [--format asc|mime] [FILE]
  ./cyphai.py decrypt [FILE]
  ./cyphai.py [FILE]        auto: decrypt if the input is an E2EE block, else encrypt
  ./cyphai.py decrypt -c -o FILE   decrypt the clipboard block into FILE
  ./cyphai.py loop          interactive session, always ASCII (BEGIN/END) blocks
  ./cyphai.py watch         watch the clipboard and decrypt each new incoming block (Ctrl-C stops)

Loop mode:
  type plain text over several lines and end the message with a line containing only "."
  paste a block from its BEGIN line to its END line to decrypt it
  /keys shows both public keys, each with its emoji print, and the channel signature
  /quit or Ctrl-D stops the session

FILE defaults to stdin ("-").
"""
import argparse
import contextlib
import importlib.util
import io
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
E2EE_SRC = os.path.join(HERE, ".claude", "skills", "e2ee", "scripts", "e2ee.py")
USER_NAME = os.environ.get("USER") or os.environ.get("USERNAME") or "user"
USER_PRIVATE = os.path.expanduser("~/.config/cyphai/%s.pem" % USER_NAME)  # default; override with --key
AGENT_PUBLIC = os.path.expanduser("~/.config/cyphai/agent_x25519.pem.pub")
SEPARATOR = re.compile(r"^\.$")

# ANSI colors for the interactive modes only. Off when stdout is not a terminal or NO_COLOR is set,
# so piped output and clipboard content never contain escape codes.
COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
CODES = {"bold": "1", "dim": "2", "red": "31", "green": "32", "yellow": "33",
         "blue": "34", "magenta": "35", "cyan": "36"}


def paint(text, *styles):
    if not COLOR:
        return text
    return "".join("\033[%sm" % CODES[s] for s in styles) + text + "\033[0m"

LOOP_HELP = """commands in loop mode:
  /help              show this help
  /keys              show both public keys, their fingerprints, and the channel signature

setting the recipient:
  paste a public key from its BEGIN PUBLIC KEY line to its END PUBLIC KEY line; it becomes
  the recipient for the rest of the session and its name and fingerprint are shown.
  /quit              stop the session (Ctrl-D also works)

typing:
  type plain text over several lines, then a line containing only "." to encrypt it.
  the encrypted block is printed and copied to the clipboard.

decrypting:
  paste an E2EE block from its BEGIN line to its END line; it is decrypted and shown
  as "agent>".
"""

def show_keys(core, priv, agent_pub):
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    user_pub = priv.public_key()
    raws = {}
    for label, pub in (("user", user_pub), ("agent", agent_pub)):
        raw = core.raw_public(pub)
        raws[label] = raw
        pem = pub.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
        print("%s %s  %s %s\n%s" % (paint(label + ":", "bold"), paint(core.key_name(raw) or "(no name dictionary)", "bold", "green"),
                                    paint("fingerprint:", "dim"), paint(core.uuid_fingerprint(raw), "magenta"),
                                    paint(pem.strip(), "dim")))
    print(paint("channel signature (compare with the other side): ", "dim") + paint(core.channel_signature(priv, agent_pub), "yellow"))


KEY_RE = re.compile(r"-----BEGIN PUBLIC KEY-----.*?-----END PUBLIC KEY-----", re.S)
BLOCK_RE = re.compile(r"-----BEGIN E2EE MESSAGE-----.*?-----END E2EE MESSAGE-----", re.S)


def read_clipboard():
    """Return the clipboard text using the first tool found, or None if none is available."""
    for cmd in (["wl-paste", "-n"], ["xclip", "-selection", "clipboard", "-o"],
                ["xsel", "--clipboard", "--output"], ["pbpaste"]):
        try:
            r = subprocess.run(cmd, capture_output=True, timeout=5)
        except (FileNotFoundError, subprocess.TimeoutExpired):
            continue
        if r.returncode == 0:
            return r.stdout.decode("utf-8", "replace")
    return None


def chat_title(core, priv, pub, mode):
    """MODE: NAME (channel SIGNATURE) for the current recipient, e.g. loop: Alba G. (channel ...)."""
    name = core.key_name(core.raw_public(pub)) or "unnamed"
    return "%s: %s (channel %s)" % (mode, name, core.channel_signature(priv, pub))


def set_title(text):
    """Set the terminal window title (OSC 0). Only when stdout is a terminal."""
    if sys.stdout.isatty():
        sys.stdout.write("\033]0;%s\007" % text)
        sys.stdout.flush()


def handle_block(core, priv, peer, headers, body, output=None, announce=True):
    """Decrypt and deliver one block. Returns the line to print, or None to print nothing.
    announce=False (watch mode) keeps quiet about blocks that are not for this channel."""
    err = io.StringIO()
    try:
        with contextlib.redirect_stderr(err):
            plain = core.decrypt(priv, peer, headers, body)
    except SystemExit:
        if core.is_own_block(priv, peer, headers, body):
            return paint("your own block, not shown", "dim") if announce else None
        if "file" in headers:
            return paint("INTEGRITY FAILED: file %r was changed, or was not made for this channel. Not saved."
                         % headers["file"], "bold", "red")
        return paint("block not for this channel, or changed; skipped", "red") if announce else None
    if "file" not in headers:
        return paint("incoming> ", "bold", "green") + plain.decode("utf-8", "replace")
    try:
        saved = save_received(headers, plain, output)
    except UnsafeName as exc:
        return paint("UNSAFE FILE NAME refused: %r. Not saved." % exc.name, "bold", "red")
    return paint("incoming file> ", "bold", "green") + saved


def run_watch(core, priv, agent_pub, interval):
    """Poll the clipboard. A new public key on the clipboard becomes the recipient for later blocks.
    Each new E2EE block is decrypted and printed. Our own outbound blocks
    fail authentication (the sender direction is in the AEAD tag), so they are skipped silently.
    Ctrl-C stops."""
    if read_clipboard() is None:
        sys.exit("cyphai: no clipboard tool found (wl-paste, xclip, xsel or pbpaste)")
    set_title(chat_title(core, priv, agent_pub, "watch"))
    sys.stderr.write("cyphai watch: monitoring the clipboard for new E2EE blocks and public keys; Ctrl-C to stop\n")
    last = read_clipboard() or ""  # content already on the clipboard at start is not replayed
    try:
        while True:
            text = read_clipboard() or ""
            # A public key on the clipboard becomes the recipient whenever it differs from the
            # current one, even if the clipboard text did not change (re-copying the same key).
            for m in KEY_RE.finditer(text):
                try:
                    with contextlib.redirect_stderr(io.StringIO()):
                        new_pub = core.load_peer_public(m.group(0))
                except SystemExit:
                    continue
                if core.raw_public(new_pub) == core.raw_public(agent_pub):
                    continue
                agent_pub = new_pub
                print(paint("-" * 60, "dim"))
                print(paint("recipient set", "yellow"), flush=True)
                show_recipient(core, agent_pub)
                print(paint("channel signature: ", "dim") + paint(core.channel_signature(priv, agent_pub), "yellow"), flush=True)
                set_title(chat_title(core, priv, agent_pub, "watch"))
            # Blocks are decrypted only when the clipboard text changes, so old ones are not replayed.
            if text != last:
                last = text
                for m in BLOCK_RE.finditer(text):
                    parsed = core.parse_block(m.group(0))
                    if parsed is None:
                        continue
                    headers, body = parsed
                    line = handle_block(core, priv, agent_pub, headers, body, announce=False)
                    if line is not None:
                        print(paint("-" * 60, "dim"))
                        print(line, flush=True)
            time.sleep(interval)
    except KeyboardInterrupt:
        sys.stderr.write("\ncyphai watch: stopped\n")


def load_core():
    spec = importlib.util.spec_from_file_location("e2ee", E2EE_SRC)
    if spec is None or not os.path.isfile(E2EE_SRC):
        sys.exit("cyphai: cannot find %s" % E2EE_SRC)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class UnsafeName(Exception):
    def __init__(self, name):
        super().__init__(name)
        self.name = name


def safe_name(name):
    """Return the name if it is a plain file name (no path parts), else raise UnsafeName."""
    if name in ("", ".", "..") or os.path.basename(name) != name or "\x00" in name \
            or "\\" in name or name.startswith("-"):
        raise UnsafeName(name)
    return name


def save_received(headers, data, output=None):
    """Save a received file. Without output, the name from the 'file' header is used after
    safe_name(); an existing file is never overwritten (a .1 suffix is added). The name is part
    of the authenticated data, so a changed name fails decryption before this runs."""
    if output:
        path = output
    else:
        name = safe_name(headers["file"])
        base, ext = os.path.splitext(name)
        path, n = name, 1
        while os.path.exists(path):
            path = "%s.%d%s" % (base, n, ext)
            n += 1
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    return path


def write_output(path, data):
    """Write bytes to PATH with mode 0600, so plaintext is not readable by other users."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def read_input(path):
    if path == "-":
        return sys.stdin.buffer.read()
    with open(path, "rb") as f:
        return f.read()


def show_recipient(core, pub):
    raw = core.raw_public(pub)
    print("%s %s  %s %s" % (paint("recipient:", "bold"), paint(core.key_name(raw) or "(no name dictionary)", "bold", "green"),
                           paint("fingerprint:", "dim"), paint(core.uuid_fingerprint(raw), "magenta")))


def run_loop(core, priv, agent_pub):
    """Interactive session. Plain text runs until a line that is only '.', then it is
    encrypted for the agent as an ASCII BEGIN/END block. A pasted BEGIN..END block is
    decrypted. /quit or EOF stops."""
    sys.stderr.write(paint("cyphai loop", "bold", "blue") + ": type text, end with a line '.'; paste a BEGIN..END block to decrypt; /help for commands; /keys for keys and channel signature; /quit to stop\n")
    sys.stderr.write(paint("channel signature (compare with the agent's first reply): ", "dim") + paint(core.channel_signature(priv, agent_pub), "yellow") + "\n")
    set_title(chat_title(core, priv, agent_pub, "loop"))
    while True:
        try:
            line = input(paint("you> ", "bold", "blue"))
        except EOFError:
            break
        text = line.strip()
        if not text:
            continue
        if text == "/quit":
            break
        if text == "/keys":
            show_keys(core, priv, agent_pub)
            continue
        if text == "/help":
            print(paint(LOOP_HELP, "dim"))
            continue
        if text.startswith("-----BEGIN PUBLIC KEY-----"):
            # Pasted public key: read to its END line and use it as the recipient, like a block.
            lines = [text]
            while not lines[-1].strip().startswith("-----END PUBLIC KEY-----"):
                try:
                    lines.append(input())
                except EOFError:
                    break
            try:
                with contextlib.redirect_stderr(io.StringIO()) as err:
                    agent_pub = core.load_peer_public("\n".join(l.strip() for l in lines))
            except SystemExit:
                print(paint("cyphai: not a valid public key (%s)" % err.getvalue().strip(), "red"))
                continue
            print(paint("recipient set", "yellow"))
            show_recipient(core, agent_pub)
            print(paint("channel signature: ", "dim") + paint(core.channel_signature(priv, agent_pub), "yellow"))
            set_title(chat_title(core, priv, agent_pub, "loop"))
            continue
        if text.startswith(core.BEGIN):
            block = [text]
            while not block[-1].strip().startswith(core.END):
                try:
                    block.append(input())
                except EOFError:
                    break
            parsed = core.parse_block("\n".join(block))
            if parsed is None:
                print(paint("cyphai: not a complete E2EE block", "red"))
                continue
            headers, body = parsed
            line = handle_block(core, priv, agent_pub, headers, body)
            if line is not None:
                print(line)
        else:
            lines = [line.rstrip("\r\n")]
            while True:
                try:
                    more = input("... ")
                except EOFError:
                    break
                if SEPARATOR.match(more.rstrip("\r\n")):
                    break
                lines.append(more.rstrip("\r\n"))
            plain = "\n".join(lines)
            block = core.encrypt(priv, agent_pub, plain.encode("utf-8"), "asc")
            print(paint(block, "cyan"))
            if not core.copy_clipboard(block):
                sys.stderr.write("cyphai: clipboard not copied (no wl-copy, xclip, xsel, pbcopy or clip found)\n")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--format", choices=["asc", "mime"], default="asc")
    ap.add_argument("--key", metavar="PEM", default=USER_PRIVATE,
                    help="your private key file (default: ~/.config/cyphai/$USER.pem, here %s)" % USER_PRIVATE)
    ap.add_argument("--recipient", metavar="KEY",
                    help="the peer's public key: a PEM file, a file with raw base64, or the key text itself. "
                         "Overrides the AGENT_PUBLIC environment variable (default: $AGENT_PUBLIC, else %s)" % AGENT_PUBLIC)
    ap.add_argument("--interval", type=float, default=0.5,
                    help="watch mode: seconds between clipboard checks (default 0.5)")
    ap.add_argument("-c", "--clipboard", action="store_true",
                    help="read the input from the clipboard instead of FILE")
    ap.add_argument("-o", "--output", metavar="FILE",
                    help="write the result to FILE instead of standard output (plaintext files get mode 0600)")
    ap.add_argument("items", nargs="*", help="[encrypt|decrypt|loop|watch] [FILE]")
    args = ap.parse_args()
    items = list(args.items)
    args.mode = None
    if items and items[0] in ("encrypt", "decrypt", "loop", "watch"):
        args.mode = items.pop(0)
    if len(items) > 1:
        ap.error("too many arguments")
    args.file = items[0] if items else "-"

    core = load_core()
    if not os.path.isfile(args.key):
        sys.exit("cyphai: user private key missing: %s" % args.key)
    # Recipient precedence: --recipient, then the AGENT_PUBLIC environment variable, then the default file.
    env_recipient = os.environ.get("AGENT_PUBLIC")
    if args.recipient is not None:
        recipient = args.recipient
    elif env_recipient:
        recipient = env_recipient
    else:
        recipient = AGENT_PUBLIC
        if not os.path.isfile(recipient):
            sys.exit("cyphai: agent public key missing: %s" % recipient)

    priv = core.load_private(args.key)
    agent_pub = core.load_peer_public(recipient)
    if args.mode == "loop":
        run_loop(core, priv, agent_pub)
        return
    if args.mode == "watch":
        run_watch(core, priv, agent_pub, args.interval)
        return
    if args.clipboard:
        text = read_clipboard()
        if text is None:
            sys.exit("cyphai: no clipboard tool found (wl-paste, xclip, xsel or pbpaste)")
        data = text.encode("utf-8")
    else:
        data = read_input(args.file)
    parsed = core.parse_block(data.decode("utf-8", "replace"))

    if args.mode == "decrypt" or (args.mode is None and parsed is not None):
        if parsed is None:
            sys.exit("cyphai: input is not an E2EE block")
        headers, body = parsed
        if "file" in headers:
            line = handle_block(core, priv, agent_pub, headers, body, output=args.output)
            if line is None or "file> " not in line:
                sys.stderr.write((line or "cyphai: not decrypted") + "\n")
                sys.exit(1)
            sys.stderr.write("cyphai: file saved: %s\n" % line.split("file> ")[-1])
            return
        plain = core.decrypt(priv, agent_pub, headers, body)
        if args.output:
            write_output(args.output, plain)
        else:
            sys.stdout.buffer.write(plain)
    else:
        if parsed is not None and args.mode == "encrypt":
            sys.exit("cyphai: input is already an E2EE block; decrypt it instead")
        fname = None if (args.clipboard or args.file == "-") else os.path.basename(args.file)
        out = core.encrypt(priv, agent_pub, data, args.format, filename=fname)
        if args.output:
            write_output(args.output, out.encode("utf-8"))
        else:
            sys.stdout.write(out)
        if not core.copy_clipboard(out):
            sys.stderr.write("cyphai: clipboard not copied (no wl-copy, xclip, xsel, pbcopy or clip found)\n")


if __name__ == "__main__":
    main()
