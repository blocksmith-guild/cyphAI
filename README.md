# cyphAI: a cypher'd chat with AI

**cyphAI** is short for *cypher'd chat with AI*. "Cypher'd" means encrypted, and "AI" is the agent at the other end. The tool encrypts each message before it leaves your clipboard, so the chat stays unreadable on the way.

It is an end-to-end encrypted chat with an AI agent.

cyphAI lets you send encrypted messages to an AI agent and read its encrypted replies. Each side keeps its own private key. The messages are encrypted with X25519 and AES-256-GCM before they reach the clipboard or the chat.

> **Important:** the agent must read the plaintext to answer you. The provider running the model can see that plaintext. cyphAI protects the messages on the way and in your transcript. It does not hide your content from the model. See [Security model](#security-model).

## What it does

- **`cyphai.py`** runs on your machine. It has four modes:
  - `loop`: an interactive session. You type a message, end it with a line containing only `.`, and the encrypted block is printed and copied to the clipboard. You paste an agent reply and it is decrypted.
  - `encrypt` and `decrypt`: work on a file or on standard input.
  - `watch`: watches the clipboard. It decrypts each new encrypted block and prints it. It also takes a public key from the clipboard and uses it as the recipient.
- **`e2ee` skill** (`.claude/skills/e2ee/`) gives the agent the same encryption. The agent decrypts your blocks and encrypts its replies with `scripts/e2ee.py`.
- **Verification helpers** show the two sides what they share:
  - a **channel signature** (8 emoji) that both sides must show as the same value;
  - a **name** for each key, built from a first name and a letter, for recognition;
  - a **UUID-style fingerprint** (128 bits) for comparing keys.

## How it works

![cyphAI encryption flow: X25519 ECDH, HKDF-SHA256, AES-256-GCM](docs/illustration.svg)

```
you ──type──> cyphai.py loop ──encrypt (your private key + recipient public key)──> block ──clipboard──> agent
you <─print── cyphai.py watch <──decrypt (your private key + agent public key)── block <──clipboard── agent
```

1. Each side has an X25519 key pair. Private keys stay on their own machine.
2. The two sides compute the same shared secret (ECDH). From it they derive an AES-256-GCM key.
3. The message is encrypted. Its direction (sender and recipient fingerprints) is part of the authenticated data. A block you encrypt cannot be decrypted by your own key.
4. The channel signature is an HMAC over both public keys, keyed by the shared secret. A key swap in transit gives a different signature.

Block format:

```
-----BEGIN E2EE MESSAGE-----
Version: 1
Channel: <12 hex> <8 emoji>

<base64 of nonce and ciphertext, wrapped at 64 columns>
-----END E2EE MESSAGE-----
```

## Requirements

- Python 3.9 or later
- The `cryptography` package (tested with 41.0.3)
- A clipboard tool for `loop` and `watch`: `xclip` or `xsel` on X11, `wl-copy` and `wl-paste` on Wayland, or `pbcopy` and `pbpaste` on macOS. Tested here with `xclip` and `xsel` on Linux.
- A terminal. Colors and the window title are used only when output goes to a terminal.

Install the Python package:

```bash
python3 -m pip install cryptography
```

## Quick start

1. **Create your key pair.** Keep the private key on your machine.

   ```bash
   mkdir -p ~/.config/cyphai && chmod 700 ~/.config/cyphai
   python3 .claude/skills/e2ee/scripts/keygen.py --out ~/.config/cyphai/$USER.pem
   ```

   The script writes the private key with mode 0600 and the public key to `$USER.pem.pub`. It prints only the public key and its fingerprint.

2. **Get the agent's public key** and save it as `~/.config/cyphai/agent_x25519.pem.pub`, or pass it with `--recipient` or the `AGENT_PUBLIC` environment variable.

3. **Start a session.**

   ```bash
   ./cyphai.py loop
   ```

   Type a message and end it with a line containing only `.`. The encrypted block is printed and copied to the clipboard. Paste the agent's reply, from its `BEGIN` line to its `END` line. It is decrypted and shown as `agent>`.

4. **Watch for replies** in a second terminal, if you prefer:

   ```bash
   ./cyphai.py watch
   ```

   Copy an encrypted reply or a public key. Watch prints `incoming>` for each reply and switches the recipient for a new public key.

5. **Compare the channel signature.** Run `/keys` in `loop`, or `e2ee.py --keys` on the agent side. Both sides must show the same signature.

## Commands

### Modes

| Command | What it does |
|---|---|
| `./cyphai.py loop` | Interactive session. Type text, end with `.`. Paste blocks to decrypt. |
| `./cyphai.py watch` | Watch the clipboard. Decrypt new blocks. Adopt new public keys. Ctrl-C stops. |
| `./cyphai.py encrypt [FILE]` | Encrypt text from FILE or standard input. Copies the block to the clipboard. |
| `./cyphai.py decrypt [FILE]` | Decrypt a block from FILE or standard input. |
| `./cyphai.py [FILE]` | Decrypt if the input is a block, otherwise encrypt. |
| `python3 e2ee.py --keys PEER` | Show both public keys (name and fingerprint), PEM, and the channel signature. |
| `python3 e2ee.py --signature PEER` | Show the channel signature only. |

### Loop commands

| Command | What it does |
|---|---|
| `/help` | Show the commands. |
| `/keys` | Show both public keys, their fingerprints, and the channel signature. |
| `/quit` | Stop the session. Ctrl-D also stops it. |
| (paste a public key) | Paste a PEM public key from its `BEGIN PUBLIC KEY` line to its `END PUBLIC KEY` line. It becomes the recipient for the rest of the session. |

### Options

| Option | What it does |
|---|---|
| `--key PEM` | Your private key file. Default: `~/.config/cyphai/$USER.pem`. |
| `--recipient KEY` | The recipient public key: a PEM file, a base64 file, or the key text. |
| `--format asc\|mime` | Output format for `encrypt`. Loop mode always uses `asc`. |
| `--interval SECONDS` | Clipboard check interval for `watch`. Default 0.5. |
| `--no-clipboard` | Do not copy the output to the clipboard (in `e2ee.py`). |
| `-h` | Show the help. |

### Environment variables

| Variable | Meaning |
|---|---|
| `AGENT_PUBLIC` | Recipient public key, used when `--recipient` is not given. |
| `CYPHAI_PRIVATE_KEY` | Private key for `e2ee.py` (default `~/.config/cyphai/agent_x25519.pem`). |
| `CYPHAI_NAMES_FILE` | Path to the first-name list for key names. |
| `NO_COLOR` | Turn off colors. |

The recipient precedence is: `--recipient`, then `AGENT_PUBLIC`, then `~/.config/cyphai/agent_x25519.pem.pub`. A key pasted or copied in a session replaces it for that session only.

## Key files

| Path | Holds | Shared? |
|---|---|---|
| `~/.config/cyphai/<name>.pem` | your private key (mode 0600) | never |
| `~/.config/cyphai/<name>.pem.pub` | your public key | yes |
| `~/.config/cyphai/agent_x25519.pem` | the agent's private key | never (agent machine only) |
| `~/.config/cyphai/agent_x25519.pem.pub` | the agent's public key | yes |

The config folder should be mode 0700. Keys are stored without a passphrase.

## Verifying a key

- **Fingerprint:** the first 128 bits of SHA-256 of the raw public key, shown as `8-4-4-4-12` hex. Compare this value for each key. It is not an RFC 4122 UUID: no version or variant bits are set.
- **Name:** a first name and a letter, chosen from the key's hash. It helps you recognize a key. Two keys can share a name, so compare fingerprints for verification.
- **Channel signature:** 8 emoji from a value that only the two keys can compute. Both sides must show the same value.

## Security model

**What cyphAI protects:**
- The message content on the clipboard, in the transcript, and in any log that holds only blocks.
- Integrity: a changed block fails authentication.
- Direction: a block you encrypt cannot be decrypted by your own key, so watch mode skips your own blocks.
- Key checks: the channel signature shows a key swap as a different value.

**What cyphAI does not protect:**
- **The model's plaintext.** The agent must read the plaintext to answer. The provider running the model can see it, and it may be logged under the provider's retention policy.
- **Tool-call logs.** Commands that carry plaintext appear in logs. Use the same care with any tool that writes logs.
- **Forward secrecy.** The keys are static. A leaked private key decrypts all past messages that used it.
- **Key storage.** Private keys are not encrypted at rest.
- **Metadata.** Block sizes and timing are visible.
- **OpenPGP compatibility.** The `.asc` format is cyphAI's own format. `gpg --decrypt` cannot read it.

## Private mode and local logs

cyphAI can be combined with a private or incognito mode, so that less plaintext stays on disk. Be exact about what each layer covers:

| Where plaintext can persist | Protected by cyphAI | Affected by private or incognito mode |
|---|---|---|
| Clipboard (encrypted blocks only) | Yes: only ciphertext | No |
| Terminal scrollback | No | No. Close the terminal or clear it. |
| Local session transcript (Claude Code writes `~/.claude/projects/<project>/*.jsonl`) | No: tool-call arguments hold the plaintext of the replies | Not covered by a browser or chat private mode. Delete the session files, or turn off transcript saving if your client allows it. |
| claude.ai history | No | A private or incognito chat may not keep the history. Check what your client does. |
| Provider logs and retention | No | No. Check the provider's data terms. |
| Browser history and cache (if you use the web app) | No | A private browsing window keeps no history after it closes. |

Recommended practice for sensitive sessions:

1. Open the private or incognito window before you start.
2. Run `loop` or `watch` in a terminal that you close afterwards. Clear the scrollback.
3. Clear the clipboard after you copy a reply (`xclip -selection clipboard < /dev/null` on X11).
4. After the session, delete the matching session files in `~/.claude/projects/` if you do not need them.

A private mode does not stop the provider from processing your messages. It only limits what your own machine keeps.

## Limits

- The agent side runs only in Claude Code, on a machine that holds the agent's private key. A claude.ai chat cannot run the scripts.
- `watch` depends on the clipboard. Only one `watch` should run at a time.
- A `watch` process started before a code change runs the old code. Restart it.
- The commit-reveal check for public keys is planned, not built.

## Project layout

```
.
├── README.md
├── DESCRIPTION.md               short description (GitHub "About" and summary)
├── LICENSE                      ISC license
├── cyphai.py                   user-side tool: loop, encrypt, decrypt, watch
├── docs/
│   ├── FORMAT_V2.md             plan for block format version 2 (not implemented)
│   ├── LINKEDIN_ARTICLE.md      announcement article
│   └── VIDEO_SCRIPT.md          video explainer script
└── .claude/skills/e2ee/
    ├── SKILL.md                 agent workflow and standing rules
    ├── references/fnames.txt    first-name list for key names
    └── scripts/
        ├── keygen.py            create an X25519 key pair
        └── e2ee.py              encrypt, decrypt, fingerprints, channel signature
```

## Testing

The checks below were run during development. There is no automated test suite yet.

```bash
python3 -m py_compile cyphai.py .claude/skills/e2ee/scripts/e2ee.py
python3 cyphai.py -h
printf '%s' "hello" | python3 cyphai.py --recipient <agent-public-key-file> encrypt
python3 cyphai.py decrypt <block-file>
```

## Roadmap

- Commit-reveal exchange to validate public keys before use.
- Block format version 2: key envelope separate from the payload, ready for a post-quantum (ML-KEM hybrid) key agreement. See `docs/FORMAT_V2.md`.
- Passphrase protection for private keys.
- Forward secrecy with per-session ephemeral keys.
- Automated tests.

## License

This project is licensed under the ISC License. See [LICENSE](LICENSE).
