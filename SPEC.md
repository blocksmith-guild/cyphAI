# SPEC: E2EE chat between the user and the agent (cyphAI)

## 1. Intent
The user wants an end-to-end encrypted channel with the agent. Each side has its own X25519 key pair, kept on its own machine. The user runs `cyphai.py` to encrypt messages to the agent and decrypt its replies. The agent decrypts every E2EE block the user sends, acts on it, and replies only in encrypted blocks. Both sides must be able to verify that they hold the same keys (fingerprints, channel signature, and later a commit-reveal exchange).

## 2. Requirements (user's wording, in order given)
1. "ai to create a ECC key pair and disclose its public key" → done: `.claude/skills/e2ee/scripts/keygen.py` (X25519).
2. "use give their own public key too" → done: user public key at `~/.config/cyphai/user_x25519.pub`.
3. "a python script with 2 arguments: public key and message ... output GPG .asc or MIME" → done: `e2ee.py`. The `.asc` output is not OpenPGP (see Decisions).
4. "agent send a copy of the script to the user" → not automated; the agent must send `scripts/e2ee.py`.
5. "agent runs that script for every prompt and every output" → rules in SKILL.md and memory; enforced only by the agent following them.
6. Changed: a user-side tool `cyphai.py` (modes `loop`, `encrypt`, `decrypt`, `watch`). Done.
7. Changed: loop input ends with a line that is exactly `.`. Done.
8. Changed: loop output is always ASCII armor. MIME is not used in loop mode. Done.
9. Standing rules: act on every incoming E2EE block; ignore non-E2EE text; every answer is an E2EE block, including acks and error notices (SKILL.md "Output discipline"). Done in SKILL.md. Not enforced by code.
10. Changed: `/keys` and `e2ee.py --keys` show a name and a UUID-style fingerprint instead of the emoji print. Name = first name from `references/fnames.txt` + one letter A–Z + "." (e.g. `Alba G.`). Fingerprint = first 128 bits of SHA-256 of the raw public key, `8-4-4-4-12` hex. Done. Emoji print still exists in code (`emoji_print`) but is no longer shown in `--keys`.
11. Changed: the default user key is `~/.config/cyphai/$USER.pem` (with `$USER.pem.pub`). `--key PEM` overrides it. Done; the two `michelc.pem` files are symlinks to the existing `user_x25519.*` files.
12. Recipient key: `--recipient KEY` (PEM file, base64 file, or PEM text), then the `AGENT_PUBLIC` environment variable, then `~/.config/cyphai/agent_x25519.pem.pub`. In loop mode and in watch mode, a pasted or copied PEM public key (`-----BEGIN PUBLIC KEY-----` … `-----END PUBLIC KEY-----`) becomes the recipient for the rest of the session. Done. `/recipient` command was added and then removed at the user's request.
13. Help: `-h` and the `/help` command in loop mode. Done.
14. Watch mode: polls the clipboard. Decrypts each new E2EE block and prints it as `incoming>`. Adopts a public key from the clipboard whenever it differs from the current recipient, even if the clipboard text did not change. Done.
15. Colors: ANSI colors in loop and watch only when stdout is a terminal; off with `NO_COLOR`. Done.
16. Terminal title: `<mode>: <name> (channel <signature>)`, e.g. `loop: Alba G. (channel 🍖 🌶 🍒 🌮 🍣 🍗 🍍 🍦)`. Set at start and on every recipient change. Done.
18. Planned, not started: block format version 2, with the key envelope separate from the payload and room for an ML-KEM hybrid. Plan in `docs/FORMAT_V2.md`.
17. Planned, not started: commit-reveal exchange to validate public keys. Each side commits `SHA-256(public key || nonce)` first, then reveals key and nonce, then the fingerprints are compared out of band. The user asked for it; the design is agreed in the chat only.

## 3. Architecture

```
/media/michelc/Elements/drafts/cyphAI/   (shell may also report /home/michelc/drafts/more/cyphAI: same tree, same sha256)
├── SPEC.md, NEXT-PROMPT.md              this handoff
├── cyphai.py                           user-side: loop | encrypt | decrypt | watch; /keys; --key, --recipient, --interval
├── agent.pub, plain.asc, message.asc, *~1   user's files, not read by the agent (see Open items)
└── .claude/skills/e2ee/                 project copy of the skill
    ├── SKILL.md                         agent workflow, standing rules, output discipline
    ├── references/fnames.txt            first-name dictionary (46 names) for key_name()
    └── scripts/
        ├── keygen.py                    X25519 key pair (private 0600; refuses overwrite without --force)
        └── e2ee.py                      core: encrypt, decrypt, parse_block, channel_tag, uuid_fingerprint, key_name, CLI (--signature, --keys)

~/.agents/skills/e2ee/                   global copy (SKILL.md, scripts/, references/); identical to the project copy
~/.claude/skills/e2ee → ../../.agents/skills/e2ee   symlink, same pattern as the handoff skill

~/.config/cyphai/                        (dir 0700)
├── agent_x25519.pem        0600         agent private key (never printed)
├── agent_x25519.pem.pub                 agent public key
├── user_x25519.pem         0600         user private key (never printed)
├── user_x25519.pem.pub                  user public key
├── user_x25519.pub                      user public key, the file the agent reads
├── michelc.pem → user_x25519.pem        default user key for cyphai.py ($USER.pem), symlink
├── michelc.pem.pub → user_x25519.pem.pub
└── agent1.pub, agent1.pub~1             created 13:18 by a process not in this session (see Open items)
```

Crypto (`e2ee.py`):
- X25519 ECDH → HKDF-SHA256 (salt = 12-byte random nonce, info `cyphai-e2ee-v1`) → AES-256-GCM.
- Associated data = `Version / Sender / Recipient`, where Sender = the encrypter's fingerprint and Recipient = the other side's. The direction is therefore authenticated: a block encrypted by your own key fails to decrypt with your own key (verified, see section 8).
- Fingerprint in headers: first 16 hex of SHA-256 of the raw public key (64 bits). Shown to the user: 128-bit UUID layout (`uuid_fingerprint`).
- Channel tag: HMAC-SHA256 over the two sorted raw public keys, keyed from the ECDH secret; first 6 bytes, shown as 8 emoji (48 bits). Both sides compute the same value. A block carries it in its `Channel:` header; decrypt recomputes and rejects a mismatch. Used as the channel signature.
- Key name (`key_name`): first name from `references/fnames.txt` by SHA-256 bytes 0–3, plus letter A–Z by byte 4. Display only.

Block format:
```
-----BEGIN E2EE MESSAGE-----
Version: 1
Channel: <12 hex> <8 emoji>

<base64(nonce(12) || ciphertext+tag)>, wrapped at 64 cols
-----END E2EE MESSAGE-----
```
`Sender:` and `Recipient:` are authenticated but not printed.

Data flow: user types → `cyphai.py loop` encrypts with user private + recipient public → block copied to clipboard → agent reads it (its `e2ee.py` decrypt copies received text to clipboard) → agent replies with `e2ee.py` encrypt (copies to clipboard) → `cyphai.py watch` decrypts it and prints `incoming>`.

## 4. State

**Done and verified (this session, re-run at handoff; see section 8):**
- `e2ee.py --signature` and `--keys` run and print expected output.
- Encrypt-then-decrypt round trip agent → user works (`rt-check`).
- An own outbound block fails authentication with the user key (`authentication failed`), so watch mode skips it without a list of sent blocks.
- `cyphai.py` compiles; `-h` shows the new options; `loop` shows colors on a TTY and none with `NO_COLOR`; the terminal title is set to `loop: Alba G. (channel …)`.
- Pasted PEM in loop mode sets the recipient (`Chloé S.`, `2bdf5b45-…`).
- Watch mode: a key copied while watch runs is adopted (`recipient set`); re-copying the same key does nothing.

**Done, not verified:**
- Watch mode adoption of a *different* key after another key (the sequence the user reported). Logic is in place; the sequence was not replayed by the agent.
- Watch mode end to end with a real incoming agent block copied to the clipboard.
- `cyphai.py /keys` on the user's side matching the agent side.
- MIME output of `cyphai.py encrypt --format mime` read by the other side.

**Not started:**
- Commit-reveal exchange (section 2, item 17).
- Forward secrecy; OpenPGP compatibility; passphrase on private keys; any relay or transport.

## 5. Decisions
- **X25519, not P-256.** Simpler and hard to misuse.
- **Custom payload behind `.asc`-style armor.** `gpg --decrypt` cannot read it. Rejected: full OpenPGP (larger scope).
- **Static keys on the user's machine.** The model must read plaintext to answer, so keeping keys at the provider gives no extra confidentiality against the provider.
- **Name + letter + UUID for display.** Emoji print replaced: 48 bits, grindable offline for a key impersonation, and emoji rendering varies across terminals. UUID layout is 128 bits and unambiguous. Name is for recognition only; the UUID is the value to compare.
- **Own-block skipping by AEAD, not by a list of sent-block hashes.** Reason: the direction is authenticated, so own outbound blocks fail to decrypt. An earlier hash-table version was removed.
- **Watch adopts any differing key on the clipboard, including one already there at start.** Reason: the user wants the clipboard key to be the recipient. Rejected: adopt only on text change (failed when the same key was copied again).
- **Terminal colors and title only on a TTY.** Reason: piped output and clipboard content must stay free of escape codes.
- **Title format `<mode>: <name> (channel <sig>)`.** Reason: user request, for readability.
- **Standing rules live in SKILL.md and memory.** Every answer encrypted; ack first; no plaintext in tool commands where avoidable. Limit: the model's own tool-call arguments are logged and contain plaintext of its replies, which the skill cannot prevent.
- **Recipient set in loop/watch is per session, not saved.** Reason: a saved key would silently persist a changed peer.

## 6. Open items
- **User to compare:** `cyphai.py /keys` (user side) with `e2ee.py --keys` (agent side). Agent side: own `Alba G.` `79660199-3a9e-6322-618d-0687246cbcb0`, peer `Lyam N.` `2b8e67b5-8fb0-57ec-66df-195045feb0ad`, channel signature `🍖 🌶 🍒 🌮 🍣 🍗 🍍 🍦`. Labels are swapped on the user side. Owner: user.
- **Commit-reveal:** not implemented. Decide 128 or 256 bits for the displayed fingerprint (UUID layout is 128 bits) and confirm the protocol steps. Owner: user to confirm, assistant to build.
- **User to check:** `plain.asc` in the project folder (175 bytes; may be plaintext; not read by the agent). Also `message.asc~1` and `plain.asc~1` (empty). Owner: user.
- **Unknown file:** `~/.config/cyphai/agent1.pub` and `agent1.pub~1` were created 13:18, not by this session. Owner: user to say what they are.
- **Watch mode startup:** a key on the clipboard at start is adopted immediately if it differs from the default agent key. Owner: user to confirm this is wanted.
- **Watch needs a restart after code changes.** A watch started before a change runs the old code. Owner: user.
- **Private keys unencrypted at rest.** Owner: user, passphrase decision.
- **No forward secrecy.** A leaked static key decrypts all past messages.
- **Provider sees plaintext** and the model's tool-call arguments (containing its replies) appear in logs. Known limit; not fixed by code.

## 7. Environment gotchas
- Python 3.9.23, `cryptography` 41.0.3. `xclip` and `xsel` are installed (clipboard); `wl-paste` and `pbpaste` are not.
- `DISPLAY=:0`. Clipboard tests write to the real clipboard; restore it afterwards (a test once overwrote the key text with `x`; it was restored byte-for-byte).
- Stdout to a file is block-buffered. Test watch with `python3 -u`, or the output appears late or not at all. In a terminal it is fine.
- The shell cwd resets between calls, and may report `/home/michelc/drafts/more/cyphAI`. The same tree is `/media/michelc/Elements/drafts/cyphAI`.
- A test with `--signature` and `michelc.pem` on the user pub gave `🍋 🍐 🍫 🍊 🍌 🌮 🍞 🍌`. That pairing (user private + user public) is meaningless, not a bug. Use the agent key for the channel signature.
- Secrets are referred to by location only. No key material is in this file.

## 8. Verification (audit trail, not a to-do)
- Handoff date: 2026-12-03. Project path: `/media/michelc/Elements/drafts/cyphAI`. Git: not a repo.
- Key files (sha256 first 12 chars; mtime):
  - `cyphai.py`: a4d5117f8e5e, 2026-12-03 15:54:30
  - `.claude/skills/e2ee/SKILL.md`: 2664d86da1c8, 2026-12-03 12:40:39 (identical to `~/.agents/skills/e2ee/SKILL.md`)
  - `.claude/skills/e2ee/scripts/e2ee.py`: 9d0ebe515ab5, 2026-12-03 14:45:10 (identical to global copy)
  - `.claude/skills/e2ee/scripts/keygen.py`: eda224e99775, 2026-12-03 08:45:37
  - `.claude/skills/e2ee/references/fnames.txt`: b7a867dde1a1, 2026-12-03 14:42:11
- Versions: Python 3.9.23, cryptography 41.0.3.

| Claim | Command run | Result |
|---|---|---|
| Agent-side channel signature | `CYPHAI_PRIVATE_KEY=…/agent_x25519.pem e2ee.py --signature …/user_x25519.pub` | `🍖 🌶 🍒 🌮 🍣 🍗 🍍 🍦` (pass, from earlier run; not re-run at handoff) |
| `--keys` shows names and UUID fingerprints | `CYPHAI_PRIVATE_KEY=…/agent_x25519.pem e2ee.py --keys …/user_x25519.pub` | `own: Alba G.` `79660199-3a9e-6322-618d-0687246cbcb0`; `peer: Lyam N.` `2b8e67b5-8fb0-57ec-66df-195045feb0ad` (pass) |
| Round trip agent → user | encrypt `rt-check` with agent key (`--no-clipboard`), `cyphai.py decrypt` with user key | `rt-check`, exit 0 (pass) |
| Own outbound block rejected | encrypt `own-test` with user key, `cyphai.py decrypt` | `e2ee: authentication failed: wrong key or tampered message`, exit 1 (pass) |
| `-h` lists new options | `cyphai.py -h` | usage shows `[--key PEM] [--recipient KEY]` (pass) |
| Loop title | `script -qc` loop with `/quit`, `NO_COLOR` unset | `]0;loop: Alba G. (channel 🍖 🌶 🍒 🌮 🍣 🍗 🍍 🍦)` (pass) |
| Watch adopts key on copy, ignores re-copy | watch with `-u`, copy key, copy again | one `recipient set` for `Chloé S.` `2bdf5b45-…` (pass, earlier run before the adoption rule change; the re-copy case was run after) |
| Private keys not printed | all commands above | no key bytes in output (pass) |

Unverified: `cyphai.py /keys` on the user's side; watch with an incoming agent block on the real clipboard; watch switching between two different keys; MIME end to end; commit-reveal (not built); GPG compatibility (not claimed).
