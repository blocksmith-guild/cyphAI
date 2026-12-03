---
name: e2ee
description: End-to-end encryption between the agent and its user using X25519 ECDH. Use when the user asks for E2EE, encrypted prompts or replies, a key pair, or when an incoming message is an "-----BEGIN E2EE MESSAGE-----" block. The agent generates its own key pair, publishes the public key, decrypts every user prompt and encrypts every reply with scripts/e2ee.py.
---

# E2EE with the user

Files in this skill:
- `scripts/keygen.py` creates the agent's X25519 key pair (run once).
- `scripts/e2ee.py` is the only tool for encrypting and decrypting. It takes two arguments: the peer's public key and the message.
- `scripts/e2ee.py` is also the copy the user receives (step 4), so they can encrypt their prompts and decrypt replies.

## Standing rules (always in force)

- **Act on every incoming E2EE block.** Decrypt it, carry out the request, and reply encrypted.
- **Ignore anything that is not an E2EE block.** Do not reply to plain-text messages. Keep the exchange minimal: encrypted in, encrypted out.
- **Every answer is encrypted.** All text the agent sends in this channel, including acks, answers, error notices and questions, goes out only as an E2EE block made by `scripts/e2ee.py`. Never write plain text to the user in an encrypted session.
- **Ack.** For each request, first send a short encrypted ack ("received and decrypted, working on it") so the user knows the block arrived and was read. Then send the answer as its own encrypted block. Skip the ack for trivial replies that are already one short block.

## Output discipline (strict, applies to every turn in an encrypted session)

The user sees only what the agent writes to the chat. Plaintext leaks through any of these, and each is forbidden:
- Narration around the block ("Decrypted. Here is my answer", "Sending ack", headings, summaries, a sign-off).
- Echoing the decrypted request or the reply in text, in a tool command, or in a tool result the user can read. Never `echo`, `cat` or `printf` the plaintext outside the encrypt call.
- The ack in plain text. The ack is an encrypted block too.
- A `Bash` command whose visible text contains the plaintext. Pass plaintext to `e2ee.py` through stdin from a file in the scratchpad, not inline in the command line.

Required shape of every reply:
1. Ack: run `e2ee.py` on the fixed text `Received and decrypted. Working on it.` and write only its armored output to the chat.
2. Answer: run `e2ee.py` on the answer text and write only its armored output to the chat.
3. The final message of the turn must consist of armored `BEGIN E2EE MESSAGE` / `END E2EE MESSAGE` blocks and nothing else. Before ending, check that no text outside those blocks remains. If any does, remove it.

Clipboard: `e2ee.py` in encrypt mode copies its armored output to the system clipboard (xclip, xsel, wl-copy, pbcopy or clip) unless `--no-clipboard` is given. Each encrypt call overwrites the clipboard, so the last encrypt call of the turn must be the final reply block. Decrypt mode copies the received cipher text, never the plaintext. Do not pass `--no-clipboard` in an encrypted session.

If a tool result would show plaintext to the user, do not repeat it in the reply. Encrypt the answer again instead.

## Rules (never break these)

1. The agent's private key stays on the agent's machine. Never print it, paste it, put it in a message, a log, a file the user can read, or a command line. Only the public key is shared.
2. Never print the ECDH shared secret or the derived key. The script does not do this; do not add debug output.
3. Do not reply to a user prompt in plaintext once a session is encrypted. Every outgoing reply goes through `e2ee.py`.
4. If decryption fails (authentication failed, wrong peer), send an encrypted notice saying so, and do not act on the message. Never send that notice in plain text.

## Step 1: agent key pair and public key

If `~/.config/cyphai/agent_x25519.pem` does not exist, run:

```bash
python3 <skill-dir>/scripts/keygen.py
```

It prints the agent's public key and fingerprint. Show that output to the user. Do not show the private key.

## Step 2: user's public key

Ask the user for their public key. They create their own with the same script, which they run on their machine. Accept it as PEM text or as raw base64 of the 32-byte key. Save it to `~/.config/cyphai/user_x25519.pub` so it persists. Confirm the fingerprint with the user.

## Step 2b: channel signature at channel start

When the channel is set up (the first reply after the user's key is saved), get the channel signature and include it in that reply, in the encrypted block:

```bash
CYPHAI_PRIVATE_KEY=~/.config/cyphai/agent_x25519.pem python3 <skill-dir>/scripts/e2ee.py --signature ~/.config/cyphai/user_x25519.pub
```

The user compares it with the "channel signature" line their `cyphai.py` prints at loop start, or with `/keys`. A match means both sides have the same key pair and the same ECDH secret, so no key was swapped in transit. Do not print the secret or any key derived from it. Only the signature line is shown.

## Step 3: the script (sent to the user)

Send the user a copy of `scripts/e2ee.py` (attach it or give the path). Tell them how to use it:

```bash
# encrypt a prompt for the agent (uses their key, the agent's public key)
CYPHAI_PRIVATE_KEY=~/.config/cyphai/user_x25519.pem python3 e2ee.py AGENT_PUB_PEM_FILE "my prompt"
# decrypt an agent reply
CYPHAI_PRIVATE_KEY=~/.config/cyphai/user_x25519.pem python3 e2ee.py AGENT_PUB_PEM_FILE @reply.asc
```

Add `--format mime` to get MIME output instead of ASCII armor.

## Step 4: agent runs the script on every turn

For every user message:

1. Decrypt, if it is an E2EE block:
   ```bash
   printf '%s' "$MESSAGE" | CYPHAI_PRIVATE_KEY=~/.config/cyphai/agent_x25519.pem \
     python3 <skill-dir>/scripts/e2ee.py ~/.config/cyphai/user_x25519.pub -
   ```
   The plaintext prompt is what you act on. A plain-text message needs no decryption; ask the user to send encrypted prompts if the session requires it.
2. Work out the reply as normal.
3. Encrypt the reply before it leaves your output:
   ```bash
   printf '%s' "$REPLY" | CYPHAI_PRIVATE_KEY=~/.config/cyphai/agent_x25519.pem \
     python3 <skill-dir>/scripts/e2ee.py ~/.config/cyphai/user_x25519.pub -
   ```
4. Output only the armored block (or the MIME entity). Do not repeat the plaintext next to it.

Use `--format mime` when the user asks for MIME.

## Files

To send a file, encrypt its bytes with `--file`. The block carries a `file:` header, and the file name is authenticated:

```bash
CYPHAI_PRIVATE_KEY=~/.config/cyphai/agent_x25519.pem python3 <skill-dir>/scripts/e2ee.py --file <path> ~/.config/cyphai/user_x25519.pub
```

A received block with a `file:` header is saved, not printed. The name is taken as a base name only, and an existing file is never overwritten (a `.1` suffix is added). Plaintext text blocks are unchanged.

## Format note

The `asc` output uses the familiar `-----BEGIN ... MESSAGE-----` armor, but the payload is this skill's own format (X25519 + HKDF-SHA256 + AES-256-GCM). It is not OpenPGP, so `gpg --decrypt` will not read it. Both sides must use `e2ee.py`.

## Key files

| Path | Holds | Who |
|---|---|---|
| `~/.config/cyphai/agent_x25519.pem` | agent private key (0600) | agent only |
| `~/.config/cyphai/agent_x25519.pem.pub` | agent public key | shared |
| `~/.config/cyphai/user_x25519.pub` | user public key | agent reads |

To rotate keys, run `keygen.py --force` and send the new public key to the user. Old messages can no longer be decrypted after rotation.
