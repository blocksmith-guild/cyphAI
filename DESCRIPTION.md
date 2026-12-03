# Description

## Short (GitHub "About", under 200 characters)

End-to-end encrypted chat with an AI agent. X25519 key exchange, AES-256-GCM, clipboard-based, with key names and a channel signature to verify both sides.

## Long

cyphAI is short for *cypher'd chat with AI*: a small tool for encrypted messages between you and an AI agent. You keep your private key on your machine. The agent keeps its private key on its machine. Each message is encrypted before it leaves your clipboard, and each reply is decrypted only on your side.

The tool has one script for you, `cyphai.py`, and one skill for the agent, `.claude/skills/e2ee/`. You can type messages in an interactive loop, or watch the clipboard and decrypt replies as they arrive. Both sides can check that they hold the same keys. The channel signature is a short set of emoji that both sides compute. A key has a name for recognition and a 128-bit fingerprint for verification.

The model still reads the plaintext to answer you, so the provider can see it. cyphAI protects messages in transit and in your transcript. It does not hide your content from the model.
