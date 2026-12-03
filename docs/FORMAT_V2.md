# cyphAI block format, version 2 (plan)

Status: plan only. Not implemented. Version 1 blocks stay readable.

## Goal

Separate the key envelope from the ciphertext, so that new key agreement methods can be added without changing the payload format. The first new method is X25519. The planned later method is a hybrid of ML-KEM-768 and X25519, for post-quantum forward compatibility.

## Structure

A v2 block has two parts: a header (the envelope) and a payload.

```
-----BEGIN E2EE MESSAGE-----
Version: 2
File: <optional base name>
Recipient: x25519 <ephemeral public key, base64>  <wrapped file key, base64>
Recipient: mlkem768-x25519 <KEM ciphertext, base64>  <wrapped file key, base64>   (later)
Channel: <12 hex> <8 emoji>

<payload: nonce, then chunks, base64, wrapped at 64 columns>
-----END E2EE MESSAGE-----
```

### Header (envelope)

- `Version: 2` identifies the format. Readers select the decoder from it.
- `File:` is optional. It is covered by the authenticated data, as in v1.
- One `Recipient:` line per recipient type. A reader uses the line for its own key type and ignores the others.
- Each recipient line carries the material needed to recover the file key: an ephemeral public key (X25519) or a KEM ciphertext (ML-KEM), plus the wrapped file key.

### File key

- A random 32-byte key, one per block. Its size does not depend on the payload.
- The file key is the only key that encrypts the payload.
- The file key is wrapped once per recipient. The wrap key comes from the recipient's shared secret through HKDF, with a label that names the recipient type.
- The wrap is an AEAD with a fixed nonce. This is safe because each wrap key is used once.

### Payload

- An AEAD encrypts the payload with the file key. ChaCha20-Poly1305 or AES-256-GCM are the candidates.
- The payload is split into chunks, planned at 64 KiB. Each chunk has its own nonce, built from a counter and a last-chunk flag. This prevents nonce reuse and allows streaming.
- A random 12-byte nonce starts the payload. The payload is the nonce, then the chunks.
- Each chunk adds a 16-byte tag. The output is the input length plus 16 bytes per chunk.

### Authenticated data

- The header bytes are the associated data for the payload. A changed header fails authentication.
- The file key wrap is authenticated by its own AEAD, with the recipient line as associated data.

## Key agreement

- **Now, `x25519`:** ECDH with the peer's public key gives the shared secret. HKDF with the label `cyphai-v2-x25519` derives the wrap key.
- **Later, `mlkem768-x25519`:** ML-KEM-768 and X25519 both run. Their two secrets are combined with HKDF into one wrap key. The result stays safe if either algorithm is broken.

## Compatibility

- Version 1 blocks stay readable by the current code. The decoder checks `Version:` first.
- A version 2 reader must reject unknown recipient types, and must not fall back to a weaker method.
- The channel signature of v1 is not part of v2 yet. See open questions.

## Open questions

1. AEAD choice: ChaCha20-Poly1305 (no hardware dependency) or AES-256-GCM (hardware acceleration).
2. Chunk size: 64 KiB is the plan. A larger size reduces overhead for big files.
3. Channel signature: keep it in v2 for key checks, or move it to the header. The check depends on both keys, so it needs a recipient line.
4. Format for ML-KEM keys and ciphertexts: fix the encoding before implementation, because it appears in the header.
5. Whether a block may have more than one recipient. The plan allows it, but the first version supports one.

## Test plan (before implementation is accepted)

- A v1 block decrypts with the v2 reader.
- A v2 block with one x25519 recipient round-trips.
- Changing any header byte fails authentication.
- A block with a file key wrap for another recipient fails.
- A chunked payload round-trips across a chunk boundary.
- A reader rejects an unknown recipient type.
