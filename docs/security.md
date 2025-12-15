# Security Notes

## AEAD Construction
`enigma-aead` uses XChaCha20-Poly1305 with 32-byte symmetric keys supplied by higher layers. Authentication covers the ciphertext, the transported header, and any caller-supplied associated data. Message confidentiality and integrity therefore depend on protecting the key material and keeping associated data stable between peers.

## Nonce Policy
Nonces are generated with `NonceGenerator::random_nonce24` backed by `OsRng`. Each encryption call draws a fresh 24-byte nonce that is transported inside the packet header. Deterministic nonces are exposed only via `encrypt_with_nonce` for test harnesses; callers must ensure uniqueness when using that API.

## Associated Data Usage
During encryption the crate concatenates `user_ad` and the canonical header bytes to create the AEAD associated data. Any modification to the header, nonce, or caller metadata will break authentication. To maintain security, both sides must supply identical associated data when decrypting.

## Zeroization and Secrets
`AeadKey` zeroizes its 32-byte buffer on drop. The crate avoids storing plaintext after decryption and never logs sensitive material. Nonces and packets are not treated as secrets.

## Replay and Ordering
The crate does not implement replay prevention or ordering guarantees. Higher layers must provide sequencing or ratchet state management if replay attacks are a concern.

## Key Rotation and IDs
The 8-byte key identifier in the header enables concurrent key rotation strategies. A receiver can inspect the ID to choose the correct `AeadBox` instance or reject unexpected identifiers.
