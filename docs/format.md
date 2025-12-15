# Packet Format

Each packet is a fixed-size header followed by ciphertext (including the Poly1305 tag). All multi-byte fields are big-endian when relevant. The header is always 40 bytes long and is fully authenticated by the AEAD associated data binding.

| Offset | Field | Size | Notes |
|--------|-------|------|-------|
| 0 | Magic | 4 | ASCII `ENA1` |
| 4 | Version | 1 | Currently `0x01` |
| 5 | Algorithm | 1 | `0x01` = XChaCha20-Poly1305 |
| 6 | Flags | 1 | Reserved for future options (must be preserved) |
| 7 | Reserved | 1 | Always zero for now |
| 8 | Key ID | 8 | Optional identifier for multi-key deployments |
| 16 | Nonce | 24 | XChaCha20 nonce transported verbatim |

The ciphertext immediately follows the header and contains the encrypted payload concatenated with the 16-byte Poly1305 tag. The minimum packet length is 56 bytes (40-byte header plus tag). `MAX_PACKET_SIZE` is 16 MiB, and any larger buffers are rejected before parsing.

## Associated Data Binding

The plaintext is encrypted with associated data equal to `user_ad || header_bytes`, where `header_bytes` is the entire 40-byte header as transmitted (magic through nonce). Any modification to header fields therefore causes authentication failures during decryption.

## Size Validation

- Packets smaller than 56 bytes are rejected before header parsing.
- Packets larger than 16 MiB are rejected.
- Ciphertexts shorter than the 16-byte tag are rejected even if other fields look valid.

This deterministic structure eliminates ambiguous parsing and prevents truncated packets from passing validation.
