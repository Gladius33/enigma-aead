# API Reference

## `AeadBox`
- `AeadBox::new(key: [u8; 32]) -> Self` creates an encryptor/decryptor with an all-zero key identifier.
- `AeadBox::with_key_id(key: [u8; 32], key_id: [u8; 8]) -> Self` stores a custom identifier that will be embedded in every packet header.
- `encrypt(&self, plaintext: &[u8], user_ad: &[u8]) -> Result<Vec<u8>, EnigmaAeadError>` encrypts the plaintext, binds the supplied associated data, and returns the full packet.
- `encrypt_with_nonce(&self, plaintext: &[u8], user_ad: &[u8], nonce: [u8; 24]) -> Result<Vec<u8>, EnigmaAeadError>` uses a caller-provided nonce. Callers must ensure nonce uniqueness when using this API.
- `decrypt(&self, packet: &[u8], user_ad: &[u8]) -> Result<Vec<u8>, EnigmaAeadError>` verifies framing, recomputes the associated data, and returns the plaintext.
- `parse_packet(packet: &[u8]) -> Result<PacketParts, EnigmaAeadError>` exposes the framing parser without decrypting so higher layers can inspect headers before deciding how to handle the packet.

## Error Semantics
- `InvalidPacket` covers malformed inputs such as bad magic bytes, truncated headers, or ciphertexts shorter than the authentication tag.
- `UnsupportedVersion` and `UnsupportedAlgorithm` ensure forward compatibility by refusing unknown metadata.
- `SizeLimitExceeded` is returned when packets are larger than 16 MiB or when a plaintext would produce a packet larger than the limit.
- `AeadError` maps to authentication failures, corrupted tags, and associated data mismatches.
- `CryptoError` reports unrecoverable failures such as an invalid key length (should never occur with the provided API).

## Packet Helpers
`PacketHeader`, `Packet`, and `PacketParts` are re-exported for advanced integrations that want to inspect or construct frames manually. These helpers enforce the same bounds and canonical layout as the primary high-level API.
