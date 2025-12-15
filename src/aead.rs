use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};

use crate::error::{EnigmaAeadError, EnigmaAeadResult};
use crate::nonce::NonceGenerator;
use crate::packet::{Packet, PacketHeader, PacketParts, HEADER_LEN, MAX_PACKET_SIZE, TAG_LEN};
use crate::types::{AeadKey, KeyId, Nonce24};

pub struct AeadBox {
    key: AeadKey,
    key_id: KeyId,
}

impl AeadBox {
    pub fn new(key: [u8; 32]) -> Self {
        Self {
            key: AeadKey::new(key),
            key_id: KeyId::zero(),
        }
    }

    pub fn with_key_id(key: [u8; 32], key_id: [u8; 8]) -> Self {
        Self {
            key: AeadKey::new(key),
            key_id: KeyId(key_id),
        }
    }

    pub fn encrypt(&self, plaintext: &[u8], user_ad: &[u8]) -> EnigmaAeadResult<Vec<u8>> {
        let nonce = NonceGenerator::random_nonce24();
        self.encrypt_with_nonce_internal(plaintext, user_ad, nonce)
    }

    pub fn encrypt_with_nonce(
        &self,
        plaintext: &[u8],
        user_ad: &[u8],
        nonce: [u8; 24],
    ) -> EnigmaAeadResult<Vec<u8>> {
        self.encrypt_with_nonce_internal(plaintext, user_ad, Nonce24::new(nonce))
    }

    pub fn decrypt(&self, packet: &[u8], user_ad: &[u8]) -> EnigmaAeadResult<Vec<u8>> {
        let parts = Packet::decode(packet)?;
        self.decrypt_parts(parts, user_ad)
    }

    pub fn parse_packet(packet: &[u8]) -> EnigmaAeadResult<PacketParts> {
        Packet::decode(packet)
    }

    fn encrypt_with_nonce_internal(
        &self,
        plaintext: &[u8],
        user_ad: &[u8],
        nonce: Nonce24,
    ) -> EnigmaAeadResult<Vec<u8>> {
        let projected = HEADER_LEN + plaintext.len() + TAG_LEN;
        if projected > MAX_PACKET_SIZE {
            return Err(EnigmaAeadError::SizeLimitExceeded);
        }
        let header = PacketHeader::new(self.key_id, nonce);
        let header_bytes = header.to_bytes();
        let mut ad = Vec::with_capacity(user_ad.len() + header_bytes.len());
        ad.extend_from_slice(user_ad);
        ad.extend_from_slice(&header_bytes);
        let cipher = XChaCha20Poly1305::new_from_slice(self.key.as_bytes())
            .map_err(|_| EnigmaAeadError::CryptoError)?;
        let nonce_bytes = XNonce::from_slice(header.nonce.as_slice());
        let ciphertext = cipher.encrypt(
            nonce_bytes,
            Payload {
                msg: plaintext,
                aad: &ad,
            },
        )?;
        Packet::encode(&header, &ciphertext)
    }

    fn decrypt_parts(&self, parts: PacketParts, user_ad: &[u8]) -> EnigmaAeadResult<Vec<u8>> {
        let header_bytes = parts.header_bytes();
        let mut ad = Vec::with_capacity(user_ad.len() + header_bytes.len());
        ad.extend_from_slice(user_ad);
        ad.extend_from_slice(&header_bytes);
        let cipher = XChaCha20Poly1305::new_from_slice(self.key.as_bytes())
            .map_err(|_| EnigmaAeadError::CryptoError)?;
        let nonce = XNonce::from_slice(parts.header.nonce.as_slice());
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: parts.ciphertext.as_slice(),
                    aad: &ad,
                },
            )
            .map_err(EnigmaAeadError::from)
    }
}
