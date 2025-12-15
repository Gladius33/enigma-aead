use crate::aead::AeadBox;
use crate::error::EnigmaAeadError;
use crate::packet::{Packet, PacketHeader, HEADER_LEN, MAX_PACKET_SIZE, TAG_LEN};
use crate::types::{KeyId, Nonce24};

#[test]
fn decrypt_rejects_truncated_packet() {
    let cipher = AeadBox::new([2u8; 32]);
    let packet = vec![0u8; HEADER_LEN - 1];
    let result = cipher.decrypt(&packet, b"");
    assert!(matches!(result, Err(EnigmaAeadError::InvalidPacket(_))));
}

#[test]
fn decrypt_rejects_oversized_packet() {
    let cipher = AeadBox::new([3u8; 32]);
    let packet = vec![0u8; MAX_PACKET_SIZE + 1];
    let result = cipher.decrypt(&packet, b"");
    assert!(matches!(result, Err(EnigmaAeadError::SizeLimitExceeded)));
}

#[test]
fn decrypt_rejects_wrong_algorithm_id() {
    let cipher = AeadBox::new([4u8; 32]);
    let plaintext = vec![9u8; 32];
    let mut packet = cipher.encrypt(&plaintext, b"ctx").unwrap();
    packet[5] = 99;
    let result = cipher.decrypt(&packet, b"ctx");
    assert!(matches!(
        result,
        Err(EnigmaAeadError::UnsupportedAlgorithm(_))
    ));
}

#[test]
fn decrypt_rejects_corrupted_tag() {
    let cipher = AeadBox::new([5u8; 32]);
    let plaintext = vec![11u8; 128];
    let mut packet = cipher.encrypt(&plaintext, b"ctx").unwrap();
    let len = packet.len();
    packet[len - 1] ^= 0xFF;
    let result = cipher.decrypt(&packet, b"ctx");
    assert!(matches!(result, Err(EnigmaAeadError::AeadError)));
}

#[test]
fn encode_rejects_short_ciphertext() {
    let header = PacketHeader::new(KeyId::zero(), Nonce24::new([7u8; 24]));
    let ciphertext = vec![0u8; TAG_LEN - 1];
    let result = Packet::encode(&header, &ciphertext);
    assert!(matches!(result, Err(EnigmaAeadError::InvalidPacket(_))));
}
