use crate::error::EnigmaAeadError;
use crate::packet::{Packet, PacketHeader, HEADER_LEN, MAX_PACKET_SIZE, TAG_LEN, VERSION};
use crate::types::{KeyId, Nonce24};

fn sample_header() -> PacketHeader {
    PacketHeader::new(KeyId::zero(), Nonce24::new([1u8; 24]))
}

#[test]
fn encode_decode_roundtrip() {
    let header = sample_header();
    let ciphertext = vec![2u8; TAG_LEN + 8];
    let encoded = Packet::encode(&header, &ciphertext).unwrap();
    let decoded = Packet::decode(&encoded).unwrap();
    assert_eq!(decoded.header, header);
    assert_eq!(decoded.ciphertext, ciphertext);
}

#[test]
fn decode_rejects_bad_magic() {
    let header = sample_header();
    let ciphertext = vec![3u8; TAG_LEN + 8];
    let mut encoded = Packet::encode(&header, &ciphertext).unwrap();
    encoded[0] ^= 0xFF;
    let result = Packet::decode(&encoded);
    assert!(matches!(result, Err(EnigmaAeadError::InvalidPacket(_))));
}

#[test]
fn decode_rejects_bad_version() {
    let header = sample_header();
    let ciphertext = vec![4u8; TAG_LEN + 8];
    let mut encoded = Packet::encode(&header, &ciphertext).unwrap();
    encoded[4] = VERSION.wrapping_add(1);
    let result = Packet::decode(&encoded);
    assert!(matches!(
        result,
        Err(EnigmaAeadError::UnsupportedVersion(_))
    ));
}

#[test]
fn decode_rejects_bad_algorithm() {
    let header = sample_header();
    let ciphertext = vec![5u8; TAG_LEN + 8];
    let mut encoded = Packet::encode(&header, &ciphertext).unwrap();
    encoded[5] = 22;
    let result = Packet::decode(&encoded);
    assert!(matches!(
        result,
        Err(EnigmaAeadError::UnsupportedAlgorithm(_))
    ));
}

#[test]
fn decode_rejects_truncated_header() {
    let bytes = vec![0u8; HEADER_LEN - 1];
    let result = Packet::decode(&bytes);
    assert!(matches!(result, Err(EnigmaAeadError::InvalidPacket(_))));
}

#[test]
fn decode_rejects_short_ciphertext() {
    let header = sample_header();
    let mut bytes = header.to_bytes().to_vec();
    bytes.extend_from_slice(&vec![0u8; TAG_LEN - 1]);
    let result = Packet::decode(&bytes);
    assert!(matches!(result, Err(EnigmaAeadError::InvalidPacket(_))));
}

#[test]
fn decode_enforces_max_size() {
    let bytes = vec![0u8; MAX_PACKET_SIZE + 1];
    let result = Packet::decode(&bytes);
    assert!(matches!(result, Err(EnigmaAeadError::SizeLimitExceeded)));
}
