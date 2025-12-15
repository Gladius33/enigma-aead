use crate::aead::AeadBox;
use crate::error::EnigmaAeadError;

fn base_key() -> [u8; 32] {
    [7u8; 32]
}

fn data_block(size: usize) -> Vec<u8> {
    let mut data = vec![0u8; size];
    for (i, byte) in data.iter_mut().enumerate() {
        *byte = (i % 251) as u8;
    }
    data
}

#[test]
fn encrypt_decrypt_roundtrip_sizes() {
    let cipher = AeadBox::new(base_key());
    let ad = b"associated";
    let sizes = [0usize, 1, 1024, 1024 * 1024];
    for size in sizes {
        let plaintext = data_block(size);
        let packet = cipher.encrypt(&plaintext, ad).unwrap();
        let decrypted = cipher.decrypt(&packet, ad).unwrap();
        assert_eq!(decrypted, plaintext);
    }
}

#[test]
fn wrong_associated_data_fails() {
    let cipher = AeadBox::new(base_key());
    let plaintext = data_block(64);
    let packet = cipher.encrypt(&plaintext, b"good").unwrap();
    let result = cipher.decrypt(&packet, b"bad");
    assert!(matches!(result, Err(EnigmaAeadError::AeadError)));
}

#[test]
fn tampering_ciphertext_fails() {
    let cipher = AeadBox::new(base_key());
    let plaintext = data_block(512);
    let ad = b"mdata";
    let mut packet = cipher.encrypt(&plaintext, ad).unwrap();
    let last = packet.len() - 1;
    packet[last] ^= 0x01;
    let result = cipher.decrypt(&packet, ad);
    assert!(matches!(result, Err(EnigmaAeadError::AeadError)));
}

#[test]
fn tampering_nonce_fails() {
    let cipher = AeadBox::new(base_key());
    let plaintext = data_block(32);
    let ad = b"meta";
    let mut packet = cipher.encrypt(&plaintext, ad).unwrap();
    packet[20] ^= 0x01;
    let result = cipher.decrypt(&packet, ad);
    assert!(matches!(result, Err(EnigmaAeadError::AeadError)));
}

#[test]
fn tampering_header_flags_fails() {
    let cipher = AeadBox::new(base_key());
    let plaintext = data_block(48);
    let ad = b"context";
    let mut packet = cipher.encrypt(&plaintext, ad).unwrap();
    packet[6] ^= 0x02;
    let result = cipher.decrypt(&packet, ad);
    assert!(matches!(result, Err(EnigmaAeadError::AeadError)));
}
