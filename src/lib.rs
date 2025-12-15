mod aead;
mod error;
mod nonce;
mod packet;
mod types;

pub use aead::AeadBox;
pub use error::{EnigmaAeadError, EnigmaAeadResult};
pub use types::{AeadKey, KeyId, Nonce24};

pub use packet::{
    Packet, PacketHeader, PacketParts, ALG_ID_XCHACHA20, HEADER_LEN, MAGIC, MAX_PACKET_SIZE,
    MIN_PACKET_SIZE, TAG_LEN, VERSION,
};

#[cfg(test)]
mod tests;
