use crate::error::{EnigmaAeadError, EnigmaAeadResult};
use crate::types::{KeyId, Nonce24};

pub const MAGIC: &[u8; 4] = b"ENA1";
pub const VERSION: u8 = 1;
pub const ALG_ID_XCHACHA20: u8 = 1;
pub const TAG_LEN: usize = 16;
pub const HEADER_META_LEN: usize = 1 + 1 + 1 + 1 + 8 + 24;
pub const HEADER_LEN: usize = 4 + HEADER_META_LEN;
pub const MAX_PACKET_SIZE: usize = 16 * 1024 * 1024;
pub const MIN_PACKET_SIZE: usize = HEADER_LEN + TAG_LEN;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketHeader {
    pub version: u8,
    pub alg_id: u8,
    pub flags: u8,
    pub reserved: u8,
    pub key_id: KeyId,
    pub nonce: Nonce24,
}

impl PacketHeader {
    pub fn new(key_id: KeyId, nonce: Nonce24) -> Self {
        Self {
            version: VERSION,
            alg_id: ALG_ID_XCHACHA20,
            flags: 0,
            reserved: 0,
            key_id,
            nonce,
        }
    }

    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut bytes = [0u8; HEADER_LEN];
        bytes[..4].copy_from_slice(MAGIC);
        bytes[4] = self.version;
        bytes[5] = self.alg_id;
        bytes[6] = self.flags;
        bytes[7] = self.reserved;
        bytes[8..16].copy_from_slice(&self.key_id.0);
        bytes[16..40].copy_from_slice(self.nonce.as_slice());
        bytes
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PacketParts {
    pub header: PacketHeader,
    pub ciphertext: Vec<u8>,
}

impl PacketParts {
    pub fn header_bytes(&self) -> [u8; HEADER_LEN] {
        self.header.to_bytes()
    }
}

pub struct Packet;

impl Packet {
    pub fn encode(header: &PacketHeader, ciphertext: &[u8]) -> EnigmaAeadResult<Vec<u8>> {
        if ciphertext.len() < TAG_LEN {
            return Err(EnigmaAeadError::InvalidPacket("ciphertext too short"));
        }
        let total = HEADER_LEN + ciphertext.len();
        if total > MAX_PACKET_SIZE {
            return Err(EnigmaAeadError::SizeLimitExceeded);
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&header.to_bytes());
        out.extend_from_slice(ciphertext);
        Ok(out)
    }

    pub fn decode(packet: &[u8]) -> EnigmaAeadResult<PacketParts> {
        if packet.len() > MAX_PACKET_SIZE {
            return Err(EnigmaAeadError::SizeLimitExceeded);
        }
        if packet.len() < MIN_PACKET_SIZE {
            return Err(EnigmaAeadError::InvalidPacket("packet too small"));
        }
        if &packet[..4] != MAGIC {
            return Err(EnigmaAeadError::InvalidPacket("bad magic"));
        }
        let version = packet[4];
        if version != VERSION {
            return Err(EnigmaAeadError::UnsupportedVersion(version));
        }
        let alg_id = packet[5];
        if alg_id != ALG_ID_XCHACHA20 {
            return Err(EnigmaAeadError::UnsupportedAlgorithm(alg_id));
        }
        let flags = packet[6];
        let reserved = packet[7];
        let mut key_id_bytes = [0u8; 8];
        key_id_bytes.copy_from_slice(&packet[8..16]);
        let mut nonce_bytes = [0u8; 24];
        nonce_bytes.copy_from_slice(&packet[16..40]);
        let ciphertext = packet[HEADER_LEN..].to_vec();
        if ciphertext.len() < TAG_LEN {
            return Err(EnigmaAeadError::InvalidPacket("ciphertext too short"));
        }
        Ok(PacketParts {
            header: PacketHeader {
                version,
                alg_id,
                flags,
                reserved,
                key_id: KeyId(key_id_bytes),
                nonce: Nonce24::new(nonce_bytes),
            },
            ciphertext,
        })
    }
}
