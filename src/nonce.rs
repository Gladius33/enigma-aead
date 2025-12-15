use rand::rngs::OsRng;
use rand::RngCore;

use crate::types::Nonce24;

pub struct NonceGenerator;

impl NonceGenerator {
    pub fn random_nonce24() -> Nonce24 {
        let mut bytes = [0u8; 24];
        OsRng.fill_bytes(&mut bytes);
        Nonce24(bytes)
    }
}
