use thiserror::Error;

pub type EnigmaAeadResult<T> = Result<T, EnigmaAeadError>;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum EnigmaAeadError {
    #[error("invalid packet: {0}")]
    InvalidPacket(&'static str),
    #[error("unsupported version {0}")]
    UnsupportedVersion(u8),
    #[error("unsupported algorithm {0}")]
    UnsupportedAlgorithm(u8),
    #[error("aead operation failed")]
    AeadError,
    #[error("size limit exceeded")]
    SizeLimitExceeded,
    #[error("cryptographic failure")]
    CryptoError,
}

impl From<chacha20poly1305::aead::Error> for EnigmaAeadError {
    fn from(_: chacha20poly1305::aead::Error) -> Self {
        EnigmaAeadError::AeadError
    }
}
