use super::types::ErrorBody;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum LibrageError {
    #[error("Key generation failed: {0}")]
    KeyGenFailed(String),
    #[error("Serialization failed: {0}")]
    SerializationFailed(String),
    #[error("Invalid public key: {0}")]
    InvalidPublicKey(String),
    #[error("Invalid secret key: {0}")]
    InvalidSecretKey(String),
    #[error("Invalid SSH key: {0}")]
    InvalidSshKey(String),
    #[error("Encryption failed: {0}")]
    EncryptionFailed(String),
    #[error("Decryption failed: {0}")]
    DecryptionFailed(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl From<LibrageError> for ErrorBody {
    fn from(e: LibrageError) -> Self {
        match e {
            LibrageError::KeyGenFailed(msg) => ErrorBody::new("KEYGEN_FAILED", msg),
            LibrageError::SerializationFailed(msg) => ErrorBody::new("SERIALIZATION_FAILED", msg),
            LibrageError::InvalidPublicKey(msg) => ErrorBody::new("INVALID_PUBLIC_KEY", msg),
            LibrageError::InvalidSecretKey(msg) => ErrorBody::new("INVALID_SECRET_KEY", msg),
            LibrageError::InvalidSshKey(msg) => ErrorBody::new("INVALID_SSH_KEY", msg),
            LibrageError::EncryptionFailed(msg) => ErrorBody::new("ENCRYPTION_FAILED", msg),
            LibrageError::DecryptionFailed(msg) => ErrorBody::new("DECRYPTION_FAILED", msg),
            LibrageError::Io(e) => ErrorBody::new("IO_ERROR", e.to_string()),
        }
    }
}
