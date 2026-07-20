use super::types::ErrorBody;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum LibrageError {
    #[error("Key generation failed: {0}")]
    KeyGenFailed(String),

    #[error("JSON serialization failed: {0}")]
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

impl LibrageError {
    pub fn to_body(&self) -> ErrorBody {
        match self {
            LibrageError::KeyGenFailed(msg) => ErrorBody {
                code: "KEYGEN_FAILED".into(),
                message: msg.clone(),
            },
            LibrageError::SerializationFailed(msg) => ErrorBody {
                code: "SERIALIZATION_FAILED".into(),
                message: msg.clone(),
            },
            LibrageError::InvalidPublicKey(msg) => ErrorBody {
                code: "INVALID_PUBLIC_KEY".into(),
                message: msg.clone(),
            },
            LibrageError::InvalidSecretKey(msg) => ErrorBody {
                code: "INVALID_SECRET_KEY".into(),
                message: msg.clone(),
            },
            LibrageError::InvalidSshKey(msg) => ErrorBody {
                code: "INVALID_SSH_KEY".into(),
                message: msg.clone(),
            },
            LibrageError::EncryptionFailed(msg) => ErrorBody {
                code: "ENCRYPTION_FAILED".into(),
                message: msg.clone(),
            },
            LibrageError::DecryptionFailed(msg) => ErrorBody {
                code: "DECRYPTION_FAILED".into(),
                message: msg.clone(),
            },
            LibrageError::Io(e) => ErrorBody {
                code: "IO_ERROR".into(),
                message: e.to_string(),
            },
        }
    }
}
