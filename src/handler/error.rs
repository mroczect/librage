use super::types::ErrorBody;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum LibrageError {
    #[error("Key generation failed: {0}")]
    KeyGenFailed(String),

    #[error("JSON serialization failed: {0}")]
    SerializationFailed(String),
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
        }
    }
}
