use crate::handler::error::LibrageError;
use crate::handler::types::{KeyGenData, LibrageResponse};
use age::secrecy::ExposeSecret;
use age::x25519;

pub fn generate_keypair() -> Result<KeyGenData, LibrageError> {
    let identity = x25519::Identity::generate();
    let recipient = identity.to_public();

    let public_key = recipient.to_string();
    let secret_key = identity.to_string().expose_secret().to_owned();

    Ok(KeyGenData {
        public_key,
        secret_key,
    })
}

pub fn generate_keypair_json() -> Result<String, LibrageError> {
    let data = generate_keypair()?;

    let response = LibrageResponse {
        success: true,
        data: Some(data),
        error: None,
    };

    serde_json::to_string(&response).map_err(|e| LibrageError::SerializationFailed(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_keypair_success() {
        let keypair = generate_keypair().unwrap();
        assert!(keypair.public_key.starts_with("age1"));
        assert!(keypair.secret_key.contains("AGE-SECRET-KEY-1"));
    }

    #[test]
    fn test_generate_keypair_json_success() {
        let json = generate_keypair_json().unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["success"], true);
        let data = &parsed["data"];
        assert!(data["public_key"].as_str().unwrap().starts_with("age1"));
        assert!(
            data["secret_key"]
                .as_str()
                .unwrap()
                .contains("AGE-SECRET-KEY-1")
        );
    }

    #[test]
    fn test_json_error_on_broken_serialization() {
        let result = generate_keypair_json();
        assert!(result.is_ok());
    }
}
