use crate::core::{helpers, parsers};
use crate::handler::error::LibrageError;
use crate::handler::types::{DecryptOutput, LibrageResponse};
use age::armor::ArmoredReader;

pub fn decrypt(ciphertext: &[u8], secret_key: &str) -> LibrageResponse<DecryptOutput> {
    decrypt_internal(ciphertext, secret_key, false)
}

pub fn decrypt_armored(ciphertext: &[u8], secret_key: &str) -> LibrageResponse<DecryptOutput> {
    decrypt_internal(ciphertext, secret_key, true)
}

fn decrypt_internal(
    ciphertext: &[u8],
    secret_key: &str,
    armored: bool,
) -> LibrageResponse<DecryptOutput> {
    let identity = match parsers::parse_x25519_identity(secret_key) {
        Ok(id) => id,
        Err(e) => return LibrageResponse::err(e.into()),
    };

    let result = if armored {
        let armored_str = match std::str::from_utf8(ciphertext) {
            Ok(s) => s,
            Err(e) => {
                return LibrageResponse::err(LibrageError::DecryptionFailed(e.to_string()).into());
            }
        };
        let reader = ArmoredReader::new(armored_str.as_bytes());
        helpers::decrypt_to_vec(reader, &[identity])
    } else {
        helpers::decrypt_to_vec(ciphertext, &[identity])
    };

    match result {
        Ok(plaintext) => LibrageResponse::ok(DecryptOutput::new(plaintext)),
        Err(e) => LibrageResponse::err(e.into()),
    }
}

pub fn decrypt_with_identities(
    ciphertext: &[u8],
    identities: &[Box<dyn age::Identity>],
) -> LibrageResponse<DecryptOutput> {
    match helpers::decrypt_to_vec(ciphertext, identities) {
        Ok(plaintext) => LibrageResponse::ok(DecryptOutput::new(plaintext)),
        Err(e) => LibrageResponse::err(e.into()),
    }
}
