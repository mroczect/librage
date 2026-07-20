use crate::core::helpers;
use crate::handler::error::LibrageError;
use age::x25519;
use std::io::{Read, Write};

pub fn decrypt(ciphertext: &[u8], secret_key: &str) -> Result<Vec<u8>, LibrageError> {
    let identity = parse_x25519_identity(secret_key)?;
    helpers::decrypt_to_vec(ciphertext, &[identity])
}

pub fn decrypt_with_armor(
    ciphertext: &[u8],
    secret_key: &str,
    armor: bool,
) -> Result<Vec<u8>, LibrageError> {
    if armor {
        let armored = std::str::from_utf8(ciphertext)
            .map_err(|e| LibrageError::DecryptionFailed(e.to_string()))?;
        super::armor::decrypt_armored(armored, secret_key)
    } else {
        decrypt(ciphertext, secret_key)
    }
}

pub fn decrypt_with_identities(
    ciphertext: &[u8],
    identities: &[Box<dyn age::Identity>],
) -> Result<Vec<u8>, LibrageError> {
    helpers::decrypt_to_vec(ciphertext, identities)
}

pub fn decrypt_with_identities_and_armor(
    ciphertext: &[u8],
    identities: &[Box<dyn age::Identity>],
    armor: bool,
) -> Result<Vec<u8>, LibrageError> {
    if armor {
        let armored = std::str::from_utf8(ciphertext)
            .map_err(|e| LibrageError::DecryptionFailed(e.to_string()))?;
        let reader = age::armor::ArmoredReader::new(armored.as_bytes());
        helpers::decrypt_to_vec(reader, identities)
    } else {
        helpers::decrypt_to_vec(ciphertext, identities)
    }
}

pub fn decrypt_stream<R: Read, W: Write>(
    reader: R,
    writer: W,
    secret_key: &str,
) -> Result<(), LibrageError> {
    let identity = parse_x25519_identity(secret_key)?;
    helpers::decrypt_stream_to_writer(reader, writer, &[identity])
}

fn parse_x25519_identity(key: &str) -> Result<Box<dyn age::Identity>, LibrageError> {
    key.parse::<x25519::Identity>()
        .map(|id| Box::new(id) as Box<dyn age::Identity>)
        .map_err(|e: &'static str| LibrageError::InvalidSecretKey(e.to_string()))
}
