use crate::core::helpers;
use crate::handler::error::LibrageError;
use age::x25519;
use std::io::{Read, Write};

pub fn decrypt(ciphertext: &[u8], secret_key: &str) -> Result<Vec<u8>, LibrageError> {
    let identity = parse_x25519_identity(secret_key)?;
    helpers::decrypt_to_vec(ciphertext, &[identity])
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
