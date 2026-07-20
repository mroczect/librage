use crate::core::helpers;
use crate::handler::error::LibrageError;
use age::x25519;
use std::io::{Read, Write};

pub fn encrypt(plaintext: &[u8], public_key: &str) -> Result<Vec<u8>, LibrageError> {
    let recipient = parse_x25519_recipient(public_key)?;
    let mut ciphertext = Vec::new();
    helpers::encrypt_to_writer(plaintext, &[recipient], &mut ciphertext)?;
    Ok(ciphertext)
}

pub fn encrypt_multiple(plaintext: &[u8], public_keys: &[&str]) -> Result<Vec<u8>, LibrageError> {
    let recipients = parse_x25519_recipients(public_keys)?;
    let mut ciphertext = Vec::new();
    helpers::encrypt_to_writer(plaintext, &recipients, &mut ciphertext)?;
    Ok(ciphertext)
}

pub fn encrypt_stream<R: Read, W: Write>(
    reader: R,
    writer: W,
    public_key: &str,
) -> Result<(), LibrageError> {
    let recipient = parse_x25519_recipient(public_key)?;
    helpers::encrypt_stream_to_writer(reader, writer, &[recipient])
}

pub fn encrypt_multiple_stream<R: Read, W: Write>(
    reader: R,
    writer: W,
    public_keys: &[&str],
) -> Result<(), LibrageError> {
    let recipients = parse_x25519_recipients(public_keys)?;
    helpers::encrypt_stream_to_writer(reader, writer, &recipients)
}

fn parse_x25519_recipient(key: &str) -> Result<Box<dyn age::Recipient>, LibrageError> {
    key.parse::<x25519::Recipient>()
        .map(|r| Box::new(r) as Box<dyn age::Recipient>)
        .map_err(|e: &'static str| LibrageError::InvalidPublicKey(e.to_string()))
}

fn parse_x25519_recipients(keys: &[&str]) -> Result<Vec<Box<dyn age::Recipient>>, LibrageError> {
    keys.iter().map(|&k| parse_x25519_recipient(k)).collect()
}
