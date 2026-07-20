use crate::core::helpers;
use crate::handler::error::LibrageError;
use age::scrypt;
use std::io::{Read, Write};

pub fn encrypt_with_passphrase(
    plaintext: &[u8],
    passphrase: &str,
) -> Result<Vec<u8>, LibrageError> {
    let recipient = scrypt_recipient(passphrase);
    let mut ciphertext = Vec::new();
    helpers::encrypt_to_writer(plaintext, &[recipient], &mut ciphertext)?;
    Ok(ciphertext)
}

pub fn encrypt_with_passphrases(
    plaintext: &[u8],
    passphrases: &[&str],
) -> Result<Vec<u8>, LibrageError> {
    let recipients: Vec<Box<dyn age::Recipient>> =
        passphrases.iter().map(|&p| scrypt_recipient(p)).collect();
    let mut ciphertext = Vec::new();
    helpers::encrypt_to_writer(plaintext, &recipients, &mut ciphertext)?;
    Ok(ciphertext)
}

pub fn decrypt_with_passphrase(
    ciphertext: &[u8],
    passphrase: &str,
) -> Result<Vec<u8>, LibrageError> {
    let identity = scrypt_identity(passphrase);
    helpers::decrypt_to_vec(ciphertext, &[identity])
}

pub fn encrypt_with_passphrase_stream<R: Read, W: Write>(
    reader: R,
    writer: W,
    passphrase: &str,
) -> Result<(), LibrageError> {
    let recipient = scrypt_recipient(passphrase);
    helpers::encrypt_stream_to_writer(reader, writer, &[recipient])
}

pub fn decrypt_with_passphrase_stream<R: Read, W: Write>(
    reader: R,
    writer: W,
    passphrase: &str,
) -> Result<(), LibrageError> {
    let identity = scrypt_identity(passphrase);
    helpers::decrypt_stream_to_writer(reader, writer, &[identity])
}

fn scrypt_recipient(passphrase: &str) -> Box<dyn age::Recipient> {
    Box::new(scrypt::Recipient::new(passphrase.into()))
}

fn scrypt_identity(passphrase: &str) -> Box<dyn age::Identity> {
    Box::new(scrypt::Identity::new(passphrase.into()))
}
