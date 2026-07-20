use crate::core::helpers;
use crate::handler::error::LibrageError;
use age::{scrypt, secrecy::SecretString};
use std::io::{Read, Write};

// --- API dasar (pakai &str) ---

pub fn encrypt_with_passphrase(
    plaintext: &[u8],
    passphrase: &str,
) -> Result<Vec<u8>, LibrageError> {
    let recipient = scrypt::Recipient::new(passphrase.into());
    let mut ciphertext = Vec::new();
    helpers::encrypt_to_writer(plaintext, &[Box::new(recipient)], &mut ciphertext)?;
    Ok(ciphertext)
}

pub fn decrypt_with_passphrase(
    ciphertext: &[u8],
    passphrase: &str,
) -> Result<Vec<u8>, LibrageError> {
    let identity = scrypt::Identity::new(passphrase.into());
    helpers::decrypt_to_vec(ciphertext, &[Box::new(identity)])
}

pub fn encrypt_with_passphrase_stream<R: Read, W: Write>(
    reader: R,
    writer: W,
    passphrase: &str,
) -> Result<(), LibrageError> {
    let recipient = scrypt::Recipient::new(passphrase.into());
    helpers::encrypt_stream_to_writer(reader, writer, &[Box::new(recipient)])
}

pub fn decrypt_with_passphrase_stream<R: Read, W: Write>(
    reader: R,
    writer: W,
    passphrase: &str,
) -> Result<(), LibrageError> {
    let identity = scrypt::Identity::new(passphrase.into());
    helpers::decrypt_stream_to_writer(reader, writer, &[Box::new(identity)])
}

pub fn encrypt_with_passphrase_and_armor(
    plaintext: &[u8],
    passphrase: &str,
    armor: bool,
) -> Result<Vec<u8>, LibrageError> {
    if armor {
        super::armor::encrypt_with_passphrase_and_armor(plaintext, passphrase)
            .map(|s| s.into_bytes())
    } else {
        encrypt_with_passphrase(plaintext, passphrase)
    }
}

pub fn decrypt_with_passphrase_and_armor(
    ciphertext: &[u8],
    passphrase: &str,
    armor: bool,
) -> Result<Vec<u8>, LibrageError> {
    if armor {
        let armored = std::str::from_utf8(ciphertext)
            .map_err(|e| LibrageError::DecryptionFailed(e.to_string()))?;
        super::armor::decrypt_armored_with_passphrase(armored, passphrase)
    } else {
        decrypt_with_passphrase(ciphertext, passphrase)
    }
}

pub fn encrypt_with_passphrase_secret(
    plaintext: &[u8],
    passphrase: SecretString,
) -> Result<Vec<u8>, LibrageError> {
    let recipient = scrypt::Recipient::new(passphrase);
    let mut ciphertext = Vec::new();
    helpers::encrypt_to_writer(plaintext, &[Box::new(recipient)], &mut ciphertext)?;
    Ok(ciphertext)
}

pub fn decrypt_with_passphrase_secret(
    ciphertext: &[u8],
    passphrase: SecretString,
) -> Result<Vec<u8>, LibrageError> {
    let identity = scrypt::Identity::new(passphrase);
    helpers::decrypt_to_vec(ciphertext, &[Box::new(identity)])
}
