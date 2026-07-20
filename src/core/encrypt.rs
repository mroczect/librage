use crate::handler::error::LibrageError;
use age::{Encryptor, x25519};
use std::io::{self, Read, Write};
use std::iter;

pub fn encrypt(plaintext: &[u8], public_key: &str) -> Result<Vec<u8>, LibrageError> {
    let recipient: x25519::Recipient = public_key
        .parse()
        .map_err(|e: &'static str| LibrageError::InvalidPublicKey(e.to_string()))?;
    let encryptor = Encryptor::with_recipients(iter::once(&recipient as _))
        .map_err(|e| LibrageError::EncryptionFailed(e.to_string()))?;
    let mut ciphertext = Vec::with_capacity(plaintext.len());
    let mut writer = encryptor
        .wrap_output(&mut ciphertext)
        .map_err(|e| LibrageError::EncryptionFailed(e.to_string()))?;
    writer
        .write_all(plaintext)
        .map_err(|e| LibrageError::EncryptionFailed(e.to_string()))?;
    writer
        .finish()
        .map_err(|e| LibrageError::EncryptionFailed(e.to_string()))?;
    Ok(ciphertext)
}

pub fn encrypt_stream<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    public_key: &str,
) -> Result<(), LibrageError> {
    let recipient: x25519::Recipient = public_key
        .parse()
        .map_err(|e: &'static str| LibrageError::InvalidPublicKey(e.to_string()))?;
    let encryptor = Encryptor::with_recipients(iter::once(&recipient as _))
        .map_err(|e| LibrageError::EncryptionFailed(e.to_string()))?;
    let mut encrypt_writer = encryptor
        .wrap_output(&mut writer)
        .map_err(|e| LibrageError::EncryptionFailed(e.to_string()))?;
    io::copy(&mut reader, &mut encrypt_writer)?;
    encrypt_writer
        .finish()
        .map_err(|e| LibrageError::EncryptionFailed(e.to_string()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::keygen::generate_keypair;
    use std::io::Cursor;

    #[test]
    fn test_encrypt_output_not_equal_plaintext() {
        let keypair = generate_keypair().unwrap();
        let plaintext = b"secret message";
        let ciphertext = encrypt(plaintext, &keypair.public_key).unwrap();
        assert_ne!(ciphertext, plaintext);
    }

    #[test]
    fn test_encrypt_stream_basic() {
        let keypair = generate_keypair().unwrap();
        let plaintext = b"streaming test";
        let mut output = Vec::new();
        encrypt_stream(Cursor::new(plaintext), &mut output, &keypair.public_key).unwrap();
        assert!(!output.is_empty());
    }
}
