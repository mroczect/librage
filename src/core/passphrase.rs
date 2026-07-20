use crate::handler::error::LibrageError;
use age::{Decryptor, Encryptor, scrypt};
use std::io::{self, Read, Write};
use std::iter;

pub fn encrypt_with_passphrase(
    plaintext: &[u8],
    passphrase: &str,
) -> Result<Vec<u8>, LibrageError> {
    let recipient = scrypt::Recipient::new(passphrase.into());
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

pub fn decrypt_with_passphrase(
    ciphertext: &[u8],
    passphrase: &str,
) -> Result<Vec<u8>, LibrageError> {
    let identity = scrypt::Identity::new(passphrase.into());
    let decryptor = Decryptor::new_buffered(ciphertext)
        .map_err(|e| LibrageError::DecryptionFailed(e.to_string()))?;
    let mut plaintext = Vec::new();
    let mut reader = decryptor
        .decrypt(iter::once(&identity as _))
        .map_err(|e| LibrageError::DecryptionFailed(e.to_string()))?;
    reader
        .read_to_end(&mut plaintext)
        .map_err(|e| LibrageError::DecryptionFailed(e.to_string()))?;
    Ok(plaintext)
}

pub fn encrypt_with_passphrase_stream<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    passphrase: &str,
) -> Result<(), LibrageError> {
    let recipient = scrypt::Recipient::new(passphrase.into());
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

pub fn decrypt_with_passphrase_stream<R: Read, W: Write>(
    reader: R,
    mut writer: W,
    passphrase: &str,
) -> Result<(), LibrageError> {
    let buf_reader = std::io::BufReader::new(reader);
    let identity = scrypt::Identity::new(passphrase.into());
    let decryptor = Decryptor::new_buffered(buf_reader)
        .map_err(|e| LibrageError::DecryptionFailed(e.to_string()))?;
    let mut plain_reader = decryptor
        .decrypt(iter::once(&identity as _))
        .map_err(|e| LibrageError::DecryptionFailed(e.to_string()))?;
    io::copy(&mut plain_reader, &mut writer)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_passphrase_encrypt_decrypt_roundtrip() {
        let plaintext = b"secret with passphrase";
        let pass = "my password";
        let ciphertext = encrypt_with_passphrase(plaintext, pass).unwrap();
        let decrypted = decrypt_with_passphrase(&ciphertext, pass).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_wrong_passphrase_fails() {
        let plaintext = b"secret";
        let ciphertext = encrypt_with_passphrase(plaintext, "correct").unwrap();
        let result = decrypt_with_passphrase(&ciphertext, "wrong");
        assert!(result.is_err());
    }

    #[test]
    fn test_passphrase_stream_roundtrip() {
        let plaintext = b"streaming with passphrase";
        let pass = "stream";
        let mut ciphertext = Vec::new();
        encrypt_with_passphrase_stream(Cursor::new(plaintext), &mut ciphertext, pass).unwrap();
        let mut decrypted = Vec::new();
        decrypt_with_passphrase_stream(Cursor::new(ciphertext), &mut decrypted, pass).unwrap();
        assert_eq!(decrypted, plaintext);
    }
}
