use crate::handler::error::LibrageError;
use age::{Decryptor, x25519};
use std::io::{self, BufReader, Read, Write};
use std::iter;

pub fn decrypt(ciphertext: &[u8], secret_key: &str) -> Result<Vec<u8>, LibrageError> {
    let identity: x25519::Identity = secret_key
        .parse()
        .map_err(|e: &'static str| LibrageError::InvalidSecretKey(e.to_string()))?;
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

pub fn decrypt_stream<R: Read, W: Write>(
    reader: R,
    mut writer: W,
    secret_key: &str,
) -> Result<(), LibrageError> {
    let buf_reader = BufReader::new(reader);
    let identity: x25519::Identity = secret_key
        .parse()
        .map_err(|e: &'static str| LibrageError::InvalidSecretKey(e.to_string()))?;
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
    use crate::core::encrypt::{encrypt, encrypt_stream};
    use crate::core::keygen::generate_keypair;
    use std::io::Cursor;

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let keypair = generate_keypair().unwrap();
        let plaintext = b"super secret data";
        let ciphertext = encrypt(plaintext, &keypair.public_key).unwrap();
        let decrypted = decrypt(&ciphertext, &keypair.secret_key).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_decrypt_with_wrong_key() {
        let keypair = generate_keypair().unwrap();
        let other = generate_keypair().unwrap();
        let ciphertext = encrypt(b"test", &keypair.public_key).unwrap();
        let result = decrypt(&ciphertext, &other.secret_key);
        assert!(result.is_err());
    }

    #[test]
    fn test_stream_roundtrip() {
        let keypair = generate_keypair().unwrap();
        let plaintext = b"streaming end-to-end";
        let mut ciphertext_buf = Vec::new();
        encrypt_stream(
            Cursor::new(plaintext),
            &mut ciphertext_buf,
            &keypair.public_key,
        )
        .unwrap();

        let mut decrypted_buf = Vec::new();
        decrypt_stream(
            Cursor::new(ciphertext_buf),
            &mut decrypted_buf,
            &keypair.secret_key,
        )
        .unwrap();
        assert_eq!(decrypted_buf, plaintext);
    }
}
