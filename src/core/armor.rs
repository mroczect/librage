use crate::handler::error::LibrageError;
use age::{
    Decryptor, Encryptor,
    armor::{ArmoredReader, ArmoredWriter, Format},
    scrypt, x25519,
};
use std::io::{Read, Write};
use std::iter;

// ---------------------------------------------------------------------------
pub fn encrypt_and_armor(plaintext: &[u8], public_key: &str) -> Result<String, LibrageError> {
    let recipient: x25519::Recipient = public_key
        .parse()
        .map_err(|e: &'static str| LibrageError::InvalidPublicKey(e.to_string()))?;
    let encryptor = Encryptor::with_recipients(iter::once(&recipient as _))
        .map_err(|e| LibrageError::EncryptionFailed(e.to_string()))?;

    let mut ciphertext = Vec::with_capacity(plaintext.len());
    let mut writer = encryptor
        .wrap_output(
            ArmoredWriter::wrap_output(&mut ciphertext, Format::AsciiArmor)
                .map_err(|e| LibrageError::EncryptionFailed(e.to_string()))?,
        )
        .map_err(|e| LibrageError::EncryptionFailed(e.to_string()))?;
    writer
        .write_all(plaintext)
        .map_err(|e| LibrageError::EncryptionFailed(e.to_string()))?;
    writer
        .finish()
        .and_then(|armor| armor.finish())
        .map_err(|e| LibrageError::EncryptionFailed(e.to_string()))?;

    String::from_utf8(ciphertext).map_err(|e| LibrageError::EncryptionFailed(e.to_string()))
}

pub fn decrypt_armored(armored: &str, secret_key: &str) -> Result<Vec<u8>, LibrageError> {
    let identity: x25519::Identity = secret_key
        .parse()
        .map_err(|e: &'static str| LibrageError::InvalidSecretKey(e.to_string()))?;
    let decryptor = Decryptor::new_buffered(ArmoredReader::new(armored.as_bytes()))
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

pub fn encrypt_with_passphrase_and_armor(
    plaintext: &[u8],
    passphrase: &str,
) -> Result<String, LibrageError> {
    let recipient = scrypt::Recipient::new(passphrase.into());
    let encryptor = Encryptor::with_recipients(iter::once(&recipient as _))
        .map_err(|e| LibrageError::EncryptionFailed(e.to_string()))?;

    let mut ciphertext = Vec::with_capacity(plaintext.len());
    let mut writer = encryptor
        .wrap_output(
            ArmoredWriter::wrap_output(&mut ciphertext, Format::AsciiArmor)
                .map_err(|e| LibrageError::EncryptionFailed(e.to_string()))?,
        )
        .map_err(|e| LibrageError::EncryptionFailed(e.to_string()))?;
    writer
        .write_all(plaintext)
        .map_err(|e| LibrageError::EncryptionFailed(e.to_string()))?;
    writer
        .finish()
        .and_then(|armor| armor.finish())
        .map_err(|e| LibrageError::EncryptionFailed(e.to_string()))?;

    String::from_utf8(ciphertext).map_err(|e| LibrageError::EncryptionFailed(e.to_string()))
}

pub fn decrypt_armored_with_passphrase(
    armored: &str,
    passphrase: &str,
) -> Result<Vec<u8>, LibrageError> {
    let identity = scrypt::Identity::new(passphrase.into());
    let decryptor = Decryptor::new_buffered(ArmoredReader::new(armored.as_bytes()))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::keygen::generate_keypair;

    #[test]
    fn test_armor_roundtrip_public_key() {
        let keypair = generate_keypair().unwrap();
        let plaintext = b"armored test";
        let armored = encrypt_and_armor(plaintext, &keypair.public_key).unwrap();
        assert!(armored.starts_with("-----BEGIN AGE ENCRYPTED FILE-----"));
        let decrypted = decrypt_armored(&armored, &keypair.secret_key).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_armor_roundtrip_passphrase() {
        let plaintext = b"secret armored";
        let pass = "strong pass";
        let armored = encrypt_with_passphrase_and_armor(plaintext, pass).unwrap();
        assert!(armored.starts_with("-----BEGIN AGE ENCRYPTED FILE-----"));
        let decrypted = decrypt_armored_with_passphrase(&armored, pass).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_wrong_key_on_armored_fails() {
        let keypair = generate_keypair().unwrap();
        let other = generate_keypair().unwrap();
        let plaintext = b"fail test";
        let armored = encrypt_and_armor(plaintext, &keypair.public_key).unwrap();
        let result = decrypt_armored(&armored, &other.secret_key);
        assert!(result.is_err());
    }

    #[test]
    fn test_wrong_passphrase_on_armored_fails() {
        let plaintext = b"fail test";
        let armored = encrypt_with_passphrase_and_armor(plaintext, "correct").unwrap();
        let result = decrypt_armored_with_passphrase(&armored, "wrong");
        assert!(result.is_err());
    }
}
