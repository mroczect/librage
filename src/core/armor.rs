use crate::core::helpers;
use crate::handler::error::LibrageError;
use age::{
    armor::{ArmoredReader, ArmoredWriter, Format},
    scrypt,
    secrecy::SecretString,
    ssh, x25519,
};

// --- X25519 ---

pub fn encrypt_and_armor(plaintext: &[u8], public_key: &str) -> Result<String, LibrageError> {
    let recipient: x25519::Recipient = public_key
        .parse()
        .map_err(|e: &'static str| LibrageError::InvalidPublicKey(e.to_string()))?;
    encrypt_armored_impl(plaintext, &[Box::new(recipient)])
}

pub fn decrypt_armored(armored: &str, secret_key: &str) -> Result<Vec<u8>, LibrageError> {
    let identity: x25519::Identity = secret_key
        .parse()
        .map_err(|e: &'static str| LibrageError::InvalidSecretKey(e.to_string()))?;
    decrypt_armored_impl(armored, &[Box::new(identity)])
}

pub fn encrypt_with_passphrase_and_armor(
    plaintext: &[u8],
    passphrase: &str,
) -> Result<String, LibrageError> {
    let recipient = scrypt::Recipient::new(passphrase.into());
    encrypt_armored_impl(plaintext, &[Box::new(recipient)])
}

pub fn decrypt_armored_with_passphrase(
    armored: &str,
    passphrase: &str,
) -> Result<Vec<u8>, LibrageError> {
    let identity = scrypt::Identity::new(passphrase.into());
    decrypt_armored_impl(armored, &[Box::new(identity)])
}

pub fn encrypt_with_ssh_and_armor(
    plaintext: &[u8],
    ssh_public_key: &str,
) -> Result<String, LibrageError> {
    let recipient: ssh::Recipient =
        ssh_public_key
            .parse()
            .map_err(|e: ssh::ParseRecipientKeyError| {
                LibrageError::InvalidSshKey(format!("{:?}", e))
            })?;
    encrypt_armored_impl(plaintext, &[Box::new(recipient)])
}

pub fn decrypt_armored_with_ssh(
    armored: &str,
    ssh_private_key: &str,
    passphrase: Option<&str>,
) -> Result<Vec<u8>, LibrageError> {
    let identity = parse_ssh_identity(ssh_private_key, passphrase)?;
    decrypt_armored_impl(armored, &[identity])
}

fn encrypt_armored_impl(
    plaintext: &[u8],
    recipients: &[Box<dyn age::Recipient>],
) -> Result<String, LibrageError> {
    let mut ciphertext = Vec::new();
    let armored_writer = ArmoredWriter::wrap_output(&mut ciphertext, Format::AsciiArmor)
        .map_err(|e| LibrageError::EncryptionFailed(e.to_string()))?;
    let armored_writer = helpers::encrypt_to_writer(plaintext, recipients, armored_writer)?;
    let _ = armored_writer
        .finish()
        .map_err(|e| LibrageError::EncryptionFailed(e.to_string()))?;
    String::from_utf8(ciphertext).map_err(|e| LibrageError::EncryptionFailed(e.to_string()))
}

fn decrypt_armored_impl(
    armored: &str,
    identities: &[Box<dyn age::Identity>],
) -> Result<Vec<u8>, LibrageError> {
    let reader = ArmoredReader::new(armored.as_bytes());
    helpers::decrypt_to_vec(reader, identities)
}

fn parse_ssh_identity(
    key_data: &str,
    passphrase: Option<&str>,
) -> Result<Box<dyn age::Identity>, LibrageError> {
    use std::io::BufReader;

    let reader = BufReader::new(key_data.as_bytes());
    let ssh_identity = ssh::Identity::from_buffer(reader, None)
        .map_err(|e| LibrageError::InvalidSshKey(e.to_string()))?;

    match passphrase {
        Some(pass) => match ssh_identity {
            ssh::Identity::Encrypted(enc) => {
                let pass_secret = SecretString::new(pass.to_owned().into());
                let unenc = enc
                    .decrypt(pass_secret)
                    .map_err(|e| LibrageError::InvalidSshKey(e.to_string()))?;
                Ok(Box::new(ssh::Identity::Unencrypted(unenc)) as Box<dyn age::Identity>)
            }
            _ => Ok(Box::new(ssh_identity) as Box<dyn age::Identity>),
        },
        None => Ok(Box::new(ssh_identity) as Box<dyn age::Identity>),
    }
}
