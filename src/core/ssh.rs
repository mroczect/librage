use crate::core::helpers;
use crate::handler::error::LibrageError;
use age::{
    secrecy::SecretString,
    ssh::{self, Identity as SshIdentity, ParseRecipientKeyError},
};
use std::io::{BufReader, Read, Write};

pub fn encrypt_with_ssh(plaintext: &[u8], ssh_public_key: &str) -> Result<Vec<u8>, LibrageError> {
    let recipient = parse_ssh_recipient(ssh_public_key)?;
    let mut ciphertext = Vec::new();
    helpers::encrypt_to_writer(plaintext, &[recipient], &mut ciphertext)?;
    Ok(ciphertext)
}

pub fn encrypt_with_ssh_keys(
    plaintext: &[u8],
    ssh_public_keys: &[&str],
) -> Result<Vec<u8>, LibrageError> {
    let recipients = parse_ssh_recipients(ssh_public_keys)?;
    let mut ciphertext = Vec::new();
    helpers::encrypt_to_writer(plaintext, &recipients, &mut ciphertext)?;
    Ok(ciphertext)
}

pub fn decrypt_with_ssh(
    ciphertext: &[u8],
    ssh_private_key: &str,
    passphrase: Option<&str>,
) -> Result<Vec<u8>, LibrageError> {
    let identity = parse_ssh_identity(ssh_private_key, passphrase)?;
    helpers::decrypt_to_vec(ciphertext, &[identity])
}

pub fn encrypt_with_ssh_and_armor_option(
    plaintext: &[u8],
    ssh_public_key: &str,
    armor: bool,
) -> Result<Vec<u8>, LibrageError> {
    if armor {
        super::armor::encrypt_with_ssh_and_armor(plaintext, ssh_public_key).map(|s| s.into_bytes())
    } else {
        encrypt_with_ssh(plaintext, ssh_public_key)
    }
}

pub fn decrypt_with_ssh_and_armor_option(
    ciphertext: &[u8],
    ssh_private_key: &str,
    passphrase: Option<&str>,
    armor: bool,
) -> Result<Vec<u8>, LibrageError> {
    if armor {
        let armored = std::str::from_utf8(ciphertext)
            .map_err(|e| LibrageError::DecryptionFailed(e.to_string()))?;
        super::armor::decrypt_armored_with_ssh(armored, ssh_private_key, passphrase)
    } else {
        decrypt_with_ssh(ciphertext, ssh_private_key, passphrase)
    }
}

pub fn encrypt_with_ssh_stream<R: Read, W: Write>(
    reader: R,
    writer: W,
    ssh_public_key: &str,
) -> Result<(), LibrageError> {
    let recipient = parse_ssh_recipient(ssh_public_key)?;
    helpers::encrypt_stream_to_writer(reader, writer, &[recipient])
}

pub fn decrypt_with_ssh_stream<R: Read, W: Write>(
    reader: R,
    writer: W,
    ssh_private_key: &str,
    passphrase: Option<&str>,
) -> Result<(), LibrageError> {
    let identity = parse_ssh_identity(ssh_private_key, passphrase)?;
    helpers::decrypt_stream_to_writer(reader, writer, &[identity])
}

fn parse_ssh_recipient(key: &str) -> Result<Box<dyn age::Recipient>, LibrageError> {
    key.parse::<ssh::Recipient>()
        .map(|r| Box::new(r) as Box<dyn age::Recipient>)
        .map_err(|e: ParseRecipientKeyError| LibrageError::InvalidSshKey(format!("{:?}", e)))
}

fn parse_ssh_recipients(keys: &[&str]) -> Result<Vec<Box<dyn age::Recipient>>, LibrageError> {
    keys.iter().map(|&k| parse_ssh_recipient(k)).collect()
}

pub(crate) fn parse_ssh_identity(
    key_data: &str,
    passphrase: Option<&str>,
) -> Result<Box<dyn age::Identity>, LibrageError> {
    let reader = BufReader::new(key_data.as_bytes());
    let ssh_identity = SshIdentity::from_buffer(reader, None)
        .map_err(|e| LibrageError::InvalidSshKey(e.to_string()))?;

    match passphrase {
        Some(pass) => match ssh_identity {
            SshIdentity::Encrypted(enc) => {
                let pass_secret = SecretString::new(pass.to_owned().into());
                let unenc = enc
                    .decrypt(pass_secret)
                    .map_err(|e| LibrageError::InvalidSshKey(e.to_string()))?;
                Ok(Box::new(SshIdentity::Unencrypted(unenc)) as Box<dyn age::Identity>)
            }
            _ => Ok(Box::new(ssh_identity) as Box<dyn age::Identity>),
        },
        None => Ok(Box::new(ssh_identity) as Box<dyn age::Identity>),
    }
}
