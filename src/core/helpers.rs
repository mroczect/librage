use crate::handler::error::LibrageError;
use age::{Decryptor, Encryptor};
use std::io::{self, BufReader, Read, Write};

pub(crate) fn encrypt_to_writer<W: Write>(
    plaintext: &[u8],
    recipients: &[Box<dyn age::Recipient>],
    writer: W,
) -> Result<W, LibrageError> {
    let encryptor = Encryptor::with_recipients(recipients.iter().map(|r| r.as_ref()))
        .map_err(|e| LibrageError::EncryptionFailed(e.to_string()))?;
    let mut encrypt_writer = encryptor
        .wrap_output(writer)
        .map_err(|e| LibrageError::EncryptionFailed(e.to_string()))?;
    encrypt_writer
        .write_all(plaintext)
        .map_err(|e| LibrageError::EncryptionFailed(e.to_string()))?;
    let writer = encrypt_writer
        .finish()
        .map_err(|e| LibrageError::EncryptionFailed(e.to_string()))?;
    Ok(writer)
}

pub(crate) fn encrypt_stream_to_writer<R: Read, W: Write>(
    mut reader: R,
    writer: W,
    recipients: &[Box<dyn age::Recipient>],
) -> Result<(), LibrageError> {
    let encryptor = Encryptor::with_recipients(recipients.iter().map(|r| r.as_ref()))
        .map_err(|e| LibrageError::EncryptionFailed(e.to_string()))?;
    let mut encrypt_writer = encryptor
        .wrap_output(writer)
        .map_err(|e| LibrageError::EncryptionFailed(e.to_string()))?;
    io::copy(&mut reader, &mut encrypt_writer)?;
    encrypt_writer
        .finish()
        .map_err(|e| LibrageError::EncryptionFailed(e.to_string()))?;
    Ok(())
}

pub(crate) fn decrypt_to_vec<R: Read>(
    reader: R,
    identities: &[Box<dyn age::Identity>],
) -> Result<Vec<u8>, LibrageError> {
    let decryptor = Decryptor::new_buffered(BufReader::new(reader))
        .map_err(|e| LibrageError::DecryptionFailed(e.to_string()))?;
    let mut plaintext = Vec::new();
    let mut plain_reader = decryptor
        .decrypt(identities.iter().map(|i| i.as_ref()))
        .map_err(|e| LibrageError::DecryptionFailed(e.to_string()))?;
    plain_reader
        .read_to_end(&mut plaintext)
        .map_err(|e| LibrageError::DecryptionFailed(e.to_string()))?;
    Ok(plaintext)
}

pub(crate) fn decrypt_stream_to_writer<R: Read, W: Write>(
    reader: R,
    mut writer: W,
    identities: &[Box<dyn age::Identity>],
) -> Result<(), LibrageError> {
    let decryptor = Decryptor::new_buffered(BufReader::new(reader))
        .map_err(|e| LibrageError::DecryptionFailed(e.to_string()))?;
    let mut plain_reader = decryptor
        .decrypt(identities.iter().map(|i| i.as_ref()))
        .map_err(|e| LibrageError::DecryptionFailed(e.to_string()))?;
    io::copy(&mut plain_reader, &mut writer)?;
    Ok(())
}
