use crate::handler::error::LibrageError;
use age::{Decryptor, Encryptor};
use std::io::Write;
use std::io::{BufReader, Read};

pub(crate) fn encrypt_to_writer<W: std::io::Write>(
    plaintext: &[u8],
    recipients: &[Box<dyn age::Recipient>],
    writer: W,
) -> Result<W, LibrageError> {
    let encryptor = Encryptor::with_recipients(recipients.iter().map(|r| r.as_ref()))
        .map_err(|e| LibrageError::EncryptionFailed(e.to_string()))?;
    let mut encrypt_writer = encryptor
        .wrap_output(writer)
        .map_err(|e| LibrageError::EncryptionFailed(e.to_string()))?;
    encrypt_writer.write_all(plaintext)?;
    let writer = encrypt_writer
        .finish()
        .map_err(|e| LibrageError::EncryptionFailed(e.to_string()))?;
    Ok(writer)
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
    plain_reader.read_to_end(&mut plaintext)?;
    Ok(plaintext)
}
