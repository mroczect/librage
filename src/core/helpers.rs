use crate::handler::error::LibrageError;
use age::{Decryptor, Encryptor};
use std::io::{Read, Write};

pub(crate) fn encrypt_to_writer<W: Write>(
    plaintext: &[u8],
    recipients: &[Box<dyn age::Recipient>],
    mut writer: W,
) -> Result<W, LibrageError> {
    let encryptor = Encryptor::with_recipients(recipients.iter().map(|r| r.as_ref()))
        .map_err(LibrageError::from)?;
    let mut encrypt_writer = encryptor
        .wrap_output(&mut writer)
        .map_err(LibrageError::from)?;
    encrypt_writer.write_all(plaintext)?;
    encrypt_writer.finish().map_err(LibrageError::from)?;
    Ok(writer)
}

pub(crate) fn decrypt_to_vec<R: Read>(
    reader: R,
    identities: &[Box<dyn age::Identity>],
) -> Result<Vec<u8>, LibrageError> {
    use std::io::BufReader;
    let decryptor = Decryptor::new_buffered(BufReader::new(reader)).map_err(LibrageError::from)?;
    let mut plaintext = Vec::new();
    let mut plain_reader = decryptor
        .decrypt(identities.iter().map(|i| i.as_ref()))
        .map_err(LibrageError::from)?;
    plain_reader.read_to_end(&mut plaintext)?;
    Ok(plaintext)
}
