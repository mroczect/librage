use crate::core::helpers;
use crate::handler::error::LibrageError;
use crate::handler::types::{EncryptOutput, LibrageResponse};

pub fn encrypt_with_tag(plaintext: &[u8], tag: &str) -> LibrageResponse<EncryptOutput> {
    let recipient = match tag.parse::<age::tag::Recipient>() {
        Ok(r) => Box::new(r) as Box<dyn age::Recipient>,
        Err(e) => {
            return LibrageResponse::err(LibrageError::InvalidPublicKey(e.to_string()).into());
        }
    };
    let mut ciphertext = Vec::new();
    match helpers::encrypt_to_writer(plaintext, &[recipient], &mut ciphertext) {
        Ok(_) => LibrageResponse::ok(EncryptOutput::new(ciphertext, false)),
        Err(e) => LibrageResponse::err(e.into()),
    }
}
