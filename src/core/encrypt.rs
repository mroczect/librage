use crate::core::{helpers, parsers};
use crate::handler::error::LibrageError;
use crate::handler::types::{EncryptOutput, LibrageResponse};
use age::armor::{ArmoredWriter, Format};

pub fn encrypt(plaintext: &[u8], public_key: &str) -> LibrageResponse<EncryptOutput> {
    encrypt_with_options(plaintext, public_key, false)
}

pub fn encrypt_armored(plaintext: &[u8], public_key: &str) -> LibrageResponse<EncryptOutput> {
    encrypt_with_options(plaintext, public_key, true)
}

fn encrypt_with_options(
    plaintext: &[u8],
    public_key: &str,
    armored: bool,
) -> LibrageResponse<EncryptOutput> {
    let recipient = match parsers::parse_x25519_recipient(public_key) {
        Ok(r) => r,
        Err(e) => return LibrageResponse::err(e.into()),
    };

    let mut ciphertext = Vec::new();
    let result = if armored {
        let armored_writer = match ArmoredWriter::wrap_output(&mut ciphertext, Format::AsciiArmor) {
            Ok(w) => w,
            Err(e) => {
                return LibrageResponse::err(LibrageError::EncryptionFailed(e.to_string()).into());
            }
        };
        match helpers::encrypt_to_writer(plaintext, &[recipient], armored_writer) {
            Ok(w) => {
                if let Err(e) = w.finish() {
                    return LibrageResponse::err(
                        LibrageError::EncryptionFailed(e.to_string()).into(),
                    );
                }
                Ok(EncryptOutput::new(ciphertext, true))
            }
            Err(e) => Err(e),
        }
    } else {
        match helpers::encrypt_to_writer(plaintext, &[recipient], &mut ciphertext) {
            Ok(_) => Ok(EncryptOutput::new(ciphertext, false)),
            Err(e) => Err(e),
        }
    };

    match result {
        Ok(output) => LibrageResponse::ok(output),
        Err(e) => LibrageResponse::err(e.into()),
    }
}

pub fn encrypt_multiple(plaintext: &[u8], public_keys: &[&str]) -> LibrageResponse<EncryptOutput> {
    let recipients = match parsers::parse_x25519_recipients(public_keys) {
        Ok(r) => r,
        Err(e) => return LibrageResponse::err(e.into()),
    };

    let mut ciphertext = Vec::new();
    match helpers::encrypt_to_writer(plaintext, &recipients, &mut ciphertext) {
        Ok(_) => LibrageResponse::ok(EncryptOutput::new(ciphertext, false)),
        Err(e) => LibrageResponse::err(e.into()),
    }
}
