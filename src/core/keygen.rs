use crate::handler::error::LibrageError;
use crate::handler::types::{KeyGenData, LibrageResponse};
use age::secrecy::ExposeSecret;
use age::x25519;
use zeroize::Zeroizing;

pub fn generate_keypair() -> Result<KeyGenData, LibrageError> {
    let identity = x25519::Identity::generate();
    let recipient = identity.to_public();
    let secret = identity.to_string().expose_secret().to_owned();
    Ok(KeyGenData {
        public_key: recipient.to_string(),
        secret_key: Zeroizing::new(secret),
    })
}

pub fn generate_keypair_json() -> Result<String, LibrageError> {
    let data = generate_keypair()?;
    let response: LibrageResponse<KeyGenData> = Ok(data).into();
    serde_json::to_string(&response).map_err(|e| LibrageError::SerializationFailed(e.to_string()))
}

pub fn ssh_to_age_key(
    ssh_private_key: &str,
    passphrase: Option<&str>,
) -> Result<KeyGenData, LibrageError> {
    let _identity = crate::core::ssh::parse_ssh_identity(ssh_private_key, passphrase)?;
    Err(LibrageError::KeyGenFailed(
        "Konversi SSH ke age belum diimplementasikan. Gunakan tool `ssh-to-age` untuk konversi."
            .into(),
    ))
}
