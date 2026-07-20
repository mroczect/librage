pub mod armor;
pub mod decrypt;
pub mod encrypt;
pub(crate) mod helpers;
pub mod keygen;
pub mod passphrase;
pub mod ssh;

pub use armor::{
    decrypt_armored, decrypt_armored_with_passphrase, decrypt_armored_with_ssh, encrypt_and_armor,
    encrypt_with_passphrase_and_armor, encrypt_with_ssh_and_armor,
};
pub use decrypt::{decrypt, decrypt_stream};
pub use encrypt::{encrypt, encrypt_multiple, encrypt_multiple_stream, encrypt_stream};
pub use keygen::{generate_keypair, generate_keypair_json};
pub use passphrase::{
    decrypt_with_passphrase, decrypt_with_passphrase_stream, encrypt_with_passphrase,
    encrypt_with_passphrase_stream, encrypt_with_passphrases,
};
pub use ssh::{
    decrypt_with_ssh, decrypt_with_ssh_stream, encrypt_with_ssh, encrypt_with_ssh_keys,
    encrypt_with_ssh_stream,
};
