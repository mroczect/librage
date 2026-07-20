pub mod armor;
pub mod decrypt;
pub mod encrypt;
pub(crate) mod helpers;
pub mod keygen;
pub mod passphrase;
pub mod ssh;
pub mod utils;

pub use armor::{
    decrypt_armored, decrypt_armored_with_passphrase, decrypt_armored_with_ssh, encrypt_and_armor,
    encrypt_with_passphrase_and_armor, encrypt_with_ssh_and_armor,
};
pub use decrypt::{
    decrypt, decrypt_stream, decrypt_with_armor, decrypt_with_identities,
    decrypt_with_identities_and_armor,
};
pub use encrypt::{
    encrypt, encrypt_multiple, encrypt_multiple_stream, encrypt_multiple_with_armor,
    encrypt_stream, encrypt_with_armor,
};
pub use keygen::{generate_keypair, generate_keypair_json, ssh_to_age_key};
pub use passphrase::{
    decrypt_with_passphrase, decrypt_with_passphrase_and_armor, decrypt_with_passphrase_secret,
    decrypt_with_passphrase_stream, encrypt_with_passphrase, encrypt_with_passphrase_secret,
    encrypt_with_passphrase_stream,
};
pub use ssh::{
    decrypt_with_ssh, decrypt_with_ssh_and_armor_option, decrypt_with_ssh_stream, encrypt_with_ssh,
    encrypt_with_ssh_and_armor_option, encrypt_with_ssh_keys, encrypt_with_ssh_stream,
};
pub use utils::{
    read_identities_from_file, read_identities_from_file_with_passphrase, read_recipients_from_file,
};
