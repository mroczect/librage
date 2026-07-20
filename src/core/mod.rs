pub mod armor;
pub mod decrypt;
pub mod encrypt;
pub mod keygen;
pub mod passphrase;

pub use armor::{
    decrypt_armored, decrypt_armored_with_passphrase, encrypt_and_armor,
    encrypt_with_passphrase_and_armor,
};
pub use decrypt::{decrypt, decrypt_stream};
pub use encrypt::{encrypt, encrypt_stream};
pub use keygen::{generate_keypair, generate_keypair_json};
pub use passphrase::{
    decrypt_with_passphrase, decrypt_with_passphrase_stream, encrypt_with_passphrase,
    encrypt_with_passphrase_stream,
};
