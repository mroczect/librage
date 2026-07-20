pub mod core;
pub mod handler;

pub use handler::error::LibrageError;
pub use handler::types::{DecryptOutput, EncryptOutput, ErrorBody, KeyGenData, LibrageResponse};

pub use core::keygen::generate_keypair;

pub use core::decrypt::{
    decrypt, decrypt_armored, decrypt_stream, decrypt_stream_with_identities,
    decrypt_with_identities,
};
pub use core::encrypt::{
    encrypt, encrypt_armored, encrypt_multiple, encrypt_multiple_armored, encrypt_stream,
    encrypt_stream_armored,
};

pub use core::passphrase::{decrypt_with_passphrase, encrypt_with_passphrase};

pub use core::ssh::{decrypt_with_ssh, encrypt_with_ssh};

pub use core::tag::encrypt_with_tag;
pub use core::tagpq::encrypt_with_tagpq;

pub use core::identity_file::{read_identity_file, read_identity_file_with_passphrase};
pub use core::utils::{
    read_identities_from_file, read_identities_from_file_with_passphrase, read_recipients_from_file,
};
