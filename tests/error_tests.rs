use librage::*;

#[test]
fn test_invalid_public_key_error() {
    let err = encrypt(b"data", "bad_key").unwrap_err();
    let body = err.to_body();
    assert_eq!(body.code, "INVALID_PUBLIC_KEY");
}

#[test]
fn test_invalid_secret_key_error() {
    let kp = generate_keypair().unwrap();
    let ciphertext = encrypt(b"data", &kp.public_key).unwrap();
    let err = decrypt(&ciphertext, "bad_key").unwrap_err();
    let body = err.to_body();
    assert_eq!(body.code, "INVALID_SECRET_KEY");
}

#[test]
fn test_encryption_failed_error_variant() {
    let err = LibrageError::EncryptionFailed("test".into());
    assert_eq!(err.to_body().code, "ENCRYPTION_FAILED");
}

#[test]
fn test_decryption_failed_error_variant() {
    let err = LibrageError::DecryptionFailed("test".into());
    assert_eq!(err.to_body().code, "DECRYPTION_FAILED");
}

#[test]
fn test_io_error_conversion() {
    let io_err = std::io::Error::new(std::io::ErrorKind::NotFound, "file not found");
    let lib_err: LibrageError = io_err.into();
    assert_eq!(lib_err.to_body().code, "IO_ERROR");
}

#[test]
fn test_keygen_failed_error_variant() {
    let err = LibrageError::KeyGenFailed("oops".into());
    assert_eq!(err.to_body().code, "KEYGEN_FAILED");
}

#[test]
fn test_serialization_failed_error_variant() {
    let err = LibrageError::SerializationFailed("json".into());
    assert_eq!(err.to_body().code, "SERIALIZATION_FAILED");
}

#[test]
fn test_invalid_ssh_key_error_variant() {
    let err = LibrageError::InvalidSshKey("test".into());
    assert_eq!(err.to_body().code, "INVALID_SSH_KEY");
}
