use librage::*;

#[test]
fn error_keygen_failed() {
    let err = LibrageError::KeyGenFailed("test".into());
    let body: ErrorBody = err.into();
    assert_eq!(body.code, "KEYGEN_FAILED");
    assert_eq!(body.message, "test");
}

#[test]
fn error_serialization_failed() {
    let err = LibrageError::SerializationFailed("json error".into());
    let body: ErrorBody = err.into();
    assert_eq!(body.code, "SERIALIZATION_FAILED");
}

#[test]
fn error_invalid_public_key() {
    let err = LibrageError::InvalidPublicKey("bad key".into());
    let body: ErrorBody = err.into();
    assert_eq!(body.code, "INVALID_PUBLIC_KEY");
}

#[test]
fn error_invalid_secret_key() {
    let err = LibrageError::InvalidSecretKey("bad secret".into());
    let body: ErrorBody = err.into();
    assert_eq!(body.code, "INVALID_SECRET_KEY");
}

#[test]
fn error_invalid_ssh_key() {
    let err = LibrageError::InvalidSshKey("bad ssh".into());
    let body: ErrorBody = err.into();
    assert_eq!(body.code, "INVALID_SSH_KEY");
}

#[test]
fn error_encryption_failed() {
    let err = LibrageError::EncryptionFailed("enc error".into());
    let body: ErrorBody = err.into();
    assert_eq!(body.code, "ENCRYPTION_FAILED");
}

#[test]
fn error_decryption_failed() {
    let err = LibrageError::DecryptionFailed("dec error".into());
    let body: ErrorBody = err.into();
    assert_eq!(body.code, "DECRYPTION_FAILED");
}

#[test]
fn error_io() {
    let io_err = std::io::Error::new(std::io::ErrorKind::NotFound, "file not found");
    let lib_err = LibrageError::from(io_err);
    let body: ErrorBody = lib_err.into();
    assert_eq!(body.code, "IO_ERROR");
}

#[test]
fn error_invalid_input() {
    let err = LibrageError::InvalidInput("bad input".into());
    let body: ErrorBody = err.into();
    assert_eq!(body.code, "INVALID_INPUT");
}

#[test]
fn error_armor_error() {
    let err = LibrageError::ArmorError("bad armor".into());
    let body: ErrorBody = err.into();
    assert_eq!(body.code, "ARMOR_ERROR");
}

#[test]
fn error_excessive_work() {
    let err = LibrageError::ExcessiveWork {
        required: 15,
        target: 10,
    };
    let body: ErrorBody = err.into();
    assert_eq!(body.code, "EXCESSIVE_WORK");
    assert!(body.message.contains("required: 15"));
    assert!(body.message.contains("target: 10"));
}

#[test]
fn error_no_matching_keys() {
    let err = LibrageError::NoMatchingKeys;
    let body: ErrorBody = err.into();
    assert_eq!(body.code, "NO_MATCHING_KEYS");
}

#[test]
fn error_missing_recipients() {
    let err = LibrageError::MissingRecipients;
    let body: ErrorBody = err.into();
    assert_eq!(body.code, "MISSING_RECIPIENTS");
}

#[test]
fn error_mixed_recipient_passphrase() {
    let err = LibrageError::MixedRecipientAndPassphrase;
    let body: ErrorBody = err.into();
    assert_eq!(body.code, "MIXED_RECIPIENT_PASSPHRASE");
}

#[test]
fn error_unknown_format() {
    let err = LibrageError::UnknownFormat;
    let body: ErrorBody = err.into();
    assert_eq!(body.code, "UNKNOWN_FORMAT");
}

#[test]
fn error_display_implemented() {
    let err = LibrageError::InvalidPublicKey("test".into());
    let msg = format!("{}", err);
    assert!(msg.contains("Invalid public key"));
    assert!(msg.contains("test"));
}

#[test]
fn error_std_error_source() {
    let io_err = std::io::Error::new(std::io::ErrorKind::BrokenPipe, "pipe broken");
    let lib_err = LibrageError::from(io_err);
    use std::error::Error;
    assert!(lib_err.source().is_some());
}
