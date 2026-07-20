use librage::*;

#[test]
fn error_keygen_failed() {
    let err = LibrageError::KeyGenFailed("test".into());
    let body: ErrorBody = err.into();
    assert_eq!(body.code, "KEYGEN_FAILED");
}

#[test]
fn error_serialization() {
    let err = LibrageError::SerializationFailed("json".into());
    let body: ErrorBody = err.into();
    assert_eq!(body.code, "SERIALIZATION_FAILED");
}

#[test]
fn error_io() {
    let io_err = std::io::Error::new(std::io::ErrorKind::NotFound, "gone");
    let lib_err = LibrageError::from(io_err);
    let body: ErrorBody = lib_err.into();
    assert_eq!(body.code, "IO_ERROR");
}
