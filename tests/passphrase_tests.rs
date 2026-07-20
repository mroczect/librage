use librage::*;
use std::io::Cursor;

#[test]
fn test_passphrase_roundtrip() {
    let plaintext = b"secret with pass";
    let ciphertext = encrypt_with_passphrase(plaintext, "password").unwrap();
    let decrypted = decrypt_with_passphrase(&ciphertext, "password").unwrap();
    assert_eq!(decrypted, plaintext);
}

#[test]
fn test_wrong_passphrase_fails() {
    let ciphertext = encrypt_with_passphrase(b"data", "correct").unwrap();
    assert!(decrypt_with_passphrase(&ciphertext, "wrong").is_err());
}

#[test]
fn test_passphrase_stream_roundtrip() {
    let plaintext = b"stream pass";
    let pass = "stream";
    let mut ciphertext = Vec::new();
    encrypt_with_passphrase_stream(Cursor::new(plaintext), &mut ciphertext, pass).unwrap();
    let mut decrypted = Vec::new();
    decrypt_with_passphrase_stream(Cursor::new(&ciphertext[..]), &mut decrypted, pass).unwrap();
    assert_eq!(decrypted, plaintext);
}

#[test]
fn test_passphrase_stream_wrong_passphrase() {
    let plaintext = b"data";
    let mut ciphertext = Vec::new();
    encrypt_with_passphrase_stream(Cursor::new(plaintext), &mut ciphertext, "correct").unwrap();
    let mut decrypted = Vec::new();
    assert!(
        decrypt_with_passphrase_stream(Cursor::new(&ciphertext[..]), &mut decrypted, "wrong")
            .is_err()
    );
}

#[test]
fn test_passphrase_empty_data() {
    let ciphertext = encrypt_with_passphrase(b"", "").unwrap();
    let decrypted = decrypt_with_passphrase(&ciphertext, "").unwrap();
    assert_eq!(decrypted, b"");
}
