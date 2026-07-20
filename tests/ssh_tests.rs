use librage::*;
use std::io::Cursor;

mod common;

#[test]
fn test_ssh_roundtrip_rsa() {
    let plaintext = b"ssh rsa test";
    let ciphertext = encrypt_with_ssh(plaintext, common::TEST_RSA_PK).unwrap();
    let decrypted = decrypt_with_ssh(&ciphertext, common::TEST_RSA_SK, None).unwrap();
    assert_eq!(decrypted, plaintext);
}

#[test]
fn test_ssh_roundtrip_ed25519_encrypted() {
    let plaintext = b"ssh ed25519 test";
    let ciphertext = encrypt_with_ssh(plaintext, common::TEST_ED25519_PASS_PK).unwrap();
    let decrypted = decrypt_with_ssh(
        &ciphertext,
        common::TEST_ED25519_PASS_SK,
        Some("passphrase"),
    )
    .unwrap();
    assert_eq!(decrypted, plaintext);
}

#[test]
fn test_ssh_passphrase_ignored_for_unencrypted_key() {
    let plaintext = b"test";
    let ciphertext = encrypt_with_ssh(plaintext, common::TEST_RSA_PK).unwrap();
    let decrypted = decrypt_with_ssh(&ciphertext, common::TEST_RSA_SK, Some("irrelevant")).unwrap();
    assert_eq!(decrypted, plaintext);
}

#[test]
fn test_ssh_wrong_passphrase_fails() {
    let plaintext = b"test";
    let ciphertext = encrypt_with_ssh(plaintext, common::TEST_ED25519_PASS_PK).unwrap();
    assert!(decrypt_with_ssh(&ciphertext, common::TEST_ED25519_PASS_SK, Some("wrong")).is_err());
}

#[test]
fn test_ssh_multiple_keys() {
    let plaintext = b"multi ssh";
    let keys = vec![common::TEST_RSA_PK, common::TEST_ED25519_PASS_PK];
    let ciphertext = encrypt_with_ssh_keys(plaintext, &keys).unwrap();
    let dec1 = decrypt_with_ssh(&ciphertext, common::TEST_RSA_SK, None).unwrap();
    assert_eq!(dec1, plaintext);
    let dec2 = decrypt_with_ssh(
        &ciphertext,
        common::TEST_ED25519_PASS_SK,
        Some("passphrase"),
    )
    .unwrap();
    assert_eq!(dec2, plaintext);
}

#[test]
fn test_ssh_stream_roundtrip() {
    let plaintext = b"ssh stream";
    let mut ciphertext = Vec::new();
    encrypt_with_ssh_stream(Cursor::new(plaintext), &mut ciphertext, common::TEST_RSA_PK).unwrap();
    let mut decrypted = Vec::new();
    decrypt_with_ssh_stream(
        Cursor::new(&ciphertext[..]),
        &mut decrypted,
        common::TEST_RSA_SK,
        None,
    )
    .unwrap();
    assert_eq!(decrypted, plaintext);
}

#[test]
fn test_ssh_invalid_public_key() {
    assert!(encrypt_with_ssh(b"data", "invalid_key").is_err());
}

#[test]
fn test_ssh_invalid_private_key() {
    let plaintext = b"data";
    let ciphertext = encrypt_with_ssh(plaintext, common::TEST_RSA_PK).unwrap();
    assert!(decrypt_with_ssh(&ciphertext, "not a key", None).is_err());
}
