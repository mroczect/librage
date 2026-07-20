use librage::*;
use std::io::Cursor;

#[test]
fn test_encrypt_decrypt_roundtrip() {
    let kp = generate_keypair().unwrap();
    let plaintext = b"hello world";
    let ciphertext = encrypt(plaintext, &kp.public_key).unwrap();
    let decrypted = decrypt(&ciphertext, &kp.secret_key).unwrap();
    assert_eq!(decrypted, plaintext);
}

#[test]
fn test_encrypt_empty_plaintext() {
    let kp = generate_keypair().unwrap();
    let ciphertext = encrypt(b"", &kp.public_key).unwrap();
    let decrypted = decrypt(&ciphertext, &kp.secret_key).unwrap();
    assert_eq!(decrypted, b"");
}

#[test]
fn test_encrypt_multiple_recipients() {
    let kp1 = generate_keypair().unwrap();
    let kp2 = generate_keypair().unwrap();
    let plaintext = b"multi recipient";
    let ciphertext = encrypt_multiple(plaintext, &[&kp1.public_key, &kp2.public_key]).unwrap();
    let dec1 = decrypt(&ciphertext, &kp1.secret_key).unwrap();
    let dec2 = decrypt(&ciphertext, &kp2.secret_key).unwrap();
    assert_eq!(dec1, plaintext);
    assert_eq!(dec2, plaintext);
}

#[test]
fn test_encrypt_stream_roundtrip() {
    let kp = generate_keypair().unwrap();
    let plaintext = b"streaming data";
    let mut ciphertext_buf = Vec::new();
    encrypt_stream(Cursor::new(plaintext), &mut ciphertext_buf, &kp.public_key).unwrap();
    let mut decrypted_buf = Vec::new();
    decrypt_stream(
        Cursor::new(&ciphertext_buf[..]),
        &mut decrypted_buf,
        &kp.secret_key,
    )
    .unwrap();
    assert_eq!(decrypted_buf, plaintext);
}

#[test]
fn test_encrypt_multiple_stream_roundtrip() {
    let kp1 = generate_keypair().unwrap();
    let kp2 = generate_keypair().unwrap();
    let plaintext = b"multi stream";
    let mut ciphertext_buf = Vec::new();
    encrypt_multiple_stream(
        Cursor::new(plaintext),
        &mut ciphertext_buf,
        &[&kp1.public_key, &kp2.public_key],
    )
    .unwrap();
    let mut decrypted_buf = Vec::new();
    decrypt_stream(
        Cursor::new(&ciphertext_buf[..]),
        &mut decrypted_buf,
        &kp1.secret_key,
    )
    .unwrap();
    assert_eq!(decrypted_buf, plaintext);
}

#[test]
fn test_encrypt_with_invalid_public_key() {
    assert!(encrypt(b"data", "invalid_key").is_err());
}

#[test]
fn test_encrypt_multiple_with_invalid_key() {
    let kp = generate_keypair().unwrap();
    let result = encrypt_multiple(b"data", &[&kp.public_key, "bad_key"]);
    assert!(result.is_err());
}
