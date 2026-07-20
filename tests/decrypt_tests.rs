use librage::*;
use std::io::Cursor;

#[test]
fn test_decrypt_with_wrong_key_fails() {
    let kp1 = generate_keypair().unwrap();
    let kp2 = generate_keypair().unwrap();
    let ciphertext = encrypt(b"secret", &kp1.public_key).unwrap();
    assert!(decrypt(&ciphertext, &kp2.secret_key).is_err());
}

#[test]
fn test_decrypt_invalid_secret_key() {
    let kp = generate_keypair().unwrap();
    let ciphertext = encrypt(b"data", &kp.public_key).unwrap();
    assert!(decrypt(&ciphertext, "invalid_secret").is_err());
}

#[test]
fn test_decrypt_corrupted_ciphertext() {
    let kp = generate_keypair().unwrap();
    let mut ciphertext = encrypt(b"data", &kp.public_key).unwrap();
    if !ciphertext.is_empty() {
        ciphertext[0] ^= 0xFF;
    }
    assert!(decrypt(&ciphertext, &kp.secret_key).is_err());
}

#[test]
fn test_decrypt_stream_wrong_key() {
    let kp1 = generate_keypair().unwrap();
    let kp2 = generate_keypair().unwrap();
    let plaintext = b"test";
    let mut ciphertext_buf = Vec::new();
    encrypt_stream(Cursor::new(plaintext), &mut ciphertext_buf, &kp1.public_key).unwrap();
    let mut decrypted_buf = Vec::new();
    assert!(
        decrypt_stream(
            Cursor::new(&ciphertext_buf[..]),
            &mut decrypted_buf,
            &kp2.secret_key
        )
        .is_err()
    );
}

#[test]
fn test_decrypt_empty_ciphertext_error() {
    let kp = generate_keypair().unwrap();
    assert!(decrypt(b"", &kp.secret_key).is_err());
}
