use librage::*;

#[test]
fn passphrase_roundtrip_ascii() {
    let enc = encrypt_with_passphrase(b"Hello, World!", "my-secret");
    assert!(enc.success);
    let dec = decrypt_with_passphrase(&enc.data.unwrap().ciphertext, "my-secret");
    assert!(dec.success);
    assert_eq!(&*dec.data.unwrap().plaintext, b"Hello, World!");
}

#[test]
fn passphrase_roundtrip_empty_data() {
    let enc = encrypt_with_passphrase(b"", "pass");
    assert!(enc.success);
    let dec = decrypt_with_passphrase(&enc.data.unwrap().ciphertext, "pass");
    assert!(dec.success);
    assert_eq!(&*dec.data.unwrap().plaintext, b"");
}

#[test]
fn passphrase_roundtrip_empty_passphrase() {
    let enc = encrypt_with_passphrase(b"data", "");
    assert!(enc.success);
    let dec = decrypt_with_passphrase(&enc.data.unwrap().ciphertext, "");
    assert!(dec.success);
    assert_eq!(&*dec.data.unwrap().plaintext, b"data");
}

#[test]
fn passphrase_roundtrip_binary_data() {
    let plain: Vec<u8> = (0..=255).collect();
    let enc = encrypt_with_passphrase(&plain, "binary-test");
    assert!(enc.success);
    let dec = decrypt_with_passphrase(&enc.data.unwrap().ciphertext, "binary-test");
    assert!(dec.success);
    assert_eq!(&*dec.data.unwrap().plaintext, &plain);
}

#[test]
fn passphrase_wrong_passphrase() {
    let enc = encrypt_with_passphrase(b"data", "correct");
    assert!(enc.success);
    let dec = decrypt_with_passphrase(&enc.data.unwrap().ciphertext, "wrong");
    assert!(!dec.success);
    assert_eq!(dec.error.unwrap().code, "DECRYPTION_FAILED");
}

#[test]
fn passphrase_corrupted_ciphertext() {
    let enc = encrypt_with_passphrase(b"data", "pass");
    let mut corrupted = enc.data.unwrap().ciphertext;
    if corrupted.len() > 10 {
        corrupted[3] ^= 0xFF;
    }
    let dec = decrypt_with_passphrase(&corrupted, "pass");
    assert!(!dec.success);
}

#[test]
fn passphrase_unicode_passphrase() {
    let plain = b"unicode test";
    let pass = "пароль 🔐";
    let enc = encrypt_with_passphrase(plain, pass);
    assert!(enc.success);
    let dec = decrypt_with_passphrase(&enc.data.unwrap().ciphertext, pass);
    assert!(dec.success);
    assert_eq!(&*dec.data.unwrap().plaintext, plain);
}

#[test]
fn passphrase_cannot_be_decrypted_as_x25519() {
    let enc = encrypt_with_passphrase(b"data", "pass");
    let kp = generate_keypair().data.unwrap();
    let dec = decrypt(&enc.data.unwrap().ciphertext, &kp.secret_key);
    assert!(!dec.success);
}
