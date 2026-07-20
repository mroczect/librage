use librage::*;

#[test]
fn passphrase_roundtrip() {
    let enc = encrypt_with_passphrase(b"data", "pass");
    assert!(enc.success);
    let dec = decrypt_with_passphrase(&enc.data.unwrap().ciphertext, "pass");
    assert!(dec.success);
    assert_eq!(&*dec.data.unwrap().plaintext, b"data");
}

#[test]
fn wrong_passphrase() {
    let enc = encrypt_with_passphrase(b"data", "correct");
    let dec = decrypt_with_passphrase(&enc.data.unwrap().ciphertext, "wrong");
    assert!(!dec.success);
    assert_eq!(dec.error.unwrap().code, "DECRYPTION_FAILED");
}

#[test]
fn passphrase_empty() {
    let enc = encrypt_with_passphrase(b"", "");
    assert!(enc.success);
    let dec = decrypt_with_passphrase(&enc.data.unwrap().ciphertext, "");
    assert!(dec.success);
    assert_eq!(&*dec.data.unwrap().plaintext, b"");
}
