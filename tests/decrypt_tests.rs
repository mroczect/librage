use librage::*;

#[test]
fn decrypt_wrong_key() {
    let kp1 = generate_keypair().data.unwrap();
    let kp2 = generate_keypair().data.unwrap();
    let enc = encrypt(b"secret", &kp1.public_key);
    let dec = decrypt(&enc.data.unwrap().ciphertext, &kp2.secret_key);
    assert!(!dec.success);
    assert_eq!(dec.error.unwrap().code, "DECRYPTION_FAILED");
}

#[test]
fn decrypt_invalid_secret_key() {
    let kp = generate_keypair().data.unwrap();
    let enc = encrypt(b"data", &kp.public_key);
    let dec = decrypt(&enc.data.unwrap().ciphertext, "bad_key");
    assert!(!dec.success);
    assert_eq!(dec.error.unwrap().code, "INVALID_SECRET_KEY");
}

#[test]
fn decrypt_corrupted_ciphertext() {
    let kp = generate_keypair().data.unwrap();
    let enc = encrypt(b"data", &kp.public_key);
    let mut corrupted = enc.data.unwrap().ciphertext;
    corrupted[0] ^= 0xFF;
    let dec = decrypt(&corrupted, &kp.secret_key);
    assert!(!dec.success);
}

#[test]
fn decrypt_with_identities_ok() {
    let kp = generate_keypair().data.unwrap();
    let enc = encrypt(b"id_test", &kp.public_key);
    let identity: Box<dyn age::Identity> = Box::new(
        kp.secret_key
            .as_str()
            .parse::<age::x25519::Identity>()
            .unwrap(),
    );
    let dec = decrypt_with_identities(&enc.data.unwrap().ciphertext, &[identity]);
    assert!(dec.success);
    assert_eq!(&*dec.data.unwrap().plaintext, b"id_test");
}
