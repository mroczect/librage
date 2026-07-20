use librage::*;
use std::io::Cursor;

#[test]
fn decrypt_wrong_secret_key() {
    let kp1 = generate_keypair().data.unwrap();
    let kp2 = generate_keypair().data.unwrap();
    let enc = encrypt(b"secret", &kp1.public_key);
    let dec = decrypt(&enc.data.unwrap().ciphertext, &kp2.secret_key);
    assert!(!dec.success);
    assert_eq!(dec.error.unwrap().code, "NO_MATCHING_KEYS");
}

#[test]
fn decrypt_invalid_secret_key_format() {
    let kp = generate_keypair().data.unwrap();
    let enc = encrypt(b"data", &kp.public_key);
    let dec = decrypt(&enc.data.unwrap().ciphertext, "not-a-valid-secret");
    assert!(!dec.success);
    assert_eq!(dec.error.unwrap().code, "INVALID_SECRET_KEY");
}

#[test]
fn decrypt_empty_secret_key() {
    let kp = generate_keypair().data.unwrap();
    let enc = encrypt(b"data", &kp.public_key);
    let dec = decrypt(&enc.data.unwrap().ciphertext, "");
    assert!(!dec.success);
    assert_eq!(dec.error.unwrap().code, "INVALID_SECRET_KEY");
}

#[test]
fn decrypt_corrupted_ciphertext() {
    let kp = generate_keypair().data.unwrap();
    let enc = encrypt(b"data", &kp.public_key);
    let mut corrupted = enc.data.unwrap().ciphertext;
    if corrupted.len() > 10 {
        corrupted[5] ^= 0xFF;
    }
    let dec = decrypt(&corrupted, &kp.secret_key);
    assert!(!dec.success);
}

#[test]
fn decrypt_empty_ciphertext() {
    let kp = generate_keypair().data.unwrap();
    let dec = decrypt(b"", &kp.secret_key);
    assert!(!dec.success);
}

#[test]
fn decrypt_truncated_ciphertext() {
    let kp = generate_keypair().data.unwrap();
    let enc = encrypt(b"data", &kp.public_key);
    let truncated = &enc.data.unwrap().ciphertext[..5];
    let dec = decrypt(truncated, &kp.secret_key);
    assert!(!dec.success);
}

#[test]
fn decrypt_with_identities_single() {
    let kp = generate_keypair().data.unwrap();
    let enc = encrypt(b"multi_id", &kp.public_key);
    let identity: Box<dyn age::Identity> = Box::new(
        kp.secret_key
            .as_str()
            .parse::<age::x25519::Identity>()
            .unwrap(),
    );
    let dec = decrypt_with_identities(&enc.data.unwrap().ciphertext, &[identity]);
    assert!(dec.success);
    assert_eq!(&*dec.data.unwrap().plaintext, b"multi_id");
}

#[test]
fn decrypt_with_identities_multiple_first_wrong() {
    let kp1 = generate_keypair().data.unwrap();
    let kp2 = generate_keypair().data.unwrap();
    let enc = encrypt(b"right key", &kp2.public_key);

    let id1: Box<dyn age::Identity> = Box::new(
        kp1.secret_key
            .as_str()
            .parse::<age::x25519::Identity>()
            .unwrap(),
    );
    let id2: Box<dyn age::Identity> = Box::new(
        kp2.secret_key
            .as_str()
            .parse::<age::x25519::Identity>()
            .unwrap(),
    );
    let dec = decrypt_with_identities(&enc.data.unwrap().ciphertext, &[id1, id2]);
    assert!(dec.success);
    assert_eq!(&*dec.data.unwrap().plaintext, b"right key");
}

#[test]
fn decrypt_binary_as_armored_should_work() {
    let kp = generate_keypair().data.unwrap();
    let plain = b"armor auto detect";
    let enc = encrypt(plain, &kp.public_key);
    let dec = decrypt_armored(&enc.data.unwrap().ciphertext, &kp.secret_key);
    assert!(dec.success);
    assert_eq!(&*dec.data.unwrap().plaintext, plain);
}

#[test]
fn decrypt_non_age_input() {
    let kp = generate_keypair().data.unwrap();
    let dec = decrypt(b"this is not an age file", &kp.secret_key);
    assert!(!dec.success);
}

#[test]
fn decrypt_stream_non_age_input() {
    let kp = generate_keypair().data.unwrap();
    let mut decrypted = Vec::new();
    let res = decrypt_stream(Cursor::new(b"not age"), &mut decrypted, &kp.secret_key);
    assert!(!res.success);
}
