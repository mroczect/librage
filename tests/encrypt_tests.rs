use librage::*;
use std::io::Cursor;

#[test]
fn encrypt_decrypt_roundtrip_small() {
    let kp = generate_keypair().data.unwrap();
    let plain = b"hello world";
    let enc = encrypt(plain, &kp.public_key);
    assert!(enc.success);
    let dec = decrypt(&enc.data.unwrap().ciphertext, &kp.secret_key);
    assert!(dec.success);
    assert_eq!(&*dec.data.unwrap().plaintext, plain);
}

#[test]
fn encrypt_decrypt_roundtrip_empty() {
    let kp = generate_keypair().data.unwrap();
    let plain = b"";
    let enc = encrypt(plain, &kp.public_key);
    assert!(enc.success);
    let dec = decrypt(&enc.data.unwrap().ciphertext, &kp.secret_key);
    assert!(dec.success);
    assert_eq!(&*dec.data.unwrap().plaintext, plain);
}

#[test]
fn encrypt_decrypt_roundtrip_binary() {
    let kp = generate_keypair().data.unwrap();
    let plain: Vec<u8> = (0..=255).collect();
    let enc = encrypt(&plain, &kp.public_key);
    assert!(enc.success);
    let dec = decrypt(&enc.data.unwrap().ciphertext, &kp.secret_key);
    assert!(dec.success);
    assert_eq!(&*dec.data.unwrap().plaintext, &plain);
}

#[test]
fn encrypt_multiple_armored_roundtrip() {
    let kp1 = generate_keypair().data.unwrap();
    let kp2 = generate_keypair().data.unwrap();
    let plain = b"multi armored";
    let enc = encrypt_multiple_armored(plain, &[&kp1.public_key, &kp2.public_key]);
    assert!(enc.success);
    assert!(enc.data.as_ref().unwrap().armored);
    let dec = decrypt(&enc.data.unwrap().ciphertext, &kp1.secret_key);
    assert!(dec.success);
    assert_eq!(&*dec.data.unwrap().plaintext, plain);
}

#[test]
fn encrypt_armored_then_decrypt_as_binary() {
    let kp = generate_keypair().data.unwrap();
    let plain = b"cross format";
    let enc = encrypt_armored(plain, &kp.public_key);
    let dec = decrypt(&enc.data.unwrap().ciphertext, &kp.secret_key);
    assert!(dec.success);
    assert_eq!(&*dec.data.unwrap().plaintext, plain);
}

#[test]
fn encrypt_binary_then_decrypt_armored() {
    let kp = generate_keypair().data.unwrap();
    let plain = b"cross format 2";
    let enc = encrypt(plain, &kp.public_key);
    let dec = decrypt_armored(&enc.data.unwrap().ciphertext, &kp.secret_key);
    assert!(dec.success);
    assert_eq!(&*dec.data.unwrap().plaintext, plain);
}

#[test]
fn encrypt_multiple_roundtrip() {
    let kp1 = generate_keypair().data.unwrap();
    let kp2 = generate_keypair().data.unwrap();
    let kp3 = generate_keypair().data.unwrap();
    let plain = b"multi recipient";
    let enc = encrypt_multiple(plain, &[&kp1.public_key, &kp2.public_key, &kp3.public_key]);
    assert!(enc.success);
    for kp in &[&kp1, &kp2, &kp3] {
        let dec = decrypt(&enc.data.as_ref().unwrap().ciphertext, &kp.secret_key);
        assert!(dec.success, "Failed for key {}", kp.public_key);
        assert_eq!(&*dec.data.unwrap().plaintext, plain);
    }
    let kp4 = generate_keypair().data.unwrap();
    let dec = decrypt(&enc.data.unwrap().ciphertext, &kp4.secret_key);
    assert!(!dec.success);
}

#[test]
fn encrypt_invalid_public_key_format() {
    let res = encrypt(b"data", "not-a-valid-key");
    assert!(!res.success);
    assert_eq!(res.error.unwrap().code, "INVALID_PUBLIC_KEY");
}

#[test]
fn encrypt_empty_public_key() {
    let res = encrypt(b"data", "");
    assert!(!res.success);
    assert_eq!(res.error.unwrap().code, "INVALID_PUBLIC_KEY");
}

#[test]
fn encrypt_multiple_one_invalid_key() {
    let kp = generate_keypair().data.unwrap();
    let res = encrypt_multiple(b"data", &[&kp.public_key, "bad_key"]);
    assert!(!res.success);
    assert_eq!(res.error.unwrap().code, "INVALID_PUBLIC_KEY");
}

#[test]
fn encrypt_multiple_empty_list() {
    let res = encrypt_multiple(b"data", &[]);
    assert!(!res.success);
    assert_eq!(res.error.unwrap().code, "MISSING_RECIPIENTS");
}

#[test]
fn encrypt_armored_roundtrip() {
    let kp = generate_keypair().data.unwrap();
    let plain = b"armored test";
    let enc = encrypt_armored(plain, &kp.public_key);
    assert!(enc.success);
    assert!(enc.data.as_ref().unwrap().armored);
    let text = enc.data.as_ref().unwrap().as_string();
    assert!(text.starts_with("-----BEGIN AGE ENCRYPTED FILE-----"));
    let dec = decrypt(&enc.data.unwrap().ciphertext, &kp.secret_key);
    assert!(dec.success, "Decryption failed: {:?}", dec.error);
    assert_eq!(&*dec.data.unwrap().plaintext, plain);
}

#[test]
fn encrypt_stream_then_decrypt_non_stream() {
    let kp = generate_keypair().data.unwrap();
    let plain = b"cross api test";
    let mut ciphertext = Vec::new();
    let res = encrypt_stream(Cursor::new(plain), &mut ciphertext, &kp.public_key);
    assert!(res.success);
    let dec = decrypt(&ciphertext, &kp.secret_key);
    assert!(dec.success);
    assert_eq!(&*dec.data.unwrap().plaintext, plain);
}
