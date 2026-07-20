use librage::*;

#[test]
fn encrypt_and_decrypt_roundtrip() {
    let kp = generate_keypair().data.unwrap();
    let plain = b"hello world";
    let enc = encrypt(plain, &kp.public_key);
    assert!(enc.success);
    let dec = decrypt(&enc.data.unwrap().ciphertext, &kp.secret_key);
    assert!(dec.success);
    assert_eq!(&*dec.data.unwrap().plaintext, plain);
}

#[test]
fn encrypt_armored_roundtrip() {
    let kp = generate_keypair().data.unwrap();
    let plain = b"armored test";
    let enc = encrypt_armored(plain, &kp.public_key);
    assert!(enc.success);
    assert!(enc.data.as_ref().unwrap().armored);
    let dec = decrypt_armored(&enc.data.unwrap().ciphertext, &kp.secret_key);
    assert!(dec.success);
    assert_eq!(&*dec.data.unwrap().plaintext, plain);
}

#[test]
fn encrypt_multiple_roundtrip() {
    let kp1 = generate_keypair().data.unwrap();
    let kp2 = generate_keypair().data.unwrap();
    let plain = b"multi";
    let enc = encrypt_multiple(plain, &[&kp1.public_key, &kp2.public_key]);
    assert!(enc.success);
    let dec1 = decrypt(&enc.data.as_ref().unwrap().ciphertext, &kp1.secret_key);
    assert!(dec1.success);
    assert_eq!(&*dec1.data.unwrap().plaintext, plain);
    let dec2 = decrypt(&enc.data.unwrap().ciphertext, &kp2.secret_key);
    assert!(dec2.success);
    assert_eq!(&*dec2.data.unwrap().plaintext, plain);
}

#[test]
fn encrypt_invalid_public_key() {
    let res = encrypt(b"data", "invalid");
    assert!(!res.success);
    assert_eq!(res.error.unwrap().code, "INVALID_PUBLIC_KEY");
}

#[test]
fn encrypt_multiple_invalid_key() {
    let kp = generate_keypair().data.unwrap();
    let res = encrypt_multiple(b"data", &[&kp.public_key, "bad"]);
    assert!(!res.success);
    assert_eq!(res.error.unwrap().code, "INVALID_PUBLIC_KEY");
}
