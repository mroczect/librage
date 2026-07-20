use librage::*;
use std::io::Cursor;

#[test]
fn encrypt_decrypt_stream_roundtrip() {
    let kp = generate_keypair().data.unwrap();
    let plain = b"streaming test data";
    let mut ciphertext = Vec::new();
    let res = encrypt_stream(Cursor::new(plain), &mut ciphertext, &kp.public_key);
    assert!(res.success);
    let mut decrypted = Vec::new();
    let res = decrypt_stream(Cursor::new(&ciphertext), &mut decrypted, &kp.secret_key);
    assert!(res.success);
    assert_eq!(&decrypted, plain);
}

#[test]
fn encrypt_stream_armored_roundtrip() {
    let kp = generate_keypair().data.unwrap();
    let plain = b"stream armored test";
    let mut ciphertext = Vec::new();
    let res = encrypt_stream_armored(Cursor::new(plain), &mut ciphertext, &kp.public_key);
    assert!(res.success);
    let mut decrypted = Vec::new();
    let res = decrypt_stream(Cursor::new(&ciphertext), &mut decrypted, &kp.secret_key);
    assert!(res.success);
    assert_eq!(&decrypted, plain);
}

#[test]
fn decrypt_stream_with_identities_ok() {
    let kp1 = generate_keypair().data.unwrap();
    let kp2 = generate_keypair().data.unwrap();
    let plain = b"identity stream";
    let mut ciphertext = Vec::new();
    encrypt_stream(Cursor::new(plain), &mut ciphertext, &kp1.public_key)
        .data
        .unwrap();

    let id1: Box<dyn age::Identity> = Box::new(
        kp2.secret_key
            .as_str()
            .parse::<age::x25519::Identity>()
            .unwrap(),
    );
    let id2: Box<dyn age::Identity> = Box::new(
        kp1.secret_key
            .as_str()
            .parse::<age::x25519::Identity>()
            .unwrap(),
    );
    let mut decrypted = Vec::new();
    let res = decrypt_stream_with_identities(Cursor::new(&ciphertext), &mut decrypted, &[id1, id2]);
    assert!(res.success);
    assert_eq!(&decrypted, plain);
}

#[test]
fn encrypt_stream_large_data() {
    let kp = generate_keypair().data.unwrap();
    let size = 1024 * 1024;
    let plain_data: Vec<u8> = vec![b'A'; size];
    let mut ciphertext = Vec::new();
    let res = encrypt_stream(Cursor::new(&plain_data), &mut ciphertext, &kp.public_key);
    assert!(res.success);
    let mut decrypted = Vec::new();
    let res = decrypt_stream(Cursor::new(&ciphertext), &mut decrypted, &kp.secret_key);
    assert!(res.success);
    assert_eq!(decrypted.len(), size);
    assert!(decrypted.iter().all(|&b| b == b'A'));
}

#[test]
fn decrypt_stream_corrupted_data() {
    let kp = generate_keypair().data.unwrap();
    let plain = b"corrupt me";
    let mut ciphertext = Vec::new();
    encrypt_stream(Cursor::new(plain), &mut ciphertext, &kp.public_key)
        .data
        .unwrap();
    if ciphertext.len() > 20 {
        ciphertext[10] ^= 0xFF;
    }
    let mut decrypted = Vec::new();
    let res = decrypt_stream(Cursor::new(&ciphertext), &mut decrypted, &kp.secret_key);
    assert!(!res.success);
}
