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
