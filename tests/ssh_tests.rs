use librage::*;

mod common;

#[test]
fn ssh_rsa_roundtrip() {
    let enc = encrypt_with_ssh(b"data", common::TEST_RSA_PK);
    assert!(enc.success);
    let dec = decrypt_with_ssh(&enc.data.unwrap().ciphertext, common::TEST_RSA_SK, None);
    assert!(dec.success);
    assert_eq!(&*dec.data.unwrap().plaintext, b"data");
}

#[test]
fn ssh_ed25519_encrypted_roundtrip() {
    let enc = encrypt_with_ssh(b"data", common::TEST_ED25519_PASS_PK);
    assert!(enc.success);
    let dec = decrypt_with_ssh(
        &enc.data.unwrap().ciphertext,
        common::TEST_ED25519_PASS_SK,
        Some("passphrase"),
    );
    assert!(dec.success);
    assert_eq!(&*dec.data.unwrap().plaintext, b"data");
}

#[test]
fn ssh_wrong_passphrase() {
    let enc = encrypt_with_ssh(b"data", common::TEST_ED25519_PASS_PK);
    let dec = decrypt_with_ssh(
        &enc.data.unwrap().ciphertext,
        common::TEST_ED25519_PASS_SK,
        Some("wrong"),
    );
    assert!(!dec.success);
}

#[test]
fn ssh_invalid_public_key() {
    let res = encrypt_with_ssh(b"data", "bad_key");
    assert!(!res.success);
    assert_eq!(res.error.unwrap().code, "INVALID_SSH_KEY");
}

#[test]
fn ssh_invalid_private_key() {
    let enc = encrypt_with_ssh(b"data", common::TEST_RSA_PK);
    let dec = decrypt_with_ssh(&enc.data.unwrap().ciphertext, "not_a_key", None);
    assert!(!dec.success);
}
