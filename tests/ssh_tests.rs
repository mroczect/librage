use librage::*;

mod common;

#[test]
fn ssh_rsa_roundtrip() {
    let enc = encrypt_with_ssh(b"rsa data", common::TEST_RSA_PK);
    assert!(enc.success);
    let dec = decrypt_with_ssh(&enc.data.unwrap().ciphertext, common::TEST_RSA_SK, None);
    assert!(dec.success);
    assert_eq!(&*dec.data.unwrap().plaintext, b"rsa data");
}

#[test]
fn ssh_rsa_binary_data() {
    let plain: Vec<u8> = (0..128).collect();
    let enc = encrypt_with_ssh(&plain, common::TEST_RSA_PK);
    assert!(enc.success);
    let dec = decrypt_with_ssh(&enc.data.unwrap().ciphertext, common::TEST_RSA_SK, None);
    assert!(dec.success);
    assert_eq!(&*dec.data.unwrap().plaintext, &plain);
}

#[test]
fn ssh_ed25519_unencrypted_roundtrip() {
    let enc = encrypt_with_ssh(b"ed25519 data", common::TEST_ED25519_PK);
    assert!(enc.success);
    let dec = decrypt_with_ssh(&enc.data.unwrap().ciphertext, common::TEST_ED25519_SK, None);
    assert!(dec.success);
    assert_eq!(&*dec.data.unwrap().plaintext, b"ed25519 data");
}

#[test]
fn ssh_ed25519_encrypted_roundtrip() {
    let enc = encrypt_with_ssh(b"encrypted ed25519", common::TEST_ED25519_PASS_PK);
    assert!(enc.success);
    let dec = decrypt_with_ssh(
        &enc.data.unwrap().ciphertext,
        common::TEST_ED25519_PASS_SK,
        Some("passphrase"),
    );
    assert!(dec.success);
    assert_eq!(&*dec.data.unwrap().plaintext, b"encrypted ed25519");
}

#[test]
fn ssh_ed25519_encrypted_wrong_passphrase() {
    let enc = encrypt_with_ssh(b"data", common::TEST_ED25519_PASS_PK);
    let dec = decrypt_with_ssh(
        &enc.data.unwrap().ciphertext,
        common::TEST_ED25519_PASS_SK,
        Some("wrong-pass"),
    );
    assert!(!dec.success);
}

#[test]
fn ssh_ed25519_encrypted_missing_passphrase() {
    let enc = encrypt_with_ssh(b"data", common::TEST_ED25519_PASS_PK);
    let dec = decrypt_with_ssh(
        &enc.data.unwrap().ciphertext,
        common::TEST_ED25519_PASS_SK,
        None,
    );
    assert!(!dec.success);
}

#[test]
fn ssh_invalid_public_key() {
    let res = encrypt_with_ssh(b"data", "not-a-valid-ssh-key");
    assert!(!res.success);
    assert_eq!(res.error.unwrap().code, "INVALID_SSH_KEY");
}

#[test]
fn ssh_invalid_private_key() {
    let enc = encrypt_with_ssh(b"data", common::TEST_RSA_PK);
    let dec = decrypt_with_ssh(&enc.data.unwrap().ciphertext, "not-a-key", None);
    assert!(!dec.success);
}

#[test]
fn ssh_wrong_private_key_for_public_key() {
    let enc = encrypt_with_ssh(b"data", common::TEST_RSA_PK);
    let dec = decrypt_with_ssh(&enc.data.unwrap().ciphertext, common::TEST_ED25519_SK, None);
    assert!(!dec.success);
}

#[test]
fn ssh_rsa_passphrase_ignored() {
    let enc = encrypt_with_ssh(b"data", common::TEST_RSA_PK);
    let dec = decrypt_with_ssh(
        &enc.data.unwrap().ciphertext,
        common::TEST_RSA_SK,
        Some("should-be-ignored"),
    );
    assert!(dec.success);
    assert_eq!(&*dec.data.unwrap().plaintext, b"data");
}

#[test]
fn ssh_empty_data() {
    let enc = encrypt_with_ssh(b"", common::TEST_RSA_PK);
    assert!(enc.success);
    let dec = decrypt_with_ssh(&enc.data.unwrap().ciphertext, common::TEST_RSA_SK, None);
    assert!(dec.success);
    assert_eq!(&*dec.data.unwrap().plaintext, b"");
}

#[test]
fn ssh_cannot_be_decrypted_as_x25519() {
    let enc = encrypt_with_ssh(b"data", common::TEST_RSA_PK);
    let kp = generate_keypair().data.unwrap();
    let dec = decrypt(&enc.data.unwrap().ciphertext, &kp.secret_key);
    assert!(!dec.success);
}
