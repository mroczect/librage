use librage::*;

mod common;

#[test]
fn test_armor_x25519_roundtrip() {
    let kp = generate_keypair().unwrap();
    let plaintext = b"armored x25519";
    let armored = encrypt_and_armor(plaintext, &kp.public_key).unwrap();
    assert!(armored.starts_with("-----BEGIN AGE ENCRYPTED FILE-----"));
    let decrypted = decrypt_armored(&armored, &kp.secret_key).unwrap();
    assert_eq!(decrypted, plaintext);
}

#[test]
fn test_armor_passphrase_roundtrip() {
    let plaintext = b"armored pass";
    let armored = encrypt_with_passphrase_and_armor(plaintext, "secret").unwrap();
    assert!(armored.starts_with("-----BEGIN AGE ENCRYPTED FILE-----"));
    let decrypted = decrypt_armored_with_passphrase(&armored, "secret").unwrap();
    assert_eq!(decrypted, plaintext);
}

#[test]
fn test_armor_ssh_roundtrip() {
    let plaintext = b"armored ssh";
    let armored = encrypt_with_ssh_and_armor(plaintext, common::TEST_RSA_PK).unwrap();
    assert!(armored.starts_with("-----BEGIN AGE ENCRYPTED FILE-----"));
    let decrypted = decrypt_armored_with_ssh(&armored, common::TEST_RSA_SK, None).unwrap();
    assert_eq!(decrypted, plaintext);
}

#[test]
fn test_armor_ssh_with_passphrase() {
    let plaintext = b"armored ssh pass";
    let armored = encrypt_with_ssh_and_armor(plaintext, common::TEST_ED25519_PASS_PK).unwrap();
    let decrypted =
        decrypt_armored_with_ssh(&armored, common::TEST_ED25519_PASS_SK, Some("passphrase"))
            .unwrap();
    assert_eq!(decrypted, plaintext);
}

#[test]
fn test_armor_decrypt_wrong_key() {
    let kp = generate_keypair().unwrap();
    let armored = encrypt_and_armor(b"data", &kp.public_key).unwrap();
    let wrong_kp = generate_keypair().unwrap();
    assert!(decrypt_armored(&armored, &wrong_kp.secret_key).is_err());
}

#[test]
fn test_armor_decrypt_corrupted() {
    let kp = generate_keypair().unwrap();
    let mut armored = encrypt_and_armor(b"data", &kp.public_key).unwrap();
    armored.replace_range(10..15, "XXXXX");
    assert!(decrypt_armored(&armored, &kp.secret_key).is_err());
}
