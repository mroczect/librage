use librage::*;
use std::io::Write;

mod common;

// =============================================================================
// =============================================================================
#[test]
fn read_recipients_with_comments_and_blanks() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("recipients.txt");
    let mut f = std::fs::File::create(&path).unwrap();
    writeln!(f, "# header comment").unwrap();
    writeln!(f).unwrap();                                   
    writeln!(f, "age1testkey1").unwrap();
    writeln!(f, "# inline comment").unwrap();
    writeln!(f, "ssh-ed25519 AAAA_test_key").unwrap();
    writeln!(f).unwrap();                                   
    writeln!(f, "age1testkey2").unwrap();
    drop(f);

    let recips = read_recipients_from_file(&path).unwrap();
    assert_eq!(recips.len(), 3);
    assert_eq!(recips[0], "age1testkey1");
    assert_eq!(recips[1], "ssh-ed25519 AAAA_test_key");
    assert_eq!(recips[2], "age1testkey2");
}

#[test]
fn read_recipients_file_not_found() {
    let result = read_recipients_from_file("/nonexistent/path/file.txt");
    assert!(result.is_err());
}

#[test]
fn read_recipients_empty_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("empty.txt");
    std::fs::File::create(&path).unwrap();
    let recips = read_recipients_from_file(&path).unwrap();
    assert!(recips.is_empty());
}

#[test]
fn read_identities_age_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identities.txt");
    let kp = generate_keypair().data.unwrap();
    let mut f = std::fs::File::create(&path).unwrap();
    writeln!(f, "# identity").unwrap();
    writeln!(f, "{}", kp.secret_key.as_str()).unwrap();
    drop(f);

    let ids = read_identities_from_file(&path).unwrap();
    assert_eq!(ids.len(), 1);
}

#[test]
fn read_identities_ssh_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ssh_identities.txt");
    std::fs::write(&path, common::TEST_RSA_SK).unwrap();

    let ids = read_identities_from_file(&path).unwrap();
    assert_eq!(ids.len(), 1);
}

#[test]
fn read_identities_encrypted_ssh_with_passphrase() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("enc_ssh.txt");
    std::fs::write(&path, common::TEST_ED25519_PASS_SK).unwrap();

    let result = read_identities_from_file(&path);
    assert!(result.is_err());

    let ids = read_identities_from_file_with_passphrase(&path, Some("passphrase")).unwrap();
    assert_eq!(ids.len(), 1);
}

#[test]
fn read_identities_mixed_age_and_ssh() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mixed.txt");
    let kp = generate_keypair().data.unwrap();
    let mut f = std::fs::File::create(&path).unwrap();
    writeln!(f, "{}", kp.secret_key.as_str()).unwrap();
    f.write_all(common::TEST_RSA_SK.as_bytes()).unwrap();
    f.write_all(b"\n").unwrap();
    drop(f);

    let ids = read_identities_from_file(&path).unwrap();
    assert_eq!(ids.len(), 2);
}