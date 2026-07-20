use librage::*;
use std::io::Write;

#[test]
fn test_read_recipients_from_file() {
    let dir = tempfile::tempdir().unwrap();
    let file_path = dir.path().join("recipients.txt");
    let mut file = std::fs::File::create(&file_path).unwrap();
    writeln!(file, "# comment").unwrap();
    writeln!(
        file,
        "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"
    )
    .unwrap();
    writeln!(
        file,
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHsKLqeplhpW+uObz5dvMgjz1OxfM/XXUB+VHtZ6isGN"
    )
    .unwrap();
    drop(file);

    let recipients = read_recipients_from_file(&file_path).unwrap();
    assert_eq!(recipients.len(), 2);
    assert!(recipients[0].starts_with("age1"));
    assert!(recipients[1].starts_with("ssh-ed25519"));
}

#[test]
fn test_read_identities_from_file() {
    let dir = tempfile::tempdir().unwrap();
    let file_path = dir.path().join("identities.txt");
    // Tulis identity age
    let kp = generate_keypair().unwrap();
    let mut file = std::fs::File::create(&file_path).unwrap();
    writeln!(file, "# identity file").unwrap();
    writeln!(file, "{}", kp.secret_key.as_str()).unwrap();
    drop(file);

    let identities = read_identities_from_file(&file_path).unwrap();
    assert_eq!(identities.len(), 1);
}
