use librage::*;

#[test]
fn parse_tag_recipient_valid() {
    let res = encrypt_with_tag(b"test", "age1tagrecipient...");
    assert!(!res.success);
}

#[test]
fn parse_tag_identity_valid() {
    let res = encrypt_with_tag(b"dummy", "AGE-SECRET-TAG-1...");
    assert!(!res.success);
}
