use librage::*;

#[test]
fn tag_recipient_invalid() {
    let res = encrypt_with_tag(b"test", "age1tagrecipient...");
    assert!(!res.success);
}

#[test]
fn tagpq_recipient_invalid() {
    let res = encrypt_with_tagpq(b"test", "age1tagpqrecipient...");
    assert!(!res.success);
}
