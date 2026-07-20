use librage::*;

#[test]
fn keygen_data_format() {
    let res = generate_keypair();
    assert!(res.success);
    let kp = res.data.unwrap();
    assert!(kp.public_key.starts_with("age1"));
    assert!(kp.secret_key.as_str().contains("AGE-SECRET-KEY-1"));
}

#[test]
fn response_ok_json() {
    let res = LibrageResponse::ok("hello".to_string());
    let json = res.to_json();
    assert!(json.contains("\"success\":true"));
    assert!(json.contains("\"data\":\"hello\""));
}

#[test]
fn response_err_json() {
    let res: LibrageResponse<()> = LibrageResponse::err(ErrorBody::new("TEST", "msg"));
    let json = res.to_json();
    assert!(json.contains("\"success\":false"));
    assert!(json.contains("\"code\":\"TEST\""));
}

#[test]
fn encrypt_output_armored_string() {
    let out = EncryptOutput::new(b"AGE ENCRYPTED FILE\n...".to_vec(), true);
    assert!(out.as_string().contains("AGE ENCRYPTED FILE"));
}

#[test]
fn encrypt_output_binary_hex() {
    let out = EncryptOutput::new(vec![0, 1, 2], false);
    assert_eq!(out.as_string(), "000102");
}

#[test]
fn decrypt_output_as_string() {
    let out = DecryptOutput::new(b"hello".to_vec());
    assert_eq!(out.as_string(), "hello");
}
