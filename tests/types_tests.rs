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
fn keygen_json_serialization() {
    let res = generate_keypair();
    let json = res.to_json();
    assert!(json.contains("\"success\":true"));
    assert!(json.contains("\"public_key\":\"age1"));
}

#[test]
fn response_ok() {
    let res = LibrageResponse::ok(42);
    assert!(res.success);
    assert_eq!(res.data, Some(42));
    assert!(res.error.is_none());
}

#[test]
fn response_err() {
    let res: LibrageResponse<()> = LibrageResponse::err(ErrorBody::new("E001", "test error"));
    assert!(!res.success);
    assert!(res.data.is_none());
    let err = res.error.unwrap();
    assert_eq!(err.code, "E001");
    assert_eq!(err.message, "test error");
}

#[test]
fn response_to_json_success() {
    let res = LibrageResponse::ok("hello".to_string());
    let json = res.to_json();
    assert!(json.contains("\"success\":true"));
    assert!(json.contains("\"data\":\"hello\""));
}

#[test]
fn response_to_json_error() {
    let res: LibrageResponse<()> = LibrageResponse::err(ErrorBody::new("TEST", "msg"));
    let json = res.to_json();
    assert!(json.contains("\"success\":false"));
    assert!(json.contains("\"code\":\"TEST\""));
    assert!(json.contains("\"message\":\"msg\""));
}

#[test]
fn response_from_result_ok() {
    let res: LibrageResponse<String> = Ok("works".to_string()).into();
    assert!(res.success);
    assert_eq!(res.data.unwrap(), "works");
}

#[test]
fn response_from_result_err() {
    let err = LibrageError::InvalidInput("bad".into());
    let res: LibrageResponse<()> = Err(err).into();
    assert!(!res.success);
    assert_eq!(res.error.unwrap().code, "INVALID_INPUT");
}

#[test]
fn encrypt_output_armored_string() {
    let out = EncryptOutput::new(b"-----BEGIN AGE ENCRYPTED FILE-----\n...".to_vec(), true);
    assert!(out.armored);
    assert!(out.as_string().contains("BEGIN AGE ENCRYPTED FILE"));
}

#[test]
fn encrypt_output_binary_string_is_hex() {
    let out = EncryptOutput::new(vec![0xDE, 0xAD, 0xBE, 0xEF], false);
    assert!(!out.armored);
    assert_eq!(out.as_string(), "deadbeef");
}

#[test]
fn encrypt_output_empty_binary() {
    let out = EncryptOutput::new(vec![], false);
    assert_eq!(out.as_string(), "");
}

#[test]
fn decrypt_output_as_string_utf8() {
    let out = DecryptOutput::new(b"hello world".to_vec());
    assert_eq!(out.as_string(), "hello world");
}

#[test]
fn decrypt_output_as_bytes() {
    let data = vec![1, 2, 3, 4, 5];
    let out = DecryptOutput::new(data.clone());
    assert_eq!(out.as_bytes(), &data);
}

#[test]
fn decrypt_output_empty() {
    let out = DecryptOutput::new(vec![]);
    assert_eq!(out.as_string(), "");
    assert_eq!(out.as_bytes(), b"");
}

#[test]
fn error_body_new() {
    let body = ErrorBody::new("CODE", "message");
    assert_eq!(body.code, "CODE");
    assert_eq!(body.message, "message");
}

#[test]
fn error_body_json_serialization() {
    let body = ErrorBody::new("E001", "something wrong");
    let json = serde_json::to_string(&body).unwrap();
    assert!(json.contains("\"code\":\"E001\""));
    assert!(json.contains("\"message\":\"something wrong\""));
}
