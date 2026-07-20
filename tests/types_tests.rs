use librage::*;

#[test]
fn test_keygen_data_format() {
    let kp = generate_keypair().unwrap();
    assert!(kp.public_key.starts_with("age1"));
    assert!(kp.secret_key.as_str().contains("AGE-SECRET-KEY-1"));
}

#[test]
fn test_keygen_json_format() {
    let json = generate_keypair_json().unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["success"], true);
    let data = &parsed["data"];
    assert!(data["public_key"].as_str().unwrap().starts_with("age1"));
    assert!(
        data["secret_key"]
            .as_str()
            .unwrap()
            .contains("AGE-SECRET-KEY-1")
    );
}

#[test]
fn test_response_error_format() {
    let err = LibrageError::InvalidPublicKey("bad".into());
    let response: LibrageResponse<()> = Err(err).into();
    assert!(!response.success);
    assert!(response.data.is_none());
    let error = response.error.unwrap();
    assert_eq!(error.code, "INVALID_PUBLIC_KEY");
    assert!(
        error.message.contains("bad"),
        "Pesan error harus mengandung 'bad': {}",
        error.message
    );
}

#[test]
fn test_response_success_format() {
    let response: LibrageResponse<String> = Ok("hello".to_string()).into();
    assert!(response.success);
    assert_eq!(response.data, Some("hello".to_string()));
    assert!(response.error.is_none());
}
