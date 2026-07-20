use serde::Serialize;
use zeroize::Zeroizing;

#[derive(Serialize)]
pub struct LibrageResponse<T: Serialize> {
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorBody>,
}

#[derive(Serialize)]
pub struct ErrorBody {
    pub code: String,
    pub message: String,
}

#[derive(Serialize)]
pub struct KeyGenData {
    pub public_key: String,
    pub secret_key: Zeroizing<String>,
}

impl<T: Serialize> From<Result<T, crate::handler::error::LibrageError>> for LibrageResponse<T> {
    fn from(result: Result<T, crate::handler::error::LibrageError>) -> Self {
        match result {
            Ok(data) => LibrageResponse {
                success: true,
                data: Some(data),
                error: None,
            },
            Err(e) => LibrageResponse {
                success: false,
                data: None,
                error: Some(e.to_body()),
            },
        }
    }
}
