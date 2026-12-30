//! Axum rendering for [`nadeko_core::error::AppError`].

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use nadeko_core::{
    error::{AppError, ErrorKind},
    scrubber,
};

/// Newtype bridging a classified error to an HTTP response.
#[derive(Debug)]
pub struct ApiError(pub AppError);

impl ApiError {
    pub fn new(error: AppError) -> Self {
        Self(error)
    }

    pub fn kind(&self) -> ErrorKind {
        self.0.kind()
    }

    pub fn code(&self) -> &str {
        self.0.code()
    }

    pub fn message(&self) -> &str {
        self.0.message()
    }

    pub fn status_code(&self) -> StatusCode {
        status_code(self.0.kind())
    }
}

impl From<AppError> for ApiError {
    fn from(error: AppError) -> Self {
        Self(error)
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(error: anyhow::Error) -> Self {
        Self(error.into())
    }
}

/// Maps an [`ErrorKind`] to its HTTP status code.
pub fn status_code(kind: ErrorKind) -> StatusCode {
    match kind {
        ErrorKind::BadRequest => StatusCode::BAD_REQUEST,
        ErrorKind::Unauthorized => StatusCode::UNAUTHORIZED,
        ErrorKind::Forbidden => StatusCode::FORBIDDEN,
        ErrorKind::NotFound => StatusCode::NOT_FOUND,
        ErrorKind::Conflict => StatusCode::CONFLICT,
        ErrorKind::UnprocessableEntity => StatusCode::UNPROCESSABLE_ENTITY,
        ErrorKind::TooManyRequests => StatusCode::TOO_MANY_REQUESTS,
        ErrorKind::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        ErrorKind::ServiceUnavailable => StatusCode::SERVICE_UNAVAILABLE,
    }
}

pub type ApiResult<T> = Result<T, ApiError>;

fn diagnostic(error: &AppError) -> String {
    let mut message = error.to_string();
    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    message
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = status_code(self.0.kind());
        if status.is_server_error() {
            let message = diagnostic(&self.0);
            let error = scrubber::scrub(&message);
            tracing::error!(error = %error, "request failed with server error");
        }
        let body = Json(serde_json::json!({
            "error": self.0.message(),
            "code": self.0.code(),
        }));
        (status, body).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_codes_match_kinds() {
        assert_eq!(status_code(ErrorKind::BadRequest), StatusCode::BAD_REQUEST);
        assert_eq!(
            status_code(ErrorKind::Unauthorized),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(status_code(ErrorKind::Forbidden), StatusCode::FORBIDDEN);
        assert_eq!(status_code(ErrorKind::NotFound), StatusCode::NOT_FOUND);
        assert_eq!(status_code(ErrorKind::Conflict), StatusCode::CONFLICT);
        assert_eq!(
            status_code(ErrorKind::UnprocessableEntity),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            status_code(ErrorKind::TooManyRequests),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            status_code(ErrorKind::Internal),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            status_code(ErrorKind::ServiceUnavailable),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[test]
    fn server_diagnostic_includes_cause_chain_and_scrubs_secrets() {
        let error = AppError::caused_by(
            ErrorKind::Internal,
            "query failed",
            anyhow::anyhow!("token=secret leaked"),
        );
        let message = diagnostic(&error);
        let rendered = scrubber::scrub(&message);
        assert!(rendered.contains("query failed"), "got: {rendered}");
        assert!(rendered.contains("token=[REDACTED]"), "got: {rendered}");
        assert!(!rendered.contains("secret"));
    }

    #[test]
    fn api_error_exposes_error_fields() {
        let error = ApiError::from(AppError::forbidden("no").with_code("read_only"));
        assert_eq!(error.kind(), ErrorKind::Forbidden);
        assert_eq!(error.status_code(), StatusCode::FORBIDDEN);
        assert_eq!(error.code(), "read_only");
        assert_eq!(error.message(), "no");
    }
}
