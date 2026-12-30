//! Transport-agnostic application error classification.

use std::borrow::Cow;
use std::fmt;

/// Coarse error category that maps to an HTTP status in `nadeko-server`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    BadRequest,
    Unauthorized,
    Forbidden,
    NotFound,
    Conflict,
    UnprocessableEntity,
    TooManyRequests,
    Internal,
    ServiceUnavailable,
}

impl ErrorKind {
    pub const fn default_code(self) -> &'static str {
        match self {
            Self::BadRequest => "bad_request",
            Self::Unauthorized => "unauthorized",
            Self::Forbidden => "forbidden",
            Self::NotFound => "not_found",
            Self::Conflict => "conflict",
            Self::UnprocessableEntity => "unprocessable_entity",
            Self::TooManyRequests => "too_many_requests",
            Self::Internal => "internal",
            Self::ServiceUnavailable => "service_unavailable",
        }
    }
}

/// Classified error with a client-visible code, message, and optional cause.
#[derive(Debug)]
pub struct AppError {
    kind: ErrorKind,
    code: Cow<'static, str>,
    message: String,
    source: Option<anyhow::Error>,
}

impl AppError {
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            code: Cow::Borrowed(kind.default_code()),
            message: message.into(),
            source: None,
        }
    }

    pub fn with_code(mut self, code: impl Into<Cow<'static, str>>) -> Self {
        self.code = code.into();
        self
    }

    pub fn caused_by(
        kind: ErrorKind,
        message: impl Into<String>,
        source: impl Into<anyhow::Error>,
    ) -> Self {
        Self {
            kind,
            code: Cow::Borrowed(kind.default_code()),
            message: message.into(),
            source: Some(source.into()),
        }
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::BadRequest, message)
    }

    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Unauthorized, message)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Forbidden, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::NotFound, message)
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Conflict, message)
    }

    pub fn unprocessable_entity(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::UnprocessableEntity, message)
    }

    pub fn too_many_requests(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::TooManyRequests, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Internal, message)
    }

    pub fn service_unavailable(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::ServiceUnavailable, message)
    }

    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    pub fn code(&self) -> &str {
        &self.code
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for AppError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_ref()
            .map(|e| e.as_ref() as &(dyn std::error::Error + 'static))
    }
}

impl From<anyhow::Error> for AppError {
    fn from(e: anyhow::Error) -> Self {
        Self {
            kind: ErrorKind::Internal,
            code: Cow::Borrowed(ErrorKind::Internal.default_code()),
            message: "internal server error".to_owned(),
            source: Some(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_codes_match_kinds() {
        assert_eq!(ErrorKind::BadRequest.default_code(), "bad_request");
        assert_eq!(ErrorKind::Unauthorized.default_code(), "unauthorized");
        assert_eq!(ErrorKind::Forbidden.default_code(), "forbidden");
        assert_eq!(ErrorKind::NotFound.default_code(), "not_found");
        assert_eq!(ErrorKind::Conflict.default_code(), "conflict");
        assert_eq!(
            ErrorKind::UnprocessableEntity.default_code(),
            "unprocessable_entity"
        );
        assert_eq!(
            ErrorKind::TooManyRequests.default_code(),
            "too_many_requests"
        );
        assert_eq!(ErrorKind::Internal.default_code(), "internal");
        assert_eq!(
            ErrorKind::ServiceUnavailable.default_code(),
            "service_unavailable"
        );
    }

    #[test]
    fn custom_code_overrides_default() {
        let error = AppError::not_found("missing").with_code("track_not_found");
        assert_eq!(error.kind(), ErrorKind::NotFound);
        assert_eq!(error.code(), "track_not_found");
        assert_eq!(error.message(), "missing");
        assert_eq!(error.to_string(), "missing");
    }

    #[test]
    fn anyhow_errors_become_internal() {
        let error = AppError::from(anyhow::anyhow!("database down"));
        assert_eq!(error.kind(), ErrorKind::Internal);
        assert_eq!(error.code(), "internal");
        assert_eq!(error.message(), "internal server error");
        let source = std::error::Error::source(&error).expect("source retained");
        assert_eq!(source.to_string(), "database down");
    }
}
