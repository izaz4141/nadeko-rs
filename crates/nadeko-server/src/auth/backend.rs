//! Authentication backend seam.
//!
//! The shared server owns JWT encoding, cookie shape, and middleware. The app
//! owns *who* a principal is and *where* credentials live. That split is this
//! trait.

pub type KeyBytes = [u8; 32];
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("invalid credentials")]
    InvalidCredentials,
    #[error("unknown principal")]
    UnknownPrincipal,
    #[error("backend unavailable: {0}")]
    Backend(String),
    #[error("configuration error: {0}")]
    Config(String),
}

/// One authenticated identity, as the app models it.
///
/// The shared layer only needs an opaque subject string and an admin flag; it
/// never serialises the principal.
pub trait Principal: Clone + Send + Sync + 'static {
    fn subject(&self) -> &str;
}

impl Principal for String {
    fn subject(&self) -> &str {
        self
    }
}

#[allow(async_fn_in_trait)]
pub trait AuthBackend: Send + Sync + 'static {
    type Principal: Principal;

    /// Master key used to sign JWTs and encrypt secrets.
    fn master_key(&self) -> Result<KeyBytes, AuthError>;

    async fn verify_credentials(
        &self,
        user: &str,
        password: &str,
    ) -> Result<Option<Self::Principal>, AuthError>;

    async fn principal_from_subject(
        &self,
        subject: &str,
    ) -> Result<Option<Self::Principal>, AuthError>;

    async fn principal_from_api_key(&self, key: &str)
    -> Result<Option<Self::Principal>, AuthError>;

    async fn is_admin(&self, principal: &Self::Principal) -> bool;

    async fn store_refresh_token(&self, _token: &str, _subject: &str) -> Result<(), AuthError> {
        Ok(())
    }

    async fn load_refresh_token(&self, _token: &str) -> Result<Option<String>, AuthError> {
        Ok(None)
    }

    async fn revoke_refresh_token(&self, _token: &str) -> Result<(), AuthError> {
        Ok(())
    }
}

/// Convenience alias for the app's concrete backend type.
pub type BackendResult<T> = Result<T, AuthError>;
