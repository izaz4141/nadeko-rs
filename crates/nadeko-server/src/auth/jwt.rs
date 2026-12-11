//! JWT issuance and validation over the app's [`AuthBackend`].
//!
//! Tokens are signed with the app's master key, so no separate JWT secret has
//! to be stored or rotated.

use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::HeaderMap;
use axum_extra::extract::CookieJar;
use jsonwebtoken::{Algorithm, Header, TokenData, Validation};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use nadeko_core::redacted::Redacted;

use super::backend::{AuthBackend, AuthError, Principal};
use super::middleware::{AuthState, secure_compare};

pub const JWT_ALGORITHM: Algorithm = Algorithm::HS256;
pub const JWT_EXPIRY_HOURS: u64 = 3;
pub const REFRESH_EXPIRY_DAYS: u64 = 14;
const SECONDS_PER_DAY: u64 = 86_400;

#[derive(Serialize, Deserialize, Clone)]
pub struct JwtClaims {
    pub sub: String,
    pub exp: u64,
    pub csrf: String,
    pub iat: u64,
}

#[derive(Serialize, Deserialize)]
pub struct JwtResponse {
    pub access_token: Redacted<String>,
    pub csrf_token: Redacted<String>,
    pub expires_in: u64,
}

#[derive(Serialize, Deserialize, ToSchema)]
pub struct SessionResponse {
    #[schema(value_type = String)]
    pub access_token: Redacted<String>,
    #[schema(value_type = String)]
    pub csrf_token: Redacted<String>,
    pub expires_in: u64,
    #[schema(value_type = String)]
    pub refresh_token: Redacted<String>,
    pub refresh_expires_in: u64,
}

fn token_error(error: jsonwebtoken::errors::Error) -> AuthError {
    AuthError::Token(error.to_string())
}

fn get_current_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn get_expiry_timestamp() -> u64 {
    get_current_timestamp() + (JWT_EXPIRY_HOURS * 3600)
}

fn create_csrf_token() -> String {
    uuid::Uuid::new_v4().to_string()
}

fn new_refresh_token() -> String {
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

fn sign<B: AuthBackend>(auth: &AuthState<B>, claims: &JwtClaims) -> Result<String, AuthError> {
    auth.backend()
        .master_key()?
        .jwt_encode(&Header::new(JWT_ALGORITHM), claims)
        .map_err(token_error)
}

/// Issues an access token and the CSRF token that must accompany it.
pub fn create_jwt_response<B: AuthBackend>(
    auth: &AuthState<B>,
    principal: &B::Principal,
) -> Result<JwtResponse, AuthError> {
    let csrf = create_csrf_token();
    let claims = JwtClaims {
        sub: principal.subject().to_string(),
        exp: get_expiry_timestamp(),
        csrf: csrf.clone(),
        iat: get_current_timestamp(),
    };
    let access_token = sign(auth, &claims)?;

    Ok(JwtResponse {
        access_token: access_token.into(),
        csrf_token: csrf.into(),
        expires_in: JWT_EXPIRY_HOURS * 3600,
    })
}

/// Verifies the signature and expiry of `token`.
pub fn validate_jwt_token<B: AuthBackend>(
    auth: &AuthState<B>,
    token: &str,
) -> Result<TokenData<JwtClaims>, AuthError> {
    let mut validation = Validation::new(JWT_ALGORITHM);
    validation.validate_exp = true;

    auth.backend()
        .master_key()?
        .jwt_decode::<JwtClaims>(token, &validation)
        .map_err(token_error)
}

/// Reads the JWT cookie and checks the `X-CSRF-Token` header against it.
pub fn validate_jwt_request<B: AuthBackend>(
    auth: &AuthState<B>,
    jar: &CookieJar,
    headers: &HeaderMap,
) -> Result<JwtClaims, AuthError> {
    let jwt = jar
        .get(auth.cookies().jwt)
        .ok_or_else(|| AuthError::Token("missing JWT cookie".to_string()))?;
    let csrf = headers
        .get("x-csrf-token")
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| AuthError::Token("missing CSRF header".to_string()))?;

    let claims = validate_jwt_token(auth, jwt.value())?.claims;
    if !secure_compare(&claims.csrf, csrf) {
        return Err(AuthError::Token("CSRF token mismatch".to_string()));
    }

    Ok(claims)
}

/// Issues an access token plus a stored refresh token.
///
/// Only meaningful when the backend overrides
/// [`AuthBackend::store_refresh_token`].
pub async fn create_session_response<B: AuthBackend>(
    auth: &AuthState<B>,
    principal: &B::Principal,
) -> Result<SessionResponse, AuthError> {
    let JwtResponse {
        access_token,
        csrf_token,
        expires_in,
    } = create_jwt_response(auth, principal)?;
    let refresh_token = new_refresh_token();
    auth.backend()
        .store_refresh_token(&refresh_token, principal.subject())
        .await?;

    Ok(SessionResponse {
        access_token,
        csrf_token,
        expires_in,
        refresh_token: refresh_token.into(),
        refresh_expires_in: REFRESH_EXPIRY_DAYS * SECONDS_PER_DAY,
    })
}

/// Exchanges a live refresh token for a new access token.
pub async fn refresh_session<B: AuthBackend>(
    auth: &AuthState<B>,
    token: &str,
) -> Result<Option<SessionResponse>, AuthError> {
    let Some(subject) = auth.backend().load_refresh_token(token).await? else {
        return Ok(None);
    };
    let Some(principal) = auth.backend().principal_from_subject(&subject).await? else {
        return Ok(None);
    };

    let JwtResponse {
        access_token,
        csrf_token,
        expires_in,
    } = create_jwt_response(auth, &principal)?;

    Ok(Some(SessionResponse {
        access_token,
        csrf_token,
        expires_in,
        refresh_token: Redacted::new(token.to_string()),
        refresh_expires_in: REFRESH_EXPIRY_DAYS * SECONDS_PER_DAY,
    }))
}

pub async fn revoke_refresh_token<B: AuthBackend>(
    auth: &AuthState<B>,
    token: &str,
) -> Result<(), AuthError> {
    auth.backend().revoke_refresh_token(token).await
}

/// Resolves a live refresh token to its subject without extending it.
pub async fn refresh_token_user<B: AuthBackend>(
    auth: &AuthState<B>,
    token: &str,
) -> Result<Option<String>, AuthError> {
    auth.backend().load_refresh_token(token).await
}
