//! Auth middleware: API-key and JWT/CSRF authentication over [`AuthBackend`].
//!
//! The shared layer resolves a request to a [`Principal`] and inserts it as an
//! axum `Extension`; handlers only see the app's own principal type.

use std::sync::Arc;

use axum::{
    body::Body,
    extract::{FromRequestParts, Query, Request, State},
    http::StatusCode,
    middleware::Next,
    response::Response,
};
use axum_extra::extract::CookieJar;
use serde::Deserialize;
use subtle::ConstantTimeEq;

use super::backend::{AuthBackend, AuthError};
use super::jwt::{validate_jwt_request, validate_jwt_token};
use crate::cookies::CookieNames;

/// Everything the middleware needs: the app's backend and its cookie names.
pub struct AuthState<B: AuthBackend> {
    backend: Arc<B>,
    cookies: CookieNames,
}

impl<B: AuthBackend> Clone for AuthState<B> {
    fn clone(&self) -> Self {
        Self {
            backend: Arc::clone(&self.backend),
            cookies: self.cookies,
        }
    }
}

impl<B: AuthBackend> AuthState<B> {
    pub fn new(backend: Arc<B>, cookies: CookieNames) -> Self {
        Self { backend, cookies }
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn cookies(&self) -> CookieNames {
        self.cookies
    }
}

pub(crate) fn secure_compare(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

fn internal(error: AuthError) -> StatusCode {
    tracing::error!("auth backend failed: {error}");
    StatusCode::INTERNAL_SERVER_ERROR
}

async fn authenticate<B: AuthBackend>(
    auth: &AuthState<B>,
    req: Request<Body>,
) -> Result<(Request<Body>, B::Principal), StatusCode> {
    let (mut parts, body) = req.into_parts();

    if let Some(key) = parts
        .headers
        .get("X-API-Key")
        .and_then(|value| value.to_str().ok())
        && let Some(principal) = auth
            .backend()
            .principal_from_api_key(key)
            .await
            .map_err(internal)?
    {
        return Ok((Request::from_parts(parts, body), principal));
    }

    let jar = CookieJar::from_request_parts(&mut parts, &())
        .await
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    let claims =
        validate_jwt_request(auth, &jar, &parts.headers).map_err(|_| StatusCode::UNAUTHORIZED)?;
    let principal = auth
        .backend()
        .principal_from_subject(&claims.sub)
        .await
        .map_err(internal)?
        .ok_or(StatusCode::UNAUTHORIZED)?;

    Ok((Request::from_parts(parts, body), principal))
}

/// Accepts an `X-API-Key` header or a JWT cookie plus `X-CSRF-Token` header.
pub async fn check_api_key<B: AuthBackend>(
    State(auth): State<AuthState<B>>,
    req: Request<Body>,
    next: Next,
) -> Result<Response, StatusCode> {
    let (mut req, principal) = authenticate(&auth, req).await?;
    req.extensions_mut().insert(principal);
    Ok(next.run(req).await)
}

/// [`check_api_key`] under a name that reads better on protected routes.
pub async fn require_auth<B: AuthBackend>(
    state: State<AuthState<B>>,
    req: Request<Body>,
    next: Next,
) -> Result<Response, StatusCode> {
    check_api_key(state, req, next).await
}

/// Authenticates the request and requires [`AuthBackend::is_admin`].
pub async fn require_admin<B: AuthBackend>(
    State(auth): State<AuthState<B>>,
    req: Request<Body>,
    next: Next,
) -> Result<Response, StatusCode> {
    let (mut req, principal) = authenticate(&auth, req).await?;
    if !auth.backend().is_admin(&principal).await {
        return Err(StatusCode::FORBIDDEN);
    }
    req.extensions_mut().insert(principal);
    Ok(next.run(req).await)
}

#[derive(Deserialize)]
pub struct AuthQuery {
    pub token: String,
}

/// The validated `token` query value, for handlers that must embed it.
#[derive(Clone)]
pub struct QueryToken(pub String);

/// Authenticates with `?token=<JWT>`, for clients that cannot set headers.
pub async fn auth_query<B: AuthBackend>(
    State(auth): State<AuthState<B>>,
    req: Request<Body>,
    next: Next,
) -> Result<Response, StatusCode> {
    let Query(params) =
        Query::<AuthQuery>::try_from_uri(req.uri()).map_err(|_| StatusCode::UNAUTHORIZED)?;
    let data = validate_jwt_token(&auth, &params.token).map_err(|_| StatusCode::UNAUTHORIZED)?;
    let principal = auth
        .backend()
        .principal_from_subject(&data.claims.sub)
        .await
        .map_err(internal)?
        .ok_or(StatusCode::UNAUTHORIZED)?;

    let mut req = req;
    req.extensions_mut().insert(QueryToken(params.token));
    req.extensions_mut().insert(principal);
    Ok(next.run(req).await)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::jwt::{
        create_jwt_response, create_session_response, refresh_session, revoke_refresh_token,
        validate_jwt_request,
    };
    use axum::http::{HeaderMap, HeaderValue};
    use axum_extra::extract::cookie::{Cookie, CookieJar};
    use nadeko_core::master_key::{KeyBytes, MasterKey, MasterKeySlot};
    use std::sync::Mutex;

    const COOKIES: CookieNames = CookieNames {
        jwt: "app_jwt",
        csrf: "app_csrf",
        refresh: "app_refresh",
        secure: false,
    };

    struct FakeBackend {
        key: MasterKeySlot,
        refresh: Mutex<Vec<(String, String)>>,
    }

    impl FakeBackend {
        fn with_byte(byte: u8) -> Self {
            let slot = MasterKeySlot::new();
            let hex = format!("{byte:02x}").repeat(32);
            slot.set(MasterKey::from_hex(&hex).expect("valid key"))
                .expect("empty slot");
            Self {
                key: slot,
                refresh: Mutex::new(Vec::new()),
            }
        }
    }

    impl AuthBackend for FakeBackend {
        type Principal = String;

        fn master_key(&self) -> Result<KeyBytes, AuthError> {
            self.key
                .bytes()
                .map_err(|error| AuthError::Config(error.to_string()))
        }

        async fn verify_credentials(
            &self,
            user: &str,
            password: &str,
        ) -> Result<Option<Self::Principal>, AuthError> {
            Ok((user == "admin" && password == "secret").then(|| user.to_string()))
        }

        async fn principal_from_subject(
            &self,
            subject: &str,
        ) -> Result<Option<Self::Principal>, AuthError> {
            Ok((subject == "admin").then(|| subject.to_string()))
        }

        async fn principal_from_api_key(
            &self,
            key: &str,
        ) -> Result<Option<Self::Principal>, AuthError> {
            Ok((key == "api-key").then(|| "admin".to_string()))
        }

        async fn is_admin(&self, principal: &Self::Principal) -> bool {
            principal == "admin"
        }

        async fn store_refresh_token(&self, token: &str, subject: &str) -> Result<(), AuthError> {
            self.refresh
                .lock()
                .expect("refresh lock")
                .push((token.to_string(), subject.to_string()));
            Ok(())
        }

        async fn load_refresh_token(&self, token: &str) -> Result<Option<String>, AuthError> {
            Ok(self
                .refresh
                .lock()
                .expect("refresh lock")
                .iter()
                .find(|(stored, _)| stored == token)
                .map(|(_, subject)| subject.clone()))
        }

        async fn revoke_refresh_token(&self, token: &str) -> Result<(), AuthError> {
            self.refresh
                .lock()
                .expect("refresh lock")
                .retain(|(stored, _)| stored != token);
            Ok(())
        }
    }

    fn state(backend: FakeBackend) -> AuthState<FakeBackend> {
        AuthState::new(Arc::new(backend), COOKIES)
    }

    #[test]
    fn state_exposes_backend_and_cookie_names() {
        let auth = state(FakeBackend::with_byte(0x11));
        assert_eq!(auth.cookies().jwt, "app_jwt");
        assert!(auth.backend().master_key().is_ok());
    }

    #[test]
    fn constant_time_compare_matches_only_equal_strings() {
        assert!(secure_compare("abc", "abc"));
        assert!(!secure_compare("abc", "abd"));
        assert!(!secure_compare("abc", "ab"));
    }

    #[test]
    fn jwt_response_round_trips_through_the_backend_key() {
        let auth = state(FakeBackend::with_byte(0x11));
        let response = create_jwt_response(&auth, &"admin".to_string()).expect("token");
        let decoded = validate_jwt_token(&auth, response.access_token.expose()).expect("valid");

        assert_eq!(decoded.claims.sub, "admin");
        assert_eq!(decoded.claims.csrf, *response.csrf_token.expose());
    }

    #[test]
    fn token_signed_with_another_key_is_rejected() {
        let signing = state(FakeBackend::with_byte(0x11));
        let response = create_jwt_response(&signing, &"admin".to_string()).expect("token");

        let other = state(FakeBackend::with_byte(0x22));
        assert!(validate_jwt_token(&other, response.access_token.expose()).is_err());
    }

    fn csrf_headers(token: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-csrf-token",
            HeaderValue::from_str(token).expect("header"),
        );
        headers
    }

    #[test]
    fn jwt_request_accepts_a_matching_csrf_header() {
        let auth = state(FakeBackend::with_byte(0x11));
        let response = create_jwt_response(&auth, &"admin".to_string()).expect("token");
        let jar = CookieJar::new().add(Cookie::new(
            "app_jwt",
            response.access_token.expose().clone(),
        ));

        let claims = validate_jwt_request(&auth, &jar, &csrf_headers(response.csrf_token.expose()))
            .expect("valid request");
        assert_eq!(claims.sub, "admin");
    }

    #[test]
    fn jwt_request_rejects_a_mismatched_csrf_header() {
        let auth = state(FakeBackend::with_byte(0x11));
        let response = create_jwt_response(&auth, &"admin".to_string()).expect("token");
        let jar = CookieJar::new().add(Cookie::new(
            "app_jwt",
            response.access_token.expose().clone(),
        ));

        assert!(validate_jwt_request(&auth, &jar, &csrf_headers("wrong")).is_err());
    }

    #[test]
    fn jwt_request_requires_the_cookie() {
        let auth = state(FakeBackend::with_byte(0x11));
        let response = create_jwt_response(&auth, &"admin".to_string()).expect("token");

        assert!(
            validate_jwt_request(
                &auth,
                &CookieJar::new(),
                &csrf_headers(response.csrf_token.expose())
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn refresh_tokens_are_stored_loaded_and_revoked() {
        let auth = state(FakeBackend::with_byte(0x11));
        let principal = "admin".to_string();

        let session = create_session_response(&auth, &principal)
            .await
            .expect("session");
        let token = session.refresh_token.expose().clone();

        assert_eq!(
            auth.backend()
                .load_refresh_token(&token)
                .await
                .expect("load"),
            Some("admin".to_string())
        );

        let refreshed = refresh_session(&auth, &token)
            .await
            .expect("refresh")
            .expect("session");
        assert_eq!(refreshed.refresh_token.expose(), &token);

        revoke_refresh_token(&auth, &token).await.expect("revoke");
        assert_eq!(
            auth.backend()
                .load_refresh_token(&token)
                .await
                .expect("load"),
            None
        );
    }

    #[tokio::test]
    async fn refresh_session_rejects_unknown_tokens() {
        let auth = state(FakeBackend::with_byte(0x11));
        let result = refresh_session(&auth, "missing")
            .await
            .expect("no backend error");
        assert!(result.is_none());
    }

    fn guarded_router(auth: AuthState<FakeBackend>) -> axum::Router {
        use axum::{Extension, routing::get};

        axum::Router::new()
            .route(
                "/private",
                get(|Extension(principal): Extension<String>| async move { principal }),
            )
            .route_layer(axum::middleware::from_fn_with_state(
                auth,
                check_api_key::<FakeBackend>,
            ))
    }

    async fn status(router: axum::Router, request: Request<Body>) -> StatusCode {
        use tower::ServiceExt;

        router.oneshot(request).await.expect("response").status()
    }

    #[tokio::test]
    async fn middleware_accepts_an_api_key_header() {
        let request = Request::builder()
            .uri("/private")
            .header("X-API-Key", "api-key")
            .body(Body::empty())
            .expect("request");

        let status = status(guarded_router(state(FakeBackend::with_byte(0x11))), request).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn middleware_accepts_a_jwt_and_csrf_pair() {
        let auth = state(FakeBackend::with_byte(0x11));
        let response = create_jwt_response(&auth, &"admin".to_string()).expect("token");
        let cookie = format!("{}={}", auth.cookies().jwt, response.access_token.expose());

        let request = Request::builder()
            .uri("/private")
            .header("Cookie", cookie)
            .header("X-CSRF-Token", response.csrf_token.expose())
            .body(Body::empty())
            .expect("request");

        let status = status(guarded_router(auth), request).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn middleware_rejects_anonymous_requests() {
        let request = Request::builder()
            .uri("/private")
            .body(Body::empty())
            .expect("request");

        let status = status(guarded_router(state(FakeBackend::with_byte(0x11))), request).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn middleware_rejects_a_wrong_api_key() {
        let request = Request::builder()
            .uri("/private")
            .header("X-API-Key", "nope")
            .body(Body::empty())
            .expect("request");

        let status = status(guarded_router(state(FakeBackend::with_byte(0x11))), request).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
}
