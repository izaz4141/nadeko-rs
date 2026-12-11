pub mod backend;
pub mod jwt;
pub mod middleware;

pub use backend::{AuthBackend, AuthError, BackendResult, Principal};
pub use jwt::{
    JWT_ALGORITHM, JWT_EXPIRY_HOURS, JwtClaims, JwtResponse, REFRESH_EXPIRY_DAYS, SessionResponse,
    create_jwt_response, create_session_response, refresh_session, refresh_token_user,
    revoke_refresh_token, validate_jwt_request, validate_jwt_token,
};
pub use middleware::{
    AuthState, QueryToken, auth_query, check_api_key, require_admin, require_auth,
};
