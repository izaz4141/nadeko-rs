//! Cookie names and builders shared by the auth routers.
//!
//! The app chooses the names and whether cookies are `Secure`; the shape
//! (`HttpOnly` JWT, readable CSRF, `HttpOnly` refresh) is shared.

use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use time::Duration;

#[derive(Debug, Clone, Copy)]
pub struct CookieNames {
    pub jwt: &'static str,
    pub csrf: &'static str,
    pub refresh: &'static str,
    /// Set `false` for plain-HTTP local development only.
    pub secure: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct SessionTokens<'a> {
    pub access_token: &'a str,
    pub csrf_token: &'a str,
    pub refresh_token: &'a str,
    pub expires_in: i64,
    pub refresh_expires_in: i64,
}

fn cookie(
    name: &'static str,
    value: &str,
    secure: bool,
    http_only: bool,
    max_age: i64,
) -> Cookie<'static> {
    Cookie::build((name, value))
        .path("/")
        .secure(secure)
        .http_only(http_only)
        .same_site(SameSite::Lax)
        .max_age(Duration::seconds(max_age))
        .build()
        .into_owned()
}

/// Adds the JWT and CSRF cookies used by the login and refresh endpoints.
pub fn build_jwt_cookies(
    jar: CookieJar,
    names: CookieNames,
    expires_in: i64,
    access_token: &str,
    csrf_token: &str,
) -> CookieJar {
    jar.add(cookie(
        names.jwt,
        access_token,
        names.secure,
        true,
        expires_in,
    ))
    .add(cookie(
        names.csrf,
        csrf_token,
        names.secure,
        false,
        expires_in,
    ))
}

/// Adds the full session: JWT, CSRF, and refresh token.
pub fn build_session_cookies(
    jar: CookieJar,
    names: CookieNames,
    session: &SessionTokens<'_>,
) -> CookieJar {
    jar.add(cookie(
        names.jwt,
        session.access_token,
        names.secure,
        true,
        session.expires_in,
    ))
    .add(cookie(
        names.csrf,
        session.csrf_token,
        names.secure,
        false,
        session.expires_in,
    ))
    .add(cookie(
        names.refresh,
        session.refresh_token,
        names.secure,
        true,
        session.refresh_expires_in,
    ))
}

/// Expires all three session cookies.
pub fn clear_session_cookies(jar: CookieJar, names: CookieNames) -> CookieJar {
    jar.add(cookie(names.jwt, "", names.secure, true, 0))
        .add(cookie(names.csrf, "", names.secure, false, 0))
        .add(cookie(names.refresh, "", names.secure, true, 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAMES: CookieNames = CookieNames {
        jwt: "app_jwt",
        csrf: "app_csrf",
        refresh: "app_refresh",
        secure: true,
    };

    #[test]
    fn session_sets_three_cookies_with_expected_flags() {
        let jar = build_session_cookies(
            CookieJar::new(),
            NAMES,
            &SessionTokens {
                access_token: "a",
                csrf_token: "c",
                refresh_token: "r",
                expires_in: 60,
                refresh_expires_in: 120,
            },
        );

        let jwt = jar.get(NAMES.jwt).expect("jwt");
        assert!(jwt.http_only().unwrap_or(false));
        assert_eq!(jwt.path(), Some("/"));
        assert_eq!(jwt.max_age(), Some(Duration::seconds(60)));

        let csrf = jar.get(NAMES.csrf).expect("csrf");
        assert!(!csrf.http_only().unwrap_or(false));

        let refresh = jar.get(NAMES.refresh).expect("refresh");
        assert!(refresh.http_only().unwrap_or(false));
        assert_eq!(refresh.max_age(), Some(Duration::seconds(120)));
    }

    #[test]
    fn clearing_expires_every_cookie() {
        let jar = clear_session_cookies(CookieJar::new(), NAMES);

        for name in [NAMES.jwt, NAMES.csrf, NAMES.refresh] {
            assert_eq!(
                jar.get(name).and_then(Cookie::max_age),
                Some(Duration::seconds(0)),
                "{name}",
            );
        }
    }
}
