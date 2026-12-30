# nadeko-rs

Shared Rust framework for Nadeko apps.

The workspace owns **mechanism**; each app owns **policy**. There are no app
settings, database handles, domain DTOs, or `rinf` signals here.

## Crates

### `nadeko-core`

App-agnostic primitives:

- `helper` — hashing and speed math.
- `security` — Argon2 password hash/verify.
- `encryption` — AES-256-GCM-SIV envelope.
- `sensitive` / `scrubber` — sensitive-field registry and log scrubbing.
- `redacted` — `Redacted<T>` with redacting `Debug`.
- `logger` — levels, console sink, tracing switch.
- `fs` — read-only directory listing.
- `version` — GitHub release helpers.
- `paths` — an app-constructed `Paths` config object.
- `master_key` — `MasterKeyConfig`/`MasterKeyStore` for env- or file-backed keys.
- `device_tagging` — format-preserving device tagging with an injected prefix.
- `metrics` — HTTP and domain instruments configured through `MetricsConfig`.
- `config` — settings document/schema engine with `ConfigSchema`/`ConfigEnv` injected.
- `url` — browser client, `UrlInfo`/`get_url_info`, and URL redaction.
- `error` — transport-agnostic `ErrorKind` and classified `AppError`.

### `nadeko-server`

Shared HTTP seams:

- `auth::AuthBackend` — credential verification, principal lookup, refresh stores.
- `cookies` — `CookieNames`, `SessionTokens`, and JWT/session/clear builders.
- `sanitize` — URL, form, and header sanitization.
- `ratelimit` — trusted-proxy extractor with `RateLimitEnv` for env names.
- `observability` — traces, access logs, and OTLP wiring via `ObservabilityConfig`.
- `metrics` — OTLP meter-provider setup with HTTP/gRPC transport selection.
- `error` — `ApiError`/`ApiResult` and `ErrorKind` → HTTP status rendering.

## Usage

```toml
[dependencies]
nadeko-core = { path = "../nadeko-rs/crates/nadeko-core" }
nadeko-server = { path = "../nadeko-rs/crates/nadeko-server" }
```

```rust
use nadeko_core::Paths;

let paths = Paths::from_env("MYAPP_HOME", "/var/lib/myapp");
```

```rust
use nadeko_core::config::{self, ConfigEnv, ConfigSchema};

fn init_config() -> Result<(), String> {
    config::init(
        ConfigSchema { toml: include_str!("../settings_schema.toml") },
        ConfigEnv {
            prefix: "MYAPP",
            mappings: &[("MYAPP_SERVER_PORT", "server.port")],
        },
    )
}
```

```rust
use nadeko_server::cookies::{build_session_cookies, CookieNames, SessionTokens};

const NAMES: CookieNames = CookieNames {
    jwt: "myapp_jwt",
    csrf: "myapp_csrf",
    refresh: "myapp_refresh",
    secure: true,
};

let jar = build_session_cookies(jar, NAMES, &SessionTokens { /* ... */ });
```

## Policy seams

| Shared | App supplies |
| --- | --- |
| `Paths` | home env var and default |
| `logger::log_filter_for` | level env var |
| `RateLimitEnv` | trusted-proxy env names |
| `CookieNames` | cookie names and `secure` flag |
| `AuthBackend` | principal model and storage |
| `MasterKeyConfig` | key env var, key-file prefix, tag prefix |
| `MetricsConfig` | meter name and instrument namespace |
| `ObservabilityConfig` | service name, env prefix, excluded paths |
| `ConfigSchema` / `ConfigEnv` | settings schema TOML and env override map |

## Development

```sh
cargo check --all-features --all-targets
cargo test
cargo fmt --check
cargo clippy --all-features --all-targets
```
