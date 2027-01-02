//! Shared framework primitives for Nadeko apps.
//!
//! These modules are app-agnostic: no settings objects, no database handles,
//! and no app models. Policy (paths, prefixes, service names) is injected by
//! the caller.

pub mod config;
pub mod device_tagging;
pub mod encryption;
pub mod error;
pub mod fs;
pub mod helper;
pub mod logger;
pub mod master_key;
pub mod metrics;
pub mod paths;
pub mod process;
pub mod redacted;
pub mod scrubber;
pub mod security;
pub mod sensitive;
pub mod url;
pub mod version;

pub use config::{ArrayMergeHook, ConfigEnv, ConfigSchema};
pub use master_key::{MasterKeyConfig, MasterKeyStore};
pub use metrics::MetricsConfig;
pub use paths::Paths;
pub use redacted::Redacted;

/// User-Agent sent with outbound requests to public APIs.
///
/// Apps override this at their HTTP client layer; the constant is a safe
/// default for shared helpers.
pub const DEFAULT_USER_AGENT: &str = "nadeko/0.0.1";
