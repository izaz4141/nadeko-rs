//! Shared HTTP framework for Nadeko apps.
//!
//! This crate owns mechanics that are identical across apps: auth backend
//! dispatch, cookie shape, request sanitization, proxy-aware rate limiting, and
//! traces/metrics. Routers, domain state, and background jobs stay in the app
//! crates.

pub mod auth;
pub mod cookies;
pub mod metrics;
pub mod observability;
pub mod ratelimit;
pub mod sanitize;
