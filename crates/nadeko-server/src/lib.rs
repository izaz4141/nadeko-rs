//! Shared HTTP framework for Nadeko apps.
//!
//! This crate owns mechanics that are identical across apps: auth backend
//! dispatch, cookie shape, request sanitization, proxy-aware rate limiting,
//! traces/metrics, and cached download artifacts. Routers, domain state, and
//! background jobs stay in the app crates.

pub mod attachment;
pub mod auth;
pub mod cookies;
pub mod error;
pub mod metrics;
pub mod observability;
pub mod ratelimit;
pub mod sanitize;
