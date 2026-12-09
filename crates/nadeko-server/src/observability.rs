//! Traces, logs, and OTLP wiring for a Nadeko server.
//!
//! The app supplies its service name, env prefix, and excluded paths through
//! [`ObservabilityConfig`]; this module owns the OpenTelemetry plumbing.

use std::sync::OnceLock;

use axum::{
    body::Body,
    extract::{MatchedPath, Request},
    http::uri::{PathAndQuery, Uri},
    middleware::Next,
    response::Response,
};
use init_tracing_opentelemetry::opentelemetry_sdk::metrics::SdkMeterProvider;
use init_tracing_opentelemetry::resource::DetectResource;
use init_tracing_opentelemetry::{Guard, TracingConfig};
use nadeko_core::logger::{self, LogLevel};
use nadeko_core::metrics;

use crate::sanitize;

/// What differs per app in the observability setup.
#[derive(Debug, Clone, Copy)]
pub struct ObservabilityConfig {
    /// Fallback `service.name` when the operator did not set one.
    pub service_name: &'static str,
    /// Prefix for alias variables, e.g. `NADEKO` reads `NADEKO_OTEL_*`.
    pub env_prefix: &'static str,
    /// Exact paths that should never be traced or logged.
    pub excluded_paths: &'static [&'static str],
    /// Prefixes of paths that should never be traced or logged.
    pub excluded_prefixes: &'static [&'static str],
    /// App-specific variable copied onto [`logger::LOG_LEVEL_ENV`].
    pub log_level_env: &'static str,
}

impl Default for ObservabilityConfig {
    fn default() -> Self {
        Self {
            service_name: "nadeko-server",
            env_prefix: "NADEKO",
            excluded_paths: &["/api/openapi.json"],
            excluded_prefixes: &["/api/docs"],
            log_level_env: logger::LOG_LEVEL_ENV,
        }
    }
}

static CONFIG: OnceLock<ObservabilityConfig> = OnceLock::new();

/// Installs the app's observability policy. Call once, before `init`.
pub fn configure(config: ObservabilityConfig) {
    let _ = CONFIG.set(config);
}

fn config() -> &'static ObservabilityConfig {
    CONFIG.get_or_init(ObservabilityConfig::default)
}

#[derive(Clone)]
struct OriginalRequestUri(PathAndQuery);

/// Replaces sensitive query values before tracing so credentials such as
/// `?token=` never reach a span, then restores the original request URI before
/// routing and authentication so handlers still see the raw request.
pub async fn redact_request_uri(mut req: Request<Body>, next: Next) -> Response {
    let Some(query) = req.uri().query() else {
        return next.run(req).await;
    };

    let Some(sanitized) = sanitize::urlencoded(query) else {
        return next.run(req).await;
    };

    let Some(original) = req.uri().path_and_query().cloned() else {
        return next.run(req).await;
    };

    let rebuilt = format!("{}?{}", req.uri().path(), sanitized)
        .parse::<PathAndQuery>()
        .ok()
        .and_then(|path_and_query| {
            let mut parts = req.uri().clone().into_parts();
            parts.path_and_query = Some(path_and_query);
            Uri::from_parts(parts).ok()
        });

    if let Some(uri) = rebuilt {
        req.extensions_mut().insert(OriginalRequestUri(original));
        *req.uri_mut() = uri;
    }

    next.run(req).await
}

pub async fn restore_request_uri(mut req: Request<Body>, next: Next) -> Response {
    let Some(OriginalRequestUri(original)) = req.extensions().get::<OriginalRequestUri>().cloned()
    else {
        return next.run(req).await;
    };

    let mut parts = req.uri().clone().into_parts();
    parts.path_and_query = Some(original);

    if let Ok(uri) = Uri::from_parts(parts) {
        *req.uri_mut() = uri;
    }

    next.run(req).await
}

/// Logs one event per non-excluded request with exactly `method`, `path`,
/// `status`, and `duration_ms`, and records the RED metrics for it.
///
/// `duration_ms` is the time to response headers: `next.run` resolves once the
/// response is produced, while a streaming body is polled by hyper afterward.
/// This keeps every segment unbuffered and does not measure full body transfer.
pub async fn access_log(req: Request<Body>, next: Next) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let route = req.extensions().get::<MatchedPath>().map_or_else(
        || "unmatched".to_owned(),
        |matched| matched.as_str().to_owned(),
    );
    let excluded = is_excluded(&path);
    let started = std::time::Instant::now();

    let active = (!excluded).then(|| metrics::ActiveRequest::start(method.as_str(), &route));
    let response = next.run(req).await;
    let elapsed = started.elapsed().as_secs_f64();
    let status = response.status().as_u16();

    if !excluded {
        drop(active);
        metrics::record_http_request(method.as_str(), &route, status, elapsed);
        logger::access(method.as_str(), &path, status, elapsed * 1000.0);
    }

    response
}

pub fn should_trace(path: &str) -> bool {
    !is_excluded(path)
}

pub fn should_trace_with(path: &str, config: &ObservabilityConfig) -> bool {
    !is_excluded_with(path, config)
}

pub fn is_excluded(path: &str) -> bool {
    is_excluded_with(path, config())
}

pub fn is_excluded_with(path: &str, config: &ObservabilityConfig) -> bool {
    config.excluded_paths.contains(&path)
        || config
            .excluded_prefixes
            .iter()
            .any(|prefix| path.starts_with(prefix))
}

/// OpenTelemetry env suffixes mirrored from `{PREFIX}_OTEL_*` to `OTEL_*`.
const OTEL_SUFFIXES: &[&str] = &[
    "SDK_DISABLED",
    "SERVICE_NAME",
    "TRACES_EXPORTER",
    "TRACES_SAMPLER",
    "TRACES_SAMPLER_ARG",
    "PROPAGATORS",
    "EXPORTER_OTLP_ENDPOINT",
    "EXPORTER_OTLP_TRACES_ENDPOINT",
    "EXPORTER_OTLP_PROTOCOL",
    "EXPORTER_OTLP_TRACES_PROTOCOL",
    "EXPORTER_OTLP_HEADERS",
    "EXPORTER_OTLP_TRACES_HEADERS",
    "EXPORTER_OTLP_INSECURE",
    "EXPORTER_OTLP_CERTIFICATE",
    "METRICS_EXPORTER",
    "EXPORTER_OTLP_METRICS_ENDPOINT",
    "EXPORTER_OTLP_METRICS_PROTOCOL",
    "EXPORTER_OTLP_METRICS_HEADERS",
    "EXPORTER_OTLP_METRICS_INSECURE",
    "EXPORTER_OTLP_METRICS_CERTIFICATE",
    "EXPORTER_OTLP_METRICS_TIMEOUT",
    "EXPORTER_OTLP_METRICS_COMPRESSION",
    "EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE",
    "METRIC_EXPORT_INTERVAL",
    "RESOURCE_ATTRIBUTES",
];

fn alias_name(prefix: &str, suffix: &str) -> String {
    format!("{prefix}_OTEL_{suffix}")
}

/// Returns the app-specific log-level variable and the shared target it feeds.
///
/// The pair is `None` when the app already uses the shared variable.
pub fn log_level_alias(config: &ObservabilityConfig) -> Option<(&'static str, &'static str)> {
    (config.log_level_env != logger::LOG_LEVEL_ENV)
        .then_some((config.log_level_env, logger::LOG_LEVEL_ENV))
}

/// Maps `{PREFIX}_OTEL_*` variables onto the `OTEL_*` names read by the
/// OpenTelemetry SDK.
///
/// Must run from the synchronous entry point before the Tokio runtime starts
/// and before any other thread exists. An explicit `OTEL_*` value set by the
/// operator always takes precedence over its alias.
pub fn apply_env_aliases() {
    let config = config();

    if let Some((source, target)) = log_level_alias(config)
        && std::env::var_os(target).is_none()
        && let Ok(value) = std::env::var(source)
        && !value.trim().is_empty()
    {
        // SAFETY: see the alias loop below.
        unsafe {
            std::env::set_var(target, value);
        }
    }

    for &suffix in OTEL_SUFFIXES {
        let otel_name = format!("OTEL_{suffix}");
        if std::env::var_os(&otel_name).is_some() {
            continue;
        }

        let Ok(value) = std::env::var(alias_name(config.env_prefix, suffix)) else {
            continue;
        };
        let value = value.trim();
        if value.is_empty() {
            continue;
        }

        // SAFETY: called from the synchronous entry point before the Tokio
        // runtime is created, so no other thread can read or write the
        // process environment concurrently.
        unsafe {
            std::env::set_var(&otel_name, value);
        }
    }

    if !service_name_is_configured() {
        // SAFETY: see the alias loop above.
        unsafe {
            std::env::set_var("OTEL_SERVICE_NAME", config.service_name);
        }
    }

    if !has_otlp_endpoint() && std::env::var_os("OTEL_TRACES_EXPORTER").is_none() {
        // SAFETY: see the alias loop above.
        unsafe {
            std::env::set_var("OTEL_TRACES_EXPORTER", "none");
        }
    }
}

pub(crate) fn has_otlp_endpoint() -> bool {
    [
        "OTEL_EXPORTER_OTLP_ENDPOINT",
        "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
        "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT",
    ]
    .iter()
    .any(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()))
}

pub(crate) fn has_metrics_endpoint() -> bool {
    [
        "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT",
        "OTEL_EXPORTER_OTLP_ENDPOINT",
    ]
    .iter()
    .any(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()))
}

pub(crate) fn exporter_is_none(name: &str) -> bool {
    std::env::var(name).ok().is_some_and(|value| {
        value
            .split(',')
            .any(|part| part.trim().eq_ignore_ascii_case("none"))
    })
}

pub(crate) fn sdk_disabled() -> bool {
    std::env::var("OTEL_SDK_DISABLED")
        .ok()
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("true"))
}

fn env_var_is_set(name: &str) -> bool {
    std::env::var_os(name).is_some()
}

fn resource_attributes_configure_service_name(attributes: &str) -> bool {
    attributes.split(',').any(|attribute| {
        attribute
            .split_once('=')
            .is_some_and(|(key, _)| key.trim() == "service.name")
    })
}

fn service_name_is_configured() -> bool {
    ["OTEL_SERVICE_NAME", "SERVICE_NAME", "APP_NAME"]
        .iter()
        .any(|name| env_var_is_set(name))
        || std::env::var("OTEL_RESOURCE_ATTRIBUTES")
            .ok()
            .is_some_and(|value| resource_attributes_configure_service_name(&value))
}

const OTEL_ENV_TARGET: &str = "otel::setup::env";

fn log_directives(filter: &str) -> Result<String, String> {
    let directives = format!("{filter},{OTEL_ENV_TARGET}=off");
    tracing_subscriber::EnvFilter::try_new(&directives)
        .map(|_| directives)
        .map_err(|error| error.to_string())
}

fn preset() -> TracingConfig {
    let base = if cfg!(debug_assertions) {
        TracingConfig::development()
    } else {
        TracingConfig::production()
    };

    base.with_otel_tracer_name(config().service_name)
        .with_resource_config(
            DetectResource::default().with_fallback_service_version(env!("CARGO_PKG_VERSION")),
        )
}

fn build(directives: &str) -> Result<Guard, String> {
    preset()
        .with_log_directives(directives)
        .init_subscriber()
        .map_err(|e| e.to_string())
}

fn build_console(level: LogLevel) -> Result<Guard, String> {
    let directives = log_directives(level.as_directive())?;
    preset()
        .with_otel(false)
        .with_log_directives(directives)
        .init_subscriber()
        .map_err(|e| e.to_string())
}

pub fn init() -> (Guard, bool) {
    let filter = logger::log_filter();

    let directives = match log_directives(&filter) {
        Ok(directives) => directives,
        Err(error) => {
            logger::error(&format!(
                "invalid log filter {filter}; using {}: {error}",
                LogLevel::Info.as_directive()
            ));
            log_directives(LogLevel::Info.as_directive())
                .expect("the info fallback filter is always valid")
        }
    };

    match build(&directives) {
        Ok(guard) => (guard, true),
        Err(error) => match build_console(LogLevel::Info) {
            Ok(guard) => {
                logger::error(&format!("tracing subscriber init failed: {error}"));
                (guard, true)
            }
            Err(fallback_error) => {
                logger::error(&format!(
                    "tracing subscriber init failed: {error}; console fallback failed: {fallback_error}"
                ));
                (Guard::global(None), false)
            }
        },
    }
}

/// Installs the OTLP meter provider once the tracing subscriber exists, so
/// exporter warnings go through the normal JSON pipeline.
pub fn init_metrics() -> Option<SdkMeterProvider> {
    crate::metrics::init()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_directives_silences_otel_env_dump() {
        for level in [LogLevel::Debug, LogLevel::Trace, LogLevel::Info] {
            let directives = log_directives(level.as_directive()).unwrap();
            assert!(directives.starts_with(level.as_directive()));
            assert!(directives.ends_with("otel::setup::env=off"));
        }
    }

    #[test]
    fn log_directives_preserve_custom_filters() {
        assert_eq!(
            log_directives("nadeko_core=debug,info").unwrap(),
            "nadeko_core=debug,info,otel::setup::env=off"
        );
    }

    #[test]
    fn log_directives_reject_invalid_filters() {
        assert!(log_directives("nadeko_core=not-a-level").is_err());
    }

    #[test]
    fn resource_attributes_detect_service_name() {
        assert!(resource_attributes_configure_service_name(
            "deployment.environment=prod,service.name=nadeko"
        ));
        assert!(resource_attributes_configure_service_name(
            "deployment.environment=prod, service.name = custom"
        ));
        assert!(!resource_attributes_configure_service_name(
            "deployment.environment=prod"
        ));
        assert!(!resource_attributes_configure_service_name(
            "service.version=1"
        ));
        assert!(resource_attributes_configure_service_name("service.name="));
    }

    #[test]
    fn excluded_paths_are_not_traced() {
        let config = ObservabilityConfig {
            service_name: "nadeko-server",
            env_prefix: "NADEKO",
            excluded_paths: &["/api/openapi.json", "/api/nadeko/system/status"],
            excluded_prefixes: &["/api/docs"],
            log_level_env: logger::LOG_LEVEL_ENV,
        };

        for path in [
            "/api/openapi.json",
            "/api/docs",
            "/api/docs/swagger-ui.css",
            "/api/nadeko/system/status",
        ] {
            assert!(is_excluded_with(path, &config));
            assert!(!should_trace_with(path, &config));
        }

        assert!(!is_excluded_with("/api/nadeko/library/tracks", &config));
        assert!(should_trace_with("/api/nadeko/library/tracks", &config));
    }

    #[test]
    fn aliases_use_the_configured_prefix() {
        assert_eq!(
            alias_name("NADEKO", "SERVICE_NAME"),
            "NADEKO_OTEL_SERVICE_NAME"
        );
        assert_eq!(
            alias_name("MYAPP", "SERVICE_NAME"),
            "MYAPP_OTEL_SERVICE_NAME"
        );
    }

    #[test]
    fn log_level_alias_is_configurable_per_app() {
        assert_eq!(
            log_level_alias(&ObservabilityConfig::default()),
            None,
            "the shared variable needs no alias"
        );

        let config = ObservabilityConfig {
            log_level_env: "MYAPP_LOG_LEVEL",
            ..ObservabilityConfig::default()
        };
        assert_eq!(
            log_level_alias(&config),
            Some(("MYAPP_LOG_LEVEL", logger::LOG_LEVEL_ENV))
        );
    }
}
