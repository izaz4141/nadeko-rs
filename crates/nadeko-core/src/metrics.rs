use std::sync::OnceLock;
use std::time::Duration;

use opentelemetry::metrics::{Counter, Histogram, UpDownCounter};
use opentelemetry::{KeyValue, global};

/// Names that differ per app but must stay stable once dashboards exist.
#[derive(Debug, Clone, Copy)]
pub struct MetricsConfig {
    /// Meter scope name, usually the service name.
    pub meter_name: &'static str,
    /// Prefix for domain instruments and attribute keys.
    pub namespace: &'static str,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            meter_name: "nadeko-server",
            namespace: "nadeko",
        }
    }
}

static CONFIG: OnceLock<MetricsConfig> = OnceLock::new();

/// Installs the metric names. Call before the first recording or provider init.
///
/// Returns `false` when another call already set a different config.
pub fn configure(config: MetricsConfig) -> bool {
    CONFIG.set(config).is_ok()
}

fn config() -> &'static MetricsConfig {
    CONFIG.get_or_init(MetricsConfig::default)
}

struct HttpMetrics {
    duration: Histogram<f64>,
    active: UpDownCounter<i64>,
}

struct DomainMetrics {
    scan_duration: Histogram<f64>,
    scan_tracks: Histogram<u64>,
    download_operations: Counter<u64>,
    outbound_requests: Counter<u64>,
}

fn http_metrics() -> &'static HttpMetrics {
    static METRICS: OnceLock<HttpMetrics> = OnceLock::new();
    METRICS.get_or_init(|| {
        let meter = global::meter(config().meter_name);
        HttpMetrics {
            duration: meter
                .f64_histogram("http.server.request.duration")
                .with_unit("s")
                .with_description("Duration of HTTP server requests")
                .build(),
            active: meter
                .i64_up_down_counter("http.server.active_requests")
                .with_unit("{request}")
                .with_description("Number of HTTP requests currently in flight")
                .build(),
        }
    })
}

fn domain_metrics() -> &'static DomainMetrics {
    static METRICS: OnceLock<DomainMetrics> = OnceLock::new();
    METRICS.get_or_init(|| {
        let meter = global::meter(config().meter_name);
        DomainMetrics {
            scan_duration: meter
                .f64_histogram(format!("{}.library.scan.duration", config().namespace))
                .with_unit("s")
                .with_description("Duration of library scans")
                .build(),
            scan_tracks: meter
                .u64_histogram(format!("{}.library.scan.tracks", config().namespace))
                .with_unit("{track}")
                .with_description("Number of tracks found by a library scan")
                .build(),
            download_operations: meter
                .u64_counter(format!("{}.download.operations", config().namespace))
                .with_unit("{operation}")
                .with_description("Download client operations")
                .build(),
            outbound_requests: meter
                .u64_counter(format!("{}.outbound.requests", config().namespace))
                .with_unit("{request}")
                .with_description("Outbound requests to external services")
                .build(),
        }
    })
}

/// Counts one in-flight request for as long as the value is alive.
///
/// Dropping the value decrements the gauge, so a cancelled request cannot leak
/// the counter.
pub struct ActiveRequest {
    method: String,
    route: String,
}

impl ActiveRequest {
    pub fn start(method: &str, route: &str) -> Self {
        let request = Self {
            method: method.to_owned(),
            route: route.to_owned(),
        };
        http_metrics().active.add(1, &request.attributes());
        request
    }

    fn attributes(&self) -> [KeyValue; 2] {
        [
            KeyValue::new("http.request.method", self.method.clone()),
            KeyValue::new("http.route", self.route.clone()),
        ]
    }
}

impl Drop for ActiveRequest {
    fn drop(&mut self) {
        http_metrics().active.add(-1, &self.attributes());
    }
}

pub fn record_http_request(method: &str, route: &str, status: u16, seconds: f64) {
    http_metrics().duration.record(
        seconds,
        &[
            KeyValue::new("http.request.method", method.to_owned()),
            KeyValue::new("http.route", route.to_owned()),
            KeyValue::new("http.response.status_code", i64::from(status)),
        ],
    );
}

pub fn record_scan(force: bool, success: bool, tracks: u32, elapsed: Duration) {
    let outcome = if success { "success" } else { "error" };
    let metrics = domain_metrics();
    metrics.scan_duration.record(
        elapsed.as_secs_f64(),
        &[
            KeyValue::new(format!("{}.scan.force", config().namespace), force),
            KeyValue::new(format!("{}.scan.outcome", config().namespace), outcome),
        ],
    );
    metrics.scan_tracks.record(
        u64::from(tracks),
        &[KeyValue::new(
            format!("{}.scan.outcome", config().namespace),
            outcome,
        )],
    );
}

#[derive(Clone, Copy)]
pub enum DownloadOperationOutcome {
    Success,
    Error,
    Unsupported,
}

pub fn record_download_operation(
    backend: &'static str,
    operation: &'static str,
    outcome: DownloadOperationOutcome,
) {
    let mut attributes = vec![
        KeyValue::new(format!("{}.download.backend", config().namespace), backend),
        KeyValue::new(
            format!("{}.download.operation", config().namespace),
            operation,
        ),
    ];
    match outcome {
        DownloadOperationOutcome::Success => {}
        DownloadOperationOutcome::Error => attributes.push(KeyValue::new("error.type", "error")),
        DownloadOperationOutcome::Unsupported => {
            attributes.push(KeyValue::new("error.type", "unsupported"));
        }
    }
    domain_metrics().download_operations.add(1, &attributes);
}

pub fn record_outbound(service: &'static str, ok: bool) {
    let mut attributes = vec![KeyValue::new(
        format!("{}.outbound.service", config().namespace),
        service,
    )];
    if !ok {
        attributes.push(KeyValue::new("error.type", "error"));
    }
    domain_metrics().outbound_requests.add(1, &attributes);
}
