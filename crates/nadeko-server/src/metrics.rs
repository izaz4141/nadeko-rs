//! OTLP meter-provider setup.
//!
//! Instrument names live in [`nadeko_core::metrics`]; this module only decides
//! whether and how metrics leave the process.

use init_tracing_opentelemetry::opentelemetry::global;
use init_tracing_opentelemetry::opentelemetry_sdk::metrics::{PeriodicReader, SdkMeterProvider};
use init_tracing_opentelemetry::resource::DetectResource;
use nadeko_core::logger;
use opentelemetry_otlp::MetricExporter;

use crate::observability::{exporter_is_none, has_metrics_endpoint, sdk_disabled};

enum Transport {
    Http,
    Grpc,
}

fn enabled() -> bool {
    has_metrics_endpoint() && !exporter_is_none("OTEL_METRICS_EXPORTER")
}

fn transport() -> Option<Transport> {
    let protocol = std::env::var("OTEL_EXPORTER_OTLP_METRICS_PROTOCOL")
        .or_else(|_| std::env::var("OTEL_EXPORTER_OTLP_PROTOCOL"))
        .ok()
        .map(|value| value.trim().to_ascii_lowercase());

    match protocol.as_deref() {
        Some("http/protobuf") => Some(Transport::Http),
        Some("grpc") => Some(Transport::Grpc),
        Some("grpc/tls") => {
            logger::warn(
                "OTEL_EXPORTER_OTLP_METRICS_PROTOCOL=grpc/tls is not supported; metrics export disabled",
            );
            None
        }
        Some(other) => {
            logger::warn(&format!(
                "unknown OTEL_EXPORTER_OTLP_METRICS_PROTOCOL '{other}'; metrics export disabled"
            ));
            None
        }
        None => {
            let endpoint = std::env::var("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT")
                .or_else(|_| std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT"))
                .ok()?;
            Some(if endpoint.contains(":4317") {
                Transport::Grpc
            } else {
                Transport::Http
            })
        }
    }
}

/// Builds the OTLP meter provider when metrics are enabled and an endpoint is
/// configured, and installs it as the global provider.
///
/// Returns `None` when metrics are disabled, so `global::meter` keeps returning
/// the no-op meter and every recording call is free.
pub fn init() -> Option<SdkMeterProvider> {
    if sdk_disabled() || !enabled() {
        return None;
    }

    let exporter = match transport()? {
        Transport::Http => MetricExporter::builder().with_http().build(),
        Transport::Grpc => MetricExporter::builder().with_tonic().build(),
    };
    let exporter = match exporter {
        Ok(exporter) => exporter,
        Err(error) => {
            logger::warn(&format!("metrics exporter init failed: {error}"));
            return None;
        }
    };

    let reader = PeriodicReader::builder(exporter).build();
    let resource = DetectResource::default()
        .with_fallback_service_version(env!("CARGO_PKG_VERSION"))
        .build();
    let provider = SdkMeterProvider::builder()
        .with_resource(resource)
        .with_reader(reader)
        .build();
    global::set_meter_provider(provider.clone());
    Some(provider)
}
