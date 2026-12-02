use std::{sync::Arc, time::Duration};

use anyhow::Result;
use masque::proxy::Proxy;
use opentelemetry::{
    KeyValue,
    metrics::{Meter, MeterProvider},
    trace::TracerProvider,
};
use opentelemetry_appender_tracing::layer::OpenTelemetryTracingBridge;
use opentelemetry_otlp::{Protocol, WithExportConfig, WithHttpConfig};
use opentelemetry_sdk::{
    Resource, logs::SdkLoggerProvider, metrics::SdkMeterProvider, trace::SdkTracerProvider,
};
use tracing::Subscriber;
use tracing_subscriber::{Layer, filter::filter_fn, registry::LookupSpan};

const EXPORT_TIMEOUT: Duration = Duration::from_secs(3);

pub(crate) struct Telemetry {
    traces: SdkTracerProvider,
    logs: SdkLoggerProvider,
    metrics: SdkMeterProvider,
}

impl Telemetry {
    pub(crate) fn new() -> Result<Self> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let http = reqwest::blocking::Client::builder()
            .timeout(EXPORT_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let service_name = std::env::var("OTEL_SERVICE_NAME")
            .ok()
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| "masque-proxy".into());
        let resource = Resource::builder()
            .with_service_name(service_name)
            .with_attribute(KeyValue::new("service.version", env!("CARGO_PKG_VERSION")))
            .build();
        let traces = opentelemetry_otlp::SpanExporter::builder()
            .with_http()
            .with_protocol(Protocol::HttpBinary)
            .with_http_client(http.clone())
            .build()?;
        let logs = opentelemetry_otlp::LogExporter::builder()
            .with_http()
            .with_protocol(Protocol::HttpBinary)
            .with_http_client(http.clone())
            .build()?;
        let metrics = opentelemetry_otlp::MetricExporter::builder()
            .with_http()
            .with_protocol(Protocol::HttpBinary)
            .with_http_client(http)
            .build()?;
        Ok(Self {
            traces: SdkTracerProvider::builder()
                .with_resource(resource.clone())
                .with_batch_exporter(traces)
                .build(),
            logs: SdkLoggerProvider::builder()
                .with_resource(resource.clone())
                .with_batch_exporter(logs)
                .build(),
            metrics: SdkMeterProvider::builder()
                .with_resource(resource)
                .with_periodic_exporter(metrics)
                .build(),
        })
    }

    pub(crate) fn trace_layer<S>(&self) -> impl Layer<S>
    where
        S: Subscriber + for<'span> LookupSpan<'span>,
    {
        tracing_opentelemetry::layer()
            .with_tracer(self.traces.tracer("masque-proxy"))
            .with_location(false)
            .with_threads(false)
            .with_filter(filter_fn(|metadata| {
                metadata.is_span() && metadata.target() == "masque::tunnel"
            }))
    }

    pub(crate) fn log_layer<S>(&self) -> impl Layer<S>
    where
        S: Subscriber + for<'span> LookupSpan<'span>,
    {
        OpenTelemetryTracingBridge::new(&self.logs).with_filter(filter_fn(|metadata| {
            metadata.is_event() && metadata.target() == "masque::admission"
        }))
    }

    pub(crate) fn observe(&self, proxy: Arc<Proxy>) {
        let meter = self.meter();
        let packets = proxy.clone();
        meter
            .u64_observable_counter("masque.proxy.packets")
            .with_description("Packets observed at proxy forwarding stages")
            .with_unit("{packet}")
            .with_callback(move |observer| {
                let stats = packets.packet_stats();
                for (stage, count) in [
                    ("quic_received", stats.quic_received),
                    ("quic_enqueued", stats.quic_enqueued),
                    ("backend_sent", stats.backend_sent),
                    ("backend_received", stats.backend_received),
                ] {
                    observer.observe(count, &[KeyValue::new("stage", stage)]);
                }
            })
            .build();

        let drops = proxy.clone();
        meter
            .u64_observable_counter("masque.proxy.packet.drops")
            .with_description("Packets dropped or rejected by the proxy")
            .with_unit("{packet}")
            .with_callback(move |observer| {
                let stats = drops.packet_stats();
                for (reason, count) in [
                    ("route_queue_full", stats.route_queue_drops),
                    ("unrouted", stats.unrouted_drops),
                    ("send_timeout", stats.send_timeouts),
                    ("oversized", stats.oversized_drops),
                ] {
                    observer.observe(count, &[KeyValue::new("reason", reason)]);
                }
            })
            .build();

        meter
            .u64_observable_gauge("masque.proxy.connections.active")
            .with_description("Active proxy HTTP/3 connections")
            .with_unit("{connection}")
            .with_callback(move |observer| observer.observe(proxy.active_connections() as u64, &[]))
            .build();
    }

    pub(crate) fn meter(&self) -> Meter {
        self.metrics.meter("masque-proxy")
    }

    pub(crate) fn shutdown(self) {
        for (signal, result) in [
            ("traces", self.traces.shutdown_with_timeout(EXPORT_TIMEOUT)),
            ("logs", self.logs.shutdown_with_timeout(EXPORT_TIMEOUT)),
            (
                "metrics",
                self.metrics.shutdown_with_timeout(EXPORT_TIMEOUT),
            ),
        ] {
            if result.is_err() {
                tracing::warn!(signal, "OTLP shutdown did not complete");
            }
        }
    }
}
