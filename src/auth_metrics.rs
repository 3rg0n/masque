use std::time::Duration;

use opentelemetry::{
    KeyValue,
    metrics::{Counter, Histogram, Meter},
};
use quinn::ConnectionError;
use rustls::AlertDescription;

use crate::{Authorization, authorization::GrantEnd};

pub(crate) struct AuthMetrics {
    handshakes: Counter<u64>,
    decisions: Counter<u64>,
    duration: Histogram<f64>,
    grant_ends: Counter<u64>,
}

impl AuthMetrics {
    pub(crate) fn new(meter: &Meter) -> Self {
        Self {
            handshakes: meter
                .u64_counter("masque.proxy.tls.handshakes")
                .with_description("Completed inbound QUIC TLS handshake attempts")
                .build(),
            decisions: meter
                .u64_counter("masque.proxy.authorization.decisions")
                .with_description("Tunnel authorization decisions before destination resolution")
                .build(),
            duration: meter
                .f64_histogram("masque.proxy.authorization.duration")
                .with_description("Time spent awaiting the tunnel authorizer")
                .with_unit("s")
                .with_boundaries(vec![
                    0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 3.0, 5.0, 10.0,
                ])
                .build(),
            grant_ends: meter
                .u64_counter("masque.proxy.grant.terminations")
                .with_description("Tunnel requests rejected or closed because their grant ended")
                .build(),
        }
    }

    pub(crate) fn handshake(
        &self,
        result: &Result<Result<quinn::Connection, ConnectionError>, tokio::time::error::Elapsed>,
    ) {
        let outcome = match result {
            Ok(Ok(_)) => "success",
            Err(_) | Ok(Err(ConnectionError::TimedOut)) => "timeout",
            Ok(Err(ConnectionError::TransportError(error))) => {
                let code = u64::from(error.code);
                if (0x100..0x200).contains(&code) {
                    match AlertDescription::from(code as u8) {
                        AlertDescription::CertificateRequired => "certificate_required",
                        AlertDescription::BadCertificate
                        | AlertDescription::UnsupportedCertificate
                        | AlertDescription::CertificateRevoked
                        | AlertDescription::CertificateExpired
                        | AlertDescription::CertificateUnknown
                        | AlertDescription::UnknownCA => "certificate_rejected",
                        _ => "tls_error",
                    }
                } else {
                    "transport_error"
                }
            }
            Ok(Err(_)) => "connection_error",
        };
        self.handshakes.add(1, &[KeyValue::new("outcome", outcome)]);
    }

    pub(crate) fn policy(
        &self,
        decision: &Result<Authorization, tokio::time::error::Elapsed>,
        elapsed: Duration,
    ) {
        let outcome = match decision {
            Ok(
                Authorization::Allow | Authorization::AllowOnly(_) | Authorization::Granted { .. },
            ) => "allow",
            Ok(Authorization::Challenge(_)) => "challenge",
            Ok(Authorization::Deny) => "deny",
            Ok(Authorization::Unavailable) => "unavailable",
            Err(_) => "timeout",
        };
        self.decision("policy", outcome);
        self.duration
            .record(elapsed.as_secs_f64(), &[KeyValue::new("outcome", outcome)]);
    }

    pub(crate) fn decision(&self, source: &'static str, outcome: &'static str) {
        self.decisions.add(
            1,
            &[
                KeyValue::new("source", source),
                KeyValue::new("outcome", outcome),
            ],
        );
    }

    pub(crate) fn grant_ended(&self, reason: GrantEnd) {
        let reason = match reason {
            GrantEnd::Revoked => "revoked",
            GrantEnd::Expired => "expired",
            GrantEnd::IssuerDropped => "issuer_dropped",
        };
        self.grant_ends.add(1, &[KeyValue::new("reason", reason)]);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use opentelemetry::metrics::MeterProvider;
    use opentelemetry_sdk::{
        error::OTelSdkResult,
        metrics::{
            SdkMeterProvider, Temporality,
            data::{AggregatedMetrics, MetricData, ResourceMetrics},
            exporter::PushMetricExporter,
        },
    };

    use super::*;

    #[derive(Default)]
    struct Observations {
        counters: Vec<(String, Vec<KeyValue>, u64)>,
        histogram: Option<(String, String, u64, f64)>,
    }

    struct Capture(Arc<Mutex<Observations>>);

    impl PushMetricExporter for Capture {
        async fn export(&self, metrics: &ResourceMetrics) -> OTelSdkResult {
            let mut observations = self.0.lock().unwrap();
            for metric in metrics.scope_metrics().flat_map(|scope| scope.metrics()) {
                match metric.data() {
                    AggregatedMetrics::U64(MetricData::Sum(sum)) => {
                        observations.counters.extend(sum.data_points().map(|point| {
                            (
                                metric.name().into(),
                                point.attributes().cloned().collect(),
                                point.value(),
                            )
                        }));
                    }
                    AggregatedMetrics::F64(MetricData::Histogram(histogram)) => {
                        let point = histogram.data_points().next().unwrap();
                        observations.histogram = Some((
                            metric.name().into(),
                            metric.unit().into(),
                            point.count(),
                            point.sum(),
                        ));
                    }
                    other => panic!("unexpected metric aggregation {other:?}"),
                }
            }
            Ok(())
        }

        fn force_flush(&self) -> OTelSdkResult {
            Ok(())
        }
        fn shutdown_with_timeout(&self, _: Duration) -> OTelSdkResult {
            Ok(())
        }
        fn temporality(&self) -> Temporality {
            Temporality::Cumulative
        }
    }

    #[test]
    fn exports_fixed_auth_labels_and_policy_duration_histogram() {
        let captured = Arc::new(Mutex::new(Observations::default()));
        let provider = SdkMeterProvider::builder()
            .with_periodic_exporter(Capture(captured.clone()))
            .build();
        let metrics = AuthMetrics::new(&provider.meter("test"));

        let required =
            quinn::TransportErrorCode::crypto(AlertDescription::CertificateRequired.into());
        metrics.handshake(&Ok(Err(ConnectionError::TransportError(required.into()))));
        let rejected = quinn::TransportErrorCode::crypto(AlertDescription::UnknownCA.into());
        metrics.handshake(&Ok(Err(ConnectionError::TransportError(rejected.into()))));
        metrics.policy(&Ok(Authorization::Deny), Duration::from_millis(25));
        for reason in [
            GrantEnd::Revoked,
            GrantEnd::Expired,
            GrantEnd::IssuerDropped,
        ] {
            metrics.grant_ended(reason);
        }
        provider.force_flush().unwrap();

        let observations = captured.lock().unwrap();
        let has_counter = |name, key, value| {
            observations.counters.iter().any(|(metric, attrs, count)| {
                metric == name && *count == 1 && attrs.contains(&KeyValue::new(key, value))
            })
        };
        for outcome in ["certificate_required", "certificate_rejected"] {
            assert!(has_counter(
                "masque.proxy.tls.handshakes",
                "outcome",
                outcome
            ));
        }
        assert!(has_counter(
            "masque.proxy.authorization.decisions",
            "outcome",
            "deny"
        ));
        for reason in ["revoked", "expired", "issuer_dropped"] {
            assert!(has_counter(
                "masque.proxy.grant.terminations",
                "reason",
                reason
            ));
        }
        assert_eq!(
            observations.histogram,
            Some((
                "masque.proxy.authorization.duration".into(),
                "s".into(),
                1,
                0.025
            ))
        );
    }
}
