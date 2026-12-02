use std::{
    io::IsTerminal,
    net::{SocketAddr, UdpSocket},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use clap::Parser;
use masque::{
    Authorization, DatagramPacer, DatagramSendPolicy,
    proxy::{Proxy, ProxyLimits},
    server_config, server_config_with_client_ca, set_udp_receive_buffer,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use tracing_subscriber::{Layer, layer::SubscriberExt, util::SubscriberInitExt};

#[cfg(feature = "otlp")]
mod telemetry;

#[derive(Parser)]
#[command(about = "MASQUE CONNECT-UDP proxy over HTTP/3")]
struct Args {
    /// Export traces, metrics, and admission logs using OTLP/HTTP.
    #[cfg(feature = "otlp")]
    #[arg(long)]
    otlp: bool,
    /// Local UDP socket for QUIC.
    #[arg(long, default_value = "127.0.0.1:4433")]
    listen: SocketAddr,
    /// PEM certificate chain, with the leaf certificate first.
    #[arg(long)]
    cert: PathBuf,
    /// PEM private key.
    #[arg(long)]
    key: PathBuf,
    /// PEM trust roots for requiring client certificates.
    #[arg(long)]
    client_ca: Option<PathBuf>,
    /// Allow a non-loopback listener without proxy-level client authentication.
    #[arg(long, conflicts_with = "client_ca")]
    allow_unauthenticated: bool,
    /// Allowed destination IP and UDP port. Repeat to allow multiple targets.
    #[arg(long, required = true)]
    allow: Vec<SocketAddr>,
    /// Use reliable DATAGRAM capsules for all packets.
    #[arg(long)]
    capsules_only: bool,
    /// Briefly buffer this many early datagrams per QUIC connection. Zero disables it.
    #[arg(long, default_value_t = 0)]
    early_datagrams: usize,
    /// Concurrent QUIC connections per source IP.
    #[arg(long)]
    connections_per_source: Option<usize>,
    /// Concurrent tunnels per client certificate or source IP.
    #[arg(long)]
    tunnels_per_principal: Option<usize>,
    /// Concurrent DNS lookups per client certificate or source IP.
    #[arg(long)]
    dns_lookups_per_principal: Option<usize>,
    /// Milliseconds to wait for space in the QUIC send queue before dropping a reply.
    #[arg(long)]
    datagram_wait_ms: Option<u64>,
    /// Requested receive-buffer size in bytes for the QUIC UDP socket.
    #[arg(long)]
    quic_recv_buffer_bytes: Option<usize>,
    /// Per-connection Quinn DATAGRAM queue size in bytes, in each direction.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..), conflicts_with = "capsules_only")]
    quic_datagram_buffer_bytes: Option<u64>,
    /// Maximum number of queued inbound datagrams per tunnel.
    #[arg(long, default_value_t = 32)]
    datagram_receive_queue: usize,
    /// Shared outgoing HTTP Datagram byte rate across all connections.
    #[arg(
        long,
        requires = "datagram_burst_bytes",
        conflicts_with = "capsules_only"
    )]
    datagram_bytes_per_second: Option<u64>,
    /// Shared outgoing HTTP Datagram burst allowance in bytes.
    #[arg(long, requires = "datagram_bytes_per_second")]
    datagram_burst_bytes: Option<usize>,
}

fn main() -> Result<()> {
    let args = Args::parse();
    #[cfg(feature = "otlp")]
    let telemetry = args.otlp.then(telemetry::Telemetry::new).transpose()?;
    let console = tracing_subscriber::fmt::layer()
        .with_ansi(std::io::stdout().is_terminal())
        .with_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        );
    let subscriber = tracing_subscriber::registry().with(console);
    #[cfg(feature = "otlp")]
    let subscriber = subscriber
        .with(telemetry.as_ref().map(telemetry::Telemetry::trace_layer))
        .with(telemetry.as_ref().map(telemetry::Telemetry::log_layer));
    subscriber.try_init()?;
    let result = tokio::runtime::Runtime::new()?.block_on(run(
        args,
        #[cfg(feature = "otlp")]
        telemetry.as_ref(),
    ));
    #[cfg(feature = "otlp")]
    if let Some(telemetry) = telemetry {
        telemetry.shutdown();
    }
    result
}

async fn run(
    args: Args,
    #[cfg(feature = "otlp")] telemetry: Option<&telemetry::Telemetry>,
) -> Result<()> {
    ensure!(
        args.listen.ip().is_loopback() || args.client_ca.is_some() || args.allow_unauthenticated,
        "a non-loopback listener requires --client-ca or --allow-unauthenticated"
    );
    let certs = CertificateDer::pem_file_iter(&args.cert)
        .with_context(|| format!("opening {}", args.cert.display()))?
        .collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(&args.key)
        .with_context(|| format!("reading private key from {}", args.key.display()))?;
    let mut config = if let Some(path) = args.client_ca {
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(&path)
            .with_context(|| format!("opening {}", path.display()))?
        {
            roots.add(cert?)?;
        }
        server_config_with_client_ca(certs, key, roots)?
    } else {
        server_config(certs, key)?
    };
    if let Some(bytes) = args.quic_datagram_buffer_bytes {
        let bytes = usize::try_from(bytes)?;
        let mut transport = quinn::TransportConfig::default();
        transport
            .datagram_receive_buffer_size(Some(bytes))
            .datagram_send_buffer_size(bytes);
        config.transport_config(Arc::new(transport));
    }
    let endpoint = if let Some(requested) = args.quic_recv_buffer_bytes {
        let socket = UdpSocket::bind(args.listen)?;
        let actual = set_udp_receive_buffer(&socket, requested)?;
        tracing::info!(requested, actual, "QUIC UDP receive buffer configured");
        quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(config),
            socket,
            Arc::new(quinn::TokioRuntime),
        )?
    } else {
        quinn::Endpoint::server(config, args.listen)?
    };
    let defaults = ProxyLimits::default();
    let limits = ProxyLimits {
        early_datagrams: args.early_datagrams,
        connections_per_source: args
            .connections_per_source
            .unwrap_or(defaults.connections_per_source),
        tunnels_per_principal: args
            .tunnels_per_principal
            .unwrap_or(defaults.tunnels_per_principal),
        dns_lookups_per_principal: args
            .dns_lookups_per_principal
            .unwrap_or(defaults.dns_lookups_per_principal),
        ..defaults
    };
    let policy = args
        .datagram_wait_ms
        .map_or(DatagramSendPolicy::default(), |ms| {
            DatagramSendPolicy::Wait(Duration::from_millis(ms))
        });
    let mut proxy = Proxy::with_limits(args.allow, !args.capsules_only, limits)?
        .with_datagram_receive_queue(args.datagram_receive_queue)?
        .with_datagram_send_policy(policy);
    if args.allow_unauthenticated {
        proxy = proxy.with_authorizer(|_| async { Authorization::Allow });
    }
    if let (Some(rate), Some(burst)) = (args.datagram_bytes_per_second, args.datagram_burst_bytes) {
        proxy = proxy.with_datagram_pacer(DatagramPacer::new(rate, burst)?);
    }
    #[cfg(feature = "otlp")]
    let proxy = {
        if let Some(telemetry) = telemetry {
            proxy = proxy.with_otel_meter(&telemetry.meter());
        }
        let proxy = Arc::new(proxy);
        if let Some(telemetry) = telemetry {
            telemetry.observe(proxy.clone());
        }
        proxy
    };
    tracing::info!(listen = %endpoint.local_addr()?, "CONNECT-UDP service listening");
    tokio::select! {
        result = proxy.serve(&endpoint) => result?,
        result = shutdown_signal() => result?,
    }
    endpoint.close(quinn::VarInt::from_u32(0x100), b"proxy shutting down");
    endpoint.wait_idle().await;
    Ok(())
}

async fn shutdown_signal() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            _ = terminate.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await
}
