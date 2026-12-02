use std::{
    net::{SocketAddr, UdpSocket},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use clap::Parser;
use http::uri::Authority;
use masque::{
    Client, DatagramPacer, DatagramSendPolicy, Target, client_config, client_config_with_identity,
    set_udp_receive_buffer,
};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};

#[derive(Parser)]
struct Args {
    #[arg(long)]
    proxy: SocketAddr,
    #[arg(long)]
    authority: Authority,
    #[arg(long)]
    ca: PathBuf,
    #[arg(long, requires = "client_key")]
    client_cert: Option<PathBuf>,
    #[arg(long, requires = "client_cert")]
    client_key: Option<PathBuf>,
    #[arg(long)]
    target_host: String,
    #[arg(long)]
    target_port: u16,
    #[arg(long, default_value = "hello")]
    message: String,
    #[arg(long)]
    capsules_only: bool,
    #[arg(long)]
    quic_recv_buffer_bytes: Option<usize>,
    #[arg(long)]
    datagram_wait_ms: Option<u64>,
    /// Shared outgoing HTTP Datagram byte rate.
    #[arg(
        long,
        requires = "datagram_burst_bytes",
        conflicts_with = "capsules_only"
    )]
    datagram_bytes_per_second: Option<u64>,
    /// Shared outgoing HTTP Datagram burst allowance in bytes.
    #[arg(long, requires = "datagram_bytes_per_second")]
    datagram_burst_bytes: Option<usize>,
    /// Maximum number of queued inbound datagrams per tunnel.
    #[arg(long, default_value_t = 32)]
    datagram_receive_queue: usize,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(&args.ca)? {
        roots.add(cert?)?;
    }
    let bind = if args.proxy.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let mut endpoint = if let Some(requested) = args.quic_recv_buffer_bytes {
        let socket = UdpSocket::bind(bind)?;
        let actual = set_udp_receive_buffer(&socket, requested)?;
        eprintln!("QUIC UDP receive buffer reports {actual} bytes");
        quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            socket,
            Arc::new(quinn::TokioRuntime),
        )?
    } else {
        quinn::Endpoint::client(bind.parse()?)?
    };
    let config = match (args.client_cert, args.client_key) {
        (Some(cert), Some(key)) => {
            let chain = CertificateDer::pem_file_iter(cert)?.collect::<Result<Vec<_>, _>>()?;
            let key = PrivateKeyDer::from_pem_file(key)?;
            client_config_with_identity(roots, chain, key)?
        }
        _ => client_config(roots)?,
    };
    endpoint.set_default_client_config(config);
    let mut client = Client::connect(&endpoint, args.proxy, args.authority, !args.capsules_only)
        .await?
        .with_datagram_receive_queue(args.datagram_receive_queue)?;
    if let (Some(rate), Some(burst)) = (args.datagram_bytes_per_second, args.datagram_burst_bytes) {
        client = client.with_datagram_pacer(DatagramPacer::new(rate, burst)?);
    }
    if let Some(ms) = args.datagram_wait_ms {
        client =
            client.with_datagram_send_policy(DatagramSendPolicy::Wait(Duration::from_millis(ms)));
    }
    let mut tunnel = client
        .open_tunnel(&Target::new(args.target_host, args.target_port)?)
        .await?;
    tunnel.send(args.message.as_bytes()).await?;
    let reply = tokio::time::timeout(Duration::from_secs(5), tunnel.recv())
        .await
        .context("timed out waiting for UDP echo")??
        .context("the proxy closed the tunnel before replying")?;
    ensure!(
        reply.as_ref() == args.message.as_bytes(),
        "received a different UDP payload"
    );
    println!("Received UDP echo: {}", String::from_utf8_lossy(&reply));
    tunnel.close().await?;
    Ok(())
}
