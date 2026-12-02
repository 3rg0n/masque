//! MASQUE CONNECT-UDP over HTTP/3, using RFC 9298 and RFC 9297.

mod admission;
#[cfg(feature = "otlp")]
mod auth_metrics;
pub mod authorization;
pub mod client;
mod datagram;
mod h3_guard;
pub mod proxy;
mod target;
mod wire;

pub use authorization::{Authorization, GrantHandle, TunnelGrant, TunnelRequest};
pub use client::{Client, Tunnel, TunnelRejected};
pub use datagram::{DatagramPacer, DatagramSendPolicy, PacketStats};
pub use target::Target;

use std::sync::Arc;

use anyhow::Result;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

fn valid_authority(authority: &http::uri::Authority) -> bool {
    !authority.host().is_empty() && !authority.as_str().contains('@')
}

/// Set a UDP socket's receive buffer before giving the socket to Quinn.
///
/// Returns the size reported by the OS, which may differ from the requested
/// value because of platform limits and accounting.
pub fn set_udp_receive_buffer(
    socket: &std::net::UdpSocket,
    bytes: usize,
) -> std::io::Result<usize> {
    if bytes == 0 || bytes > i32::MAX as usize {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "UDP receive buffer must fit in a positive 32-bit integer",
        ));
    }
    let socket = socket2::SockRef::from(socket);
    socket.set_recv_buffer_size(bytes)?;
    socket.recv_buffer_size()
}

/// Advertise HTTP/3 and use the caller's trust store for certificate verification.
pub fn client_config(roots: rustls::RootCertStore) -> Result<quinn::ClientConfig> {
    make_client_config(roots, None)
}

/// Configure the client to present a certificate chain and private key for mTLS.
pub fn client_config_with_identity(
    roots: rustls::RootCertStore,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<quinn::ClientConfig> {
    make_client_config(roots, Some((chain, key)))
}

fn make_client_config(
    roots: rustls::RootCertStore,
    identity: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
) -> Result<quinn::ClientConfig> {
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots);
    let mut tls = match identity {
        Some((chain, key)) => builder.with_client_auth_cert(chain, key)?,
        None => builder.with_no_client_auth(),
    };
    tls.alpn_protocols = vec![b"h3".to_vec()];
    Ok(quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls)?,
    )))
}

/// Create an HTTP/3 server configuration from a certificate chain and private key.
pub fn server_config(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<quinn::ServerConfig> {
    make_server_config(chain, key, None)
}

/// Require a client certificate signed by a trusted CA.
pub fn server_config_with_client_ca(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    roots: rustls::RootCertStore,
) -> Result<quinn::ServerConfig> {
    make_server_config(chain, key, Some(roots))
}

fn make_server_config(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    client_roots: Option<rustls::RootCertStore>,
) -> Result<quinn::ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?;
    let builder = match client_roots {
        Some(roots) => builder.with_client_cert_verifier(
            rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()?,
        ),
        None => builder.with_no_client_auth(),
    };
    let mut tls = builder.with_single_cert(chain, key)?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    Ok(quinn::ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(tls)?,
    )))
}
