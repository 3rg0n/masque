//! Client connections and packet-oriented CONNECT-UDP tunnels.

use std::{
    borrow::Cow,
    fmt,
    future::poll_fn,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::Poll,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use h3::{ConnectionState, error::Code, ext::Protocol};
use http::{HeaderMap, Method, Request, StatusCode, Uri, uri::Authority};
use tokio::{sync::oneshot, time::timeout};

use crate::{
    DatagramPacer, DatagramSendPolicy, PacketStats, Target,
    datagram::DatagramOptions,
    h3_guard,
    wire::{
        CAPSULE_PROTOCOL, DatagramOutlet, Receiver, Routes, SendOutcome, Sender,
        has_content_headers, mark_credentials_sensitive,
    },
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

struct Session {
    conn: quinn::Connection,
    routes: Routes,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.conn
            .close(quinn::VarInt::from_u32(0x100), b"MASQUE session closed");
    }
}

/// An HTTP/3 connection that can carry multiple independent UDP tunnels.
#[derive(Clone)]
pub struct Client {
    session: Arc<Session>,
    requests: h3::client::SendRequest<h3_guard::Opener, Bytes>,
    authority: Authority,
    datagrams: bool,
    datagram_options: DatagramOptions,
}

impl Client {
    /// Connect to the proxy using an endpoint configured with HTTP/3 TLS.
    ///
    /// The authority supplies the certificate name and HTTP :authority. The
    /// socket address identifies the QUIC peer. Set `datagrams` to false for
    /// Capsule Protocol-only operation.
    pub async fn connect(
        endpoint: &quinn::Endpoint,
        proxy: SocketAddr,
        authority: Authority,
        datagrams: bool,
    ) -> Result<Self> {
        ensure!(
            crate::valid_authority(&authority),
            "invalid proxy authority"
        );
        timeout(HANDSHAKE_TIMEOUT, async {
            let host = authority.host();
            let conn = endpoint
                .connect(proxy, host.trim_matches(['[', ']']))?
                .await?;
            let session = Arc::new(Session {
                conn,
                routes: Routes::default(),
            });
            let datagrams = datagrams && session.conn.max_datagram_size().is_some();
            let (mut driver, requests) = h3::client::builder()
                .enable_datagram(datagrams)
                .max_field_section_size(h3_guard::FIELD_SECTION_LIMIT)
                .build(h3_guard::Connection::new(session.conn.clone()))
                .await?;
            let (settings_tx, settings_rx) = oneshot::channel();
            tokio::spawn(async move {
                let settings = poll_fn(|cx| {
                    let close = driver.poll_close(cx);
                    if let Cow::Borrowed(settings) = driver.settings() {
                        return Poll::Ready(Ok((
                            settings.enable_extended_connect(),
                            settings.enable_datagram(),
                        )));
                    }
                    close.map(Err)
                })
                .await;
                if settings_tx.send(settings).is_ok() {
                    driver.wait_idle().await;
                }
            });
            let (extended_connect, peer_datagrams) = settings_rx.await??;
            ensure!(
                extended_connect,
                "proxy did not advertise HTTP/3 Extended CONNECT"
            );
            let datagrams = datagrams && peer_datagrams;
            if datagrams {
                tokio::spawn(session.routes.clone().dispatch(session.conn.clone(), None));
            }
            Ok(Self {
                session,
                requests,
                authority,
                datagrams,
                datagram_options: DatagramOptions::default(),
            })
        })
        .await
        .context("timed out connecting to the MASQUE proxy")?
    }

    /// Set the QUIC send-buffer policy for tunnels opened through this client handle.
    pub fn with_datagram_send_policy(mut self, policy: DatagramSendPolicy) -> Self {
        self.datagram_options.policy = policy;
        self
    }

    /// Share a send budget across tunnels and clients using the same endpoint.
    pub fn with_datagram_pacer(mut self, pacer: DatagramPacer) -> Self {
        self.datagram_options.pacer = Some(pacer);
        self
    }

    /// Set the number of queued inbound packets per new tunnel. Default is 32.
    pub fn with_datagram_receive_queue(mut self, packets: usize) -> Result<Self> {
        self.datagram_options.set_receive_queue(packets)?;
        Ok(self)
    }

    /// Packet observations across tunnels on this connection.
    pub fn packet_stats(&self) -> PacketStats {
        self.session.routes.counters.snapshot()
    }

    /// Quinn's transport counters for this connection.
    pub fn transport_stats(&self) -> quinn::ConnectionStats {
        self.session.conn.stats()
    }

    /// Close this connection and all of its tunnels, including other clones.
    pub fn close(&self) {
        self.session
            .conn
            .close(quinn::VarInt::from_u32(0x100), b"MASQUE session closed");
    }

    /// Wait for this connection to close and return the underlying QUIC reason.
    pub async fn closed(&self) -> quinn::ConnectionError {
        self.session.conn.closed().await
    }

    /// Open a UDP tunnel using the default MASQUE URI template.
    pub async fn open_tunnel(&self, target: &Target) -> Result<Tunnel> {
        self.open_tunnel_with_headers(target, HeaderMap::new())
            .await
    }

    /// Open a tunnel with additional request headers, such as Proxy-Authorization.
    ///
    /// Tunnel framing and authority are controlled by the client. Rejection
    /// responses can be inspected by downcasting the error to [`TunnelRejected`].
    pub async fn open_tunnel_with_headers(
        &self,
        target: &Target,
        mut headers: HeaderMap,
    ) -> Result<Tunnel> {
        ensure!(
            !has_content_headers(&headers)
                && [
                    "host",
                    "connection",
                    "upgrade",
                    "keep-alive",
                    "proxy-connection",
                    "te",
                    "trailer",
                    CAPSULE_PROTOCOL
                ]
                .iter()
                .all(|name| !headers.contains_key(*name)),
            "headers cannot override CONNECT-UDP framing or authority"
        );
        mark_credentials_sensitive(&mut headers);
        timeout(HANDSHAKE_TIMEOUT, self.request_tunnel(target, headers))
            .await
            .context("timed out opening CONNECT-UDP tunnel")?
    }

    async fn request_tunnel(&self, target: &Target, headers: HeaderMap) -> Result<Tunnel> {
        let uri = Uri::builder()
            .scheme("https")
            .authority(self.authority.clone())
            .path_and_query(target.path())
            .build()?;
        let mut request = Request::builder()
            .method(Method::CONNECT)
            .uri(uri)
            .body(())?;
        *request.headers_mut() = headers;
        request
            .headers_mut()
            .insert(CAPSULE_PROTOCOL, http::HeaderValue::from_static("?1"));
        request.extensions_mut().insert(Protocol::CONNECT_UDP);

        let mut stream = self.requests.clone().send_request(request).await?;
        let id = stream.id().index();
        let route = self.datagrams.then(|| {
            self.session
                .routes
                .register(id, self.datagram_options.receive_queue)
        });
        let response = loop {
            let mut response = stream.recv_response().await?;
            mark_credentials_sensitive(response.headers_mut());
            if !response.status().is_informational() {
                break response;
            }
        };
        if !response.status().is_success() {
            stream.stop_sending(Code::H3_REQUEST_CANCELLED);
            stream.stop_stream(Code::H3_REQUEST_CANCELLED);
            return Err(TunnelRejected {
                status: response.status(),
                headers: response.into_parts().0.headers,
            }
            .into());
        }
        if matches!(
            response.status(),
            StatusCode::NO_CONTENT | StatusCode::RESET_CONTENT | StatusCode::PARTIAL_CONTENT
        ) || has_content_headers(response.headers())
        {
            stream.stop_sending(Code::H3_MESSAGE_ERROR);
            stream.stop_stream(Code::H3_MESSAGE_ERROR);
            anyhow::bail!("invalid CONNECT-UDP response");
        }

        let (send, recv) = stream.split();
        let peer_closed = Arc::new(AtomicBool::new(false));
        Ok(Tunnel {
            response_headers: response.into_parts().0.headers,
            send: TunnelSender {
                inner: Sender::new(
                    send,
                    self.datagrams.then(|| DatagramOutlet {
                        conn: self.session.conn.clone(),
                        policy: self.datagram_options.policy,
                        pacer: self.datagram_options.pacer.clone(),
                        counters: self.session.routes.counters.clone(),
                    }),
                    id,
                ),
                _session: self.session.clone(),
                _requests: self.requests.clone(),
                peer_closed: peer_closed.clone(),
            },
            recv: TunnelReceiver {
                inner: Receiver::new(recv, route),
                _session: self.session.clone(),
                _requests: self.requests.clone(),
                peer_closed,
            },
        })
    }
}

/// An HTTP response that declined the CONNECT-UDP tunnel.
pub struct TunnelRejected {
    status: StatusCode,
    headers: HeaderMap,
}

impl TunnelRejected {
    pub fn status(&self) -> StatusCode {
        self.status
    }

    /// Response metadata such as Proxy-Authenticate and Proxy-Status.
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }
}

impl fmt::Debug for TunnelRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelRejected")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for TunnelRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CONNECT-UDP rejected with {}", self.status)
    }
}

impl std::error::Error for TunnelRejected {}

/// A CONNECT-UDP request stream with packet-oriented send and receive.
pub struct Tunnel {
    response_headers: HeaderMap,
    send: TunnelSender,
    recv: TunnelReceiver,
}

impl Tunnel {
    /// Metadata from the proxy's successful CONNECT response.
    pub fn response_headers(&self) -> &HeaderMap {
        &self.response_headers
    }

    /// Current maximum UDP payload size, including the effect of the QUIC path MTU.
    pub fn max_payload_size(&self) -> usize {
        self.send.max_payload_size()
    }

    /// Send one UDP payload. QUIC DATAGRAM delivery is unreliable.
    pub async fn send(&mut self, payload: &[u8]) -> Result<()> {
        self.send.send(payload).await
    }

    /// Receive one UDP payload, or `None` once the tunnel closes.
    pub async fn recv(&mut self) -> Result<Option<Bytes>> {
        self.recv.recv().await
    }

    /// Split the tunnel for independent send and receive tasks.
    pub fn split(self) -> (TunnelSender, TunnelReceiver) {
        (self.send, self.recv)
    }

    /// Finish the request stream and stop receiving packets.
    pub async fn close(self) -> Result<()> {
        self.send.finish().await
    }
}

/// The sending half of a UDP tunnel.
pub struct TunnelSender {
    inner: Sender<h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>>,
    _requests: h3::client::SendRequest<h3_guard::Opener, Bytes>,
    _session: Arc<Session>,
    peer_closed: Arc<AtomicBool>,
}

impl TunnelSender {
    /// Current maximum UDP payload size, which can change as the QUIC path MTU changes.
    pub fn max_payload_size(&self) -> usize {
        self.inner.max_payload_size()
    }

    /// Send one UDP payload. Await completion before sending another payload.
    pub async fn send(&mut self, payload: &[u8]) -> Result<()> {
        ensure!(
            !self.peer_closed.load(Ordering::Acquire),
            "peer has closed the tunnel"
        );
        match self.inner.send(payload).await? {
            SendOutcome::Sent => Ok(()),
            SendOutcome::Oversized => {
                anyhow::bail!("payload exceeds the tunnel's current UDP size limit")
            }
            SendOutcome::BackpressureTimeout => Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "QUIC datagram send buffer stayed full",
            )
            .into()),
        }
    }

    /// Finish the HTTP/3 request stream. The proxy then closes the UDP tunnel.
    pub async fn finish(mut self) -> Result<()> {
        self.inner.finish().await
    }
}

/// The receiving half of a UDP tunnel.
pub struct TunnelReceiver {
    inner: Receiver<h3::client::RequestStream<h3_guard::Recv, Bytes>>,
    _requests: h3::client::SendRequest<h3_guard::Opener, Bytes>,
    _session: Arc<Session>,
    peer_closed: Arc<AtomicBool>,
}

impl TunnelReceiver {
    /// Receive one UDP payload, or `None` once the tunnel closes.
    pub async fn recv(&mut self) -> Result<Option<Bytes>> {
        let result = self.inner.recv().await;
        if !matches!(result, Ok(Some(_))) {
            self.peer_closed.store(true, Ordering::Release);
        }
        result
    }
}
