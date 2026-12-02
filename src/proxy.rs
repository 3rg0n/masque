//! HTTP/3 CONNECT-UDP proxy with an explicit destination allowlist.

use std::{
    collections::{HashMap, HashSet, hash_map::RandomState},
    hash::BuildHasher,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use anyhow::{Result, ensure};
use bytes::Bytes;
use h3::{error::Code, ext::Protocol, server::RequestResolver};
use http::{HeaderValue, Method, Response, StatusCode, header::PROXY_AUTHENTICATE};
use rustls::pki_types::CertificateDer;
use tokio::{
    net::UdpSocket,
    sync::Semaphore,
    task::JoinSet,
    time::{Instant, sleep, timeout},
};

use crate::{
    Authorization, DatagramPacer, DatagramSendPolicy, PacketStats, Target, TunnelGrant,
    TunnelRequest,
    admission::{AuditBudget, Quota},
    authorization::Authorizer,
    datagram::{DatagramOptions, PacketCounters},
    h3_guard,
    wire::{
        CAPSULE_PROTOCOL, DatagramOutlet, MAX_UDP_PAYLOAD, Receiver, Routes, SendOutcome, Sender,
        has_content_headers, mark_credentials_sensitive,
    },
};

/// Proxy configuration. Destinations are matched against resolved socket addresses.
pub struct Proxy {
    state: Arc<ProxyState>,
    authorizer: Option<Arc<Authorizer>>,
    datagram_options: DatagramOptions,
    #[cfg(feature = "otlp")]
    auth_metrics: Option<Arc<crate::auth_metrics::AuthMetrics>>,
}

struct ProxyState {
    allowed: HashSet<SocketAddr>,
    datagrams: bool,
    limits: ProxyLimits,
    connections: Arc<Semaphore>,
    source_connections: Arc<Quota<IpAddr>>,
    tunnels: Semaphore,
    principal_tunnels: Arc<Quota<Principal>>,
    dns: Arc<Semaphore>,
    principal_dns: Arc<Quota<Principal>>,
    counters: Arc<PacketCounters>,
    active_transports: Mutex<HashMap<usize, quinn::Connection>>,
    next_connection: AtomicU64,
    audit_subjects: RandomState,
    audit_budget: AuditBudget,
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
enum Principal {
    Certificate([u8; 32]),
    Address(IpAddr),
}

/// Resource and time limits for one proxy instance.
#[derive(Clone, Debug)]
pub struct ProxyLimits {
    /// Concurrent QUIC handshakes and established connections.
    pub connections: usize,
    /// Concurrent handshakes and connections from one source IP.
    pub connections_per_source: usize,
    /// Concurrent request tasks, including setup, on one QUIC connection.
    pub tunnels_per_connection: usize,
    /// Concurrent tunnel setup operations and open tunnels across all connections.
    pub tunnels: usize,
    /// Concurrent tunnel setups and open tunnels per client certificate or source IP.
    pub tunnels_per_principal: usize,
    /// Concurrent blocking DNS queries, including queries whose request timed out.
    pub dns_lookups: usize,
    /// Concurrent DNS lookups per client certificate or source IP.
    pub dns_lookups_per_principal: usize,
    /// Early QUIC packets retained per connection. Zero disables buffering.
    pub early_datagrams: usize,
    /// Early packet retention override. The default uses the measured QUIC RTT.
    pub early_datagram_window: Option<Duration>,
    /// How long the proxy waits for the asynchronous authorization decision.
    pub authorization_timeout: Duration,
    /// How long an open tunnel can go without forwarding a packet.
    pub idle_timeout: Duration,
    /// Maximum time a tunnel can stay open after authorization.
    pub tunnel_lifetime: Duration,
}

impl Default for ProxyLimits {
    fn default() -> Self {
        Self {
            connections: 128,
            connections_per_source: 16,
            tunnels_per_connection: 32,
            tunnels: 256,
            tunnels_per_principal: 128,
            dns_lookups: 32,
            dns_lookups_per_principal: 4,
            early_datagrams: 0,
            early_datagram_window: None,
            authorization_timeout: Duration::from_secs(3),
            idle_timeout: Duration::from_secs(120),
            tunnel_lifetime: Duration::from_secs(3600),
        }
    }
}

impl Proxy {
    /// Create a proxy that can forward to the specified IP and port pairs.
    ///
    /// Set `datagrams` to false to advertise Capsule Protocol-only operation.
    pub fn new(allowed: impl IntoIterator<Item = SocketAddr>, datagrams: bool) -> Result<Self> {
        Self::with_limits(allowed, datagrams, ProxyLimits::default())
    }

    /// Construct a proxy with custom limits. Zero is only valid for early datagrams.
    pub fn with_limits(
        allowed: impl IntoIterator<Item = SocketAddr>,
        datagrams: bool,
        limits: ProxyLimits,
    ) -> Result<Self> {
        let allowed: HashSet<_> = allowed.into_iter().collect();
        ensure!(
            !allowed.is_empty(),
            "at least one UDP destination must be allowed"
        );
        ensure!(
            allowed.iter().all(|address| {
                let ip = address.ip().to_canonical();
                address.port() != 0
                    && !ip.is_unspecified()
                    && !ip.is_multicast()
                    && ip != Ipv4Addr::BROADCAST
            }),
            "allowlist requires unicast destinations and nonzero ports"
        );
        ensure!(
            [
                limits.connections,
                limits.connections_per_source,
                limits.tunnels_per_connection,
                limits.tunnels,
                limits.tunnels_per_principal,
                limits.dns_lookups,
                limits.dns_lookups_per_principal,
            ]
            .into_iter()
            .all(|limit| (1..=Semaphore::MAX_PERMITS).contains(&limit))
                && limits.early_datagrams <= 1024
                && limits.early_datagram_window.is_none_or(|window| {
                    !window.is_zero() && window <= Duration::from_millis(250)
                })
                && !limits.authorization_timeout.is_zero()
                && !limits.idle_timeout.is_zero()
                && !limits.tunnel_lifetime.is_zero(),
            "invalid proxy resource limits"
        );
        Ok(Self {
            state: Arc::new(ProxyState {
                allowed,
                datagrams,
                connections: Arc::new(Semaphore::new(limits.connections)),
                source_connections: Arc::default(),
                tunnels: Semaphore::new(limits.tunnels),
                principal_tunnels: Arc::default(),
                dns: Arc::new(Semaphore::new(limits.dns_lookups)),
                principal_dns: Arc::default(),
                counters: Arc::default(),
                active_transports: Mutex::default(),
                next_connection: AtomicU64::default(),
                audit_subjects: RandomState::new(),
                audit_budget: AuditBudget::default(),
                limits,
            }),
            authorizer: None,
            datagram_options: DatagramOptions::default(),
            #[cfg(feature = "otlp")]
            auth_metrics: None,
        })
    }

    /// Record authentication and grant metrics with a caller-supplied OpenTelemetry meter.
    #[cfg(feature = "otlp")]
    pub fn with_otel_meter(mut self, meter: &opentelemetry::metrics::Meter) -> Self {
        self.auth_metrics = Some(Arc::new(crate::auth_metrics::AuthMetrics::new(meter)));
        self
    }

    /// Set the QUIC send-buffer policy for replies to clients.
    pub fn with_datagram_send_policy(mut self, policy: DatagramSendPolicy) -> Self {
        self.datagram_options.policy = policy;
        self
    }

    /// Share one reply send budget across all connections handled by this proxy.
    pub fn with_datagram_pacer(mut self, pacer: DatagramPacer) -> Self {
        self.datagram_options.pacer = Some(pacer);
        self
    }

    /// Set the number of queued inbound packets per tunnel. Default is 32.
    pub fn with_datagram_receive_queue(mut self, packets: usize) -> Result<Self> {
        self.datagram_options.set_receive_queue(packets)?;
        Ok(self)
    }

    /// Packet observations across all tunnels served by this proxy.
    pub fn packet_stats(&self) -> PacketStats {
        self.state.counters.snapshot()
    }

    /// Number of active HTTP/3 connections, excluding incomplete handshakes.
    pub fn active_connections(&self) -> usize {
        self.state.active_transports.lock().unwrap().len()
    }

    /// Quinn transport snapshots for the currently handled HTTP/3 connections.
    pub fn transport_stats(&self) -> Vec<quinn::ConnectionStats> {
        self.state
            .active_transports
            .lock()
            .unwrap()
            .values()
            .map(quinn::Connection::stats)
            .collect()
    }

    /// Authorize every eligible tunnel before DNS resolution or UDP socket setup.
    ///
    /// The future is subject to the authorization timeout. Keep blocking work
    /// off the async runtime. An allow decision remains subject to the proxy's
    /// destination allowlist.
    pub fn with_authorizer<F, Fut>(mut self, authorize: F) -> Self
    where
        F: Fn(TunnelRequest) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Authorization> + Send + 'static,
    {
        self.authorizer = Some(Arc::new(move |request| Box::pin(authorize(request))));
        self
    }

    /// Serve incoming HTTP/3 connections on a configured Quinn server endpoint.
    /// Non-loopback listeners require a client certificate verified by the
    /// endpoint's TLS configuration or an explicit tunnel authorizer.
    /// Use `server_config_with_client_ca` to configure certificate verification.
    pub async fn serve(&self, endpoint: &quinn::Endpoint) -> Result<()> {
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                Some(result) = connections.join_next(), if !connections.is_empty() => {
                    if let Err(err) = result {
                        tracing::warn!(panic = err.is_panic(), "proxy connection task failed");
                    }
                }
                incoming = endpoint.accept() => {
                    let Some(incoming) = incoming else { break };
                    if !incoming.remote_address_validated() {
                        // Validate the source before allocating connection state or doing TLS work.
                        let _ = incoming.retry();
                        continue;
                    }
                    let Ok(permit) = self.state.connections.clone().try_acquire_owned() else {
                        incoming.refuse();
                        continue;
                    };
                    let source = incoming.remote_address().ip().to_canonical();
                    let Some(source_permit) = self.state.source_connections.acquire(source, self.state.limits.connections_per_source) else {
                        incoming.refuse();
                        continue;
                    };
                    let local_only = endpoint.local_addr()?.ip().to_canonical().is_loopback();
                    let state = self.state.clone();
                    let authorizer = self.authorizer.clone();
                    let datagram_options = self.datagram_options.clone();
                    #[cfg(feature = "otlp")]
                    let auth_metrics = self.auth_metrics.clone();
                    connections.spawn(async move {
                        let _permits = (permit, source_permit);
                        let result = async {
                            let handshake = timeout(Duration::from_secs(10), incoming).await;
                            #[cfg(feature = "otlp")]
                            if let Some(metrics) = &auth_metrics {
                                metrics.handshake(&handshake);
                            }
                            serve_connection(handshake??, state, authorizer, datagram_options, source,
                                local_only && source.is_loopback(),
                                #[cfg(feature = "otlp")]
                                auth_metrics,
                            ).await
                        }.await;
                        if result.is_err() {
                            tracing::debug!("HTTP/3 connection ended with an error");
                        }
                    });
                }
            }
        }
        connections.shutdown().await;
        Ok(())
    }
}

struct ConnectionContext {
    conn: quinn::Connection,
    state: Arc<ProxyState>,
    authorizer: Option<Arc<Authorizer>>,
    peer_certificates: Arc<[CertificateDer<'static>]>,
    principal: Principal,
    audit_id: u64,
    local_only: bool,
    datagrams: bool,
    routes: Routes,
    datagram_options: DatagramOptions,
    failed_resolutions: AtomicUsize,
    #[cfg(feature = "otlp")]
    auth_metrics: Option<Arc<crate::auth_metrics::AuthMetrics>>,
}

impl ConnectionContext {
    fn grant_ended(&self, grant: Option<&TunnelGrant>) -> bool {
        let Some(_reason) = grant.and_then(TunnelGrant::end_reason) else {
            return false;
        };
        #[cfg(feature = "otlp")]
        if let Some(metrics) = &self.auth_metrics {
            metrics.grant_ended(_reason);
        }
        true
    }

    fn audit(&self, stream: u64, status: StatusCode, reason: Option<&'static str>) {
        #[cfg(feature = "otlp")]
        tracing::Span::current().record("http.response.status_code", i64::from(status.as_u16()));
        if let Some(suppressed) = self.state.audit_budget.record(std::time::Instant::now()) {
            tracing::info!(name: "masque.admission", target: "masque::admission", connection = self.audit_id, stream,
                event.name = "masque.admission",
                subject = self.state.audit_subjects.hash_one(self.principal),
                status = status.as_u16(), reason = reason.unwrap_or("response"), suppressed,
                "CONNECT-UDP admission");
        }
    }
}

impl Drop for ConnectionContext {
    fn drop(&mut self) {
        self.state
            .active_transports
            .lock()
            .unwrap()
            .remove(&self.conn.stable_id());
    }
}

async fn serve_connection(
    conn: quinn::Connection,
    state: Arc<ProxyState>,
    authorizer: Option<Arc<Authorizer>>,
    datagram_options: DatagramOptions,
    source: IpAddr,
    local_only: bool,
    #[cfg(feature = "otlp")] auth_metrics: Option<Arc<crate::auth_metrics::AuthMetrics>>,
) -> Result<()> {
    let peer_certificates: Arc<[CertificateDer<'static>]> = conn
        .peer_identity()
        .and_then(|identity| identity.downcast::<Vec<CertificateDer<'static>>>().ok())
        .map_or_else(|| Arc::from([]), |chain| Arc::from(*chain));
    let principal = peer_certificates.first().map_or_else(
        || Principal::Address(source),
        |certificate| {
            Principal::Certificate(
                ring::digest::digest(&ring::digest::SHA256, certificate.as_ref())
                    .as_ref()
                    .try_into()
                    .expect("SHA-256 digest length"),
            )
        },
    );
    let audit_id = state.next_connection.fetch_add(1, Ordering::Relaxed);
    let datagrams = state.datagrams && conn.max_datagram_size().is_some();
    let mut h3 = timeout(
        Duration::from_secs(10),
        h3::server::builder()
            .enable_extended_connect(true)
            .enable_datagram(datagrams)
            .max_field_section_size(h3_guard::FIELD_SECTION_LIMIT)
            .build(h3_guard::Connection::new(conn.clone())),
    )
    .await??;
    let routes = Routes::with_counters(state.limits.early_datagrams, state.counters.clone());
    let context = Arc::new(ConnectionContext {
        conn,
        state,
        authorizer,
        peer_certificates,
        principal,
        audit_id,
        local_only,
        datagrams,
        routes,
        datagram_options,
        failed_resolutions: AtomicUsize::new(0),
        #[cfg(feature = "otlp")]
        auth_metrics,
    });
    context
        .state
        .active_transports
        .lock()
        .unwrap()
        .insert(context.conn.stable_id(), context.conn.clone());
    let mut tasks = JoinSet::new();
    let datagram_dispatch = async {
        if datagrams {
            context
                .routes
                .clone()
                .dispatch(
                    context.conn.clone(),
                    context.state.limits.early_datagram_window,
                )
                .await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    tokio::pin!(datagram_dispatch);
    loop {
        tokio::select! {
            _ = context.conn.closed() => return Ok(()),
            _ = &mut datagram_dispatch => return Ok(()),
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                if let Err(err) = result {
                    tracing::warn!(panic = err.is_panic(), "proxy tunnel task failed");
                }
            }
            request = h3.accept(), if tasks.len() < context.state.limits.tunnels_per_connection => {
                let Some(request) = request? else { return Ok(()) };
                let context = context.clone();
                tasks.spawn(async move {
                    if handle_request(request, &context).await.is_err() {
                        tracing::debug!(connection = context.audit_id, "CONNECT-UDP request ended with an error");
                    }
                });
            }
        }
    }
}

type RequestStream = h3::server::RequestStream<h3_guard::Bidi, Bytes>;

#[cfg_attr(feature = "otlp", tracing::instrument(name = "masque.connect_udp", target = "masque::tunnel", skip_all, fields(http.response.status_code = tracing::field::Empty, otel.kind = "server")))]
async fn handle_request(
    request: RequestResolver<h3_guard::Connection, Bytes>,
    context: &ConnectionContext,
) -> Result<()> {
    let resolved = timeout(Duration::from_secs(10), request.resolve_request())
        .await
        .map_err(anyhow::Error::from)
        .and_then(|result| result.map_err(anyhow::Error::from));
    let (request, mut stream) = match resolved {
        Ok(request) => request,
        Err(error) => {
            // h3 may retain bookkeeping if the initial request never resolves.
            if context.failed_resolutions.fetch_add(1, Ordering::Relaxed) >= 31 {
                context.conn.close(
                    quinn::VarInt::from_u32(0x107),
                    b"excessive incomplete requests",
                );
            }
            return Err(error);
        }
    };
    let state = &context.state;
    if request.method() != Method::CONNECT
        || request.extensions().get::<Protocol>() != Some(&Protocol::CONNECT_UDP)
    {
        return reject(context, stream, StatusCode::METHOD_NOT_ALLOWED, None).await;
    }
    if request.uri().scheme_str() != Some("https")
        || !request
            .uri()
            .authority()
            .is_some_and(crate::valid_authority)
        || request.uri().query().is_some()
        || has_content_headers(request.headers())
    {
        context.audit(
            stream.id().index(),
            StatusCode::BAD_REQUEST,
            Some("invalid_request"),
        );
        stream.stop_sending(Code::H3_MESSAGE_ERROR);
        stream.stop_stream(Code::H3_MESSAGE_ERROR);
        return Ok(());
    }
    let Ok(target) = Target::from_path(request.uri().path()) else {
        return reject(context, stream, StatusCode::BAD_REQUEST, None).await;
    };

    let Ok(_permit) = state.tunnels.try_acquire() else {
        return reject(context, stream, StatusCode::SERVICE_UNAVAILABLE, None).await;
    };
    let Some(_principal_permit) = state
        .principal_tunnels
        .acquire(context.principal, state.limits.tunnels_per_principal)
    else {
        return reject(
            context,
            stream,
            StatusCode::SERVICE_UNAVAILABLE,
            Some("principal_capacity"),
        )
        .await;
    };
    let decision = if let Some(authorizer) = &context.authorizer {
        let (mut parts, ()) = request.into_parts();
        mark_credentials_sensitive(&mut parts.headers);
        let authority = parts.uri.authority().expect("validated authority").clone();
        #[cfg(feature = "otlp")]
        let started = context.auth_metrics.as_ref().map(|_| Instant::now());
        let decision = timeout(state.limits.authorization_timeout, async {
            authorizer(TunnelRequest {
                target: target.clone(),
                authority,
                headers: parts.headers,
                peer_addr: context.conn.remote_address(),
                peer_certificates: context.peer_certificates.clone(),
            })
            .await
        })
        .await;
        #[cfg(feature = "otlp")]
        if let (Some(metrics), Some(started)) = (&context.auth_metrics, started) {
            metrics.policy(&decision, started.elapsed());
        }
        match decision {
            Ok(decision) => decision,
            Err(_) => {
                return reject(
                    context,
                    stream,
                    StatusCode::SERVICE_UNAVAILABLE,
                    Some("policy_timeout"),
                )
                .await;
            }
        }
    } else if context.local_only || !context.peer_certificates.is_empty() {
        #[cfg(feature = "otlp")]
        if let Some(metrics) = &context.auth_metrics {
            let source = if context.peer_certificates.is_empty() {
                "loopback"
            } else {
                "mtls"
            };
            metrics.decision(source, "allow");
        }
        Authorization::Allow
    } else {
        #[cfg(feature = "otlp")]
        if let Some(metrics) = &context.auth_metrics {
            metrics.decision("identity", "identity_required");
        }
        return reject(
            context,
            stream,
            StatusCode::FORBIDDEN,
            Some("client_identity_required"),
        )
        .await;
    };
    let (allowed_for_request, grant) = match decision {
        Authorization::Allow => (None, None),
        Authorization::AllowOnly(addresses) => (Some(addresses), None),
        Authorization::Granted { grant, allowed } => (allowed, Some(grant)),
        Authorization::Challenge(challenge) => {
            return respond_rejected(
                context,
                stream,
                StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                None,
                Some(challenge),
            )
            .await;
        }
        Authorization::Deny => {
            return reject(
                context,
                stream,
                StatusCode::FORBIDDEN,
                Some("policy_denied"),
            )
            .await;
        }
        Authorization::Unavailable => {
            return reject(
                context,
                stream,
                StatusCode::SERVICE_UNAVAILABLE,
                Some("policy_unavailable"),
            )
            .await;
        }
    };
    let active = || grant.as_ref().is_none_or(TunnelGrant::is_active);
    let revoked = async {
        match &grant {
            Some(grant) => grant.clone().inactive().await,
            None => std::future::pending::<()>().await,
        }
    };
    tokio::pin!(revoked);
    if context.grant_ended(grant.as_ref()) {
        return reject(context, stream, StatusCode::FORBIDDEN, None).await;
    }
    let allowed = |address: &SocketAddr| {
        state.allowed.contains(address)
            && allowed_for_request
                .as_ref()
                .is_none_or(|addresses| addresses.contains(address))
    };
    if !state
        .allowed
        .iter()
        .any(|address| address.port() == target.port() && allowed(address))
    {
        return reject(
            context,
            stream,
            StatusCode::FORBIDDEN,
            Some("destination_ip_prohibited"),
        )
        .await;
    }
    let addresses = if let Ok(ip) = target.host().parse() {
        vec![SocketAddr::new(ip, target.port())]
    } else {
        let Ok(permit) = state.dns.clone().try_acquire_owned() else {
            return reject(context, stream, StatusCode::SERVICE_UNAVAILABLE, None).await;
        };
        let Some(principal_permit) = state
            .principal_dns
            .acquire(context.principal, state.limits.dns_lookups_per_principal)
        else {
            return reject(
                context,
                stream,
                StatusCode::SERVICE_UNAVAILABLE,
                Some("principal_dns_capacity"),
            )
            .await;
        };
        // The permit stays with the blocking resolver even after an HTTP timeout.
        let lookup = tokio::task::spawn_blocking(move || {
            let _permits = (permit, principal_permit);
            (target.host(), target.port())
                .to_socket_addrs()
                .map(|addresses| addresses.collect())
        });
        let resolved = tokio::select! {
            biased;
            _ = &mut revoked => {
                context.grant_ended(grant.as_ref());
                return reject(context, stream, StatusCode::FORBIDDEN, None).await;
            }
            result = timeout(Duration::from_secs(5), lookup) => result,
        };
        match resolved {
            Ok(Ok(Ok(addresses))) => addresses,
            Ok(Ok(Err(_))) => {
                return reject(context, stream, StatusCode::BAD_GATEWAY, Some("dns_error")).await;
            }
            Ok(Err(_)) => {
                return reject(context, stream, StatusCode::SERVICE_UNAVAILABLE, None).await;
            }
            Err(_) => {
                return reject(
                    context,
                    stream,
                    StatusCode::GATEWAY_TIMEOUT,
                    Some("dns_timeout"),
                )
                .await;
            }
        }
    };
    let Some(address) = addresses.into_iter().find(allowed) else {
        return reject(
            context,
            stream,
            StatusCode::FORBIDDEN,
            Some("destination_ip_prohibited"),
        )
        .await;
    };
    let bind = match address {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    };
    if context.grant_ended(grant.as_ref()) {
        return reject(context, stream, StatusCode::FORBIDDEN, None).await;
    }
    let Ok(socket) = UdpSocket::bind(bind).await else {
        return reject(
            context,
            stream,
            StatusCode::SERVICE_UNAVAILABLE,
            Some("proxy_internal_error"),
        )
        .await;
    };
    if socket.connect(address).await.is_err() {
        return reject(
            context,
            stream,
            StatusCode::BAD_GATEWAY,
            Some("destination_ip_unroutable"),
        )
        .await;
    }
    if context.grant_ended(grant.as_ref()) {
        return reject(context, stream, StatusCode::FORBIDDEN, None).await;
    }
    let id = stream.id().index();
    let route = context.datagrams.then(|| {
        context
            .routes
            .register(id, context.datagram_options.receive_queue)
    });
    let response = Response::builder()
        .header(CAPSULE_PROTOCOL, "?1")
        .body(())?;
    tokio::select! {
        biased;
        _ = &mut revoked => {
            context.grant_ended(grant.as_ref());
            context.audit(id, StatusCode::FORBIDDEN, Some("grant_inactive"));
            stream.stop_stream(Code::H3_REQUEST_CANCELLED);
            return Ok(());
        }
        result = stream.send_response(response) => result?,
    }
    if context.grant_ended(grant.as_ref()) {
        context.audit(id, StatusCode::FORBIDDEN, Some("grant_inactive"));
        stream.stop_stream(Code::H3_REQUEST_CANCELLED);
        return Ok(());
    }
    context.audit(id, StatusCode::OK, Some("admitted"));
    let (send, recv) = stream.split();
    let mut send = Sender::new(
        send,
        context.datagrams.then(|| DatagramOutlet {
            conn: context.conn.clone(),
            policy: context.datagram_options.policy,
            pacer: context.datagram_options.pacer.clone(),
            counters: state.counters.clone(),
        }),
        id,
    );
    let mut recv = Receiver::new(recv, route);
    let max_to_target = if address.is_ipv4() {
        65_507
    } else {
        MAX_UDP_PAYLOAD
    };
    let started = Instant::now();
    let activity = AtomicU64::new(0);
    let record_activity =
        || activity.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
    let relay = async {
        tokio::select! {
            result = async {
                while let Some(packet) = recv.recv().await? {
                    ensure!(active(), "tunnel grant inactive");
                    if packet.len() <= max_to_target {
                        socket.send(&packet).await?;
                        state.counters.backend_sent.fetch_add(1, Ordering::Relaxed);
                        record_activity();
                    } else {
                        state.counters.oversized_drops.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Ok::<_, anyhow::Error>(())
            } => result,
            result = async {
                let mut buffer = vec![0; MAX_UDP_PAYLOAD];
                loop {
                    let length = socket.recv(&mut buffer).await?;
                    state.counters.backend_received.fetch_add(1, Ordering::Relaxed);
                    ensure!(active(), "tunnel grant inactive");
                    // RFC 9298 §6.1 preserves the unreliability of the datagram path.
                    if send.send(&buffer[..length]).await? == SendOutcome::Sent {
                        record_activity();
                    }
                }
            } => result,
            _ = sleep(state.limits.tunnel_lifetime) => Ok(()),
            _ = async {
                loop {
                    let last = Duration::from_millis(activity.load(Ordering::Relaxed));
                    let remaining = state.limits.idle_timeout.saturating_sub(started.elapsed().saturating_sub(last));
                    if remaining.is_zero() { break; }
                    sleep(remaining).await;
                }
            } => Ok(()),
        }
    };
    let result = tokio::select! {
        biased;
        _ = &mut revoked => Err(anyhow::anyhow!("tunnel grant inactive")),
        result = relay => result,
    };
    drop(recv);
    drop(socket);
    if context.grant_ended(grant.as_ref()) {
        send.reset(Code::H3_REQUEST_CANCELLED);
        tracing::debug!(
            connection = context.audit_id,
            stream = id,
            "CONNECT-UDP grant ended"
        );
        return Ok(());
    }
    match result {
        Ok(()) => send.finish().await,
        Err(err) => {
            // A cancelled capsule write may have left a partial HTTP DATA frame.
            send.reset(Code::H3_CONNECT_ERROR);
            Err(err)
        }
    }
}

async fn reject(
    context: &ConnectionContext,
    stream: RequestStream,
    status: StatusCode,
    error: Option<&'static str>,
) -> Result<()> {
    respond_rejected(context, stream, status, error, None).await
}

async fn respond_rejected(
    context: &ConnectionContext,
    mut stream: RequestStream,
    status: StatusCode,
    error: Option<&'static str>,
    challenge: Option<HeaderValue>,
) -> Result<()> {
    context.audit(stream.id().index(), status, error);
    let mut response = Response::builder().status(status);
    if let Some(error) = error {
        response = response.header("proxy-status", format!("masque; error={error}"));
    }
    if let Some(challenge) = challenge {
        response = response.header(PROXY_AUTHENTICATE, challenge);
    }
    stream.send_response(response.body(())?).await?;
    stream.finish().await?;
    stream.stop_sending(Code::H3_NO_ERROR);
    Ok(())
}
