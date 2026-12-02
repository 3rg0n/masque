use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};

use anyhow::{Result, ensure};
use http::{HeaderMap, HeaderValue, StatusCode, header};
use masque::{
    Authorization, Client, Target, Tunnel, TunnelGrant, TunnelRejected, client_config,
    client_config_with_identity,
    proxy::{Proxy, ProxyLimits},
    server_config, server_config_with_client_ca, set_udp_receive_buffer,
};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, CertifiedKey, ExtendedKeyUsagePurpose,
    IsCa, KeyPair,
};
use rustls::{RootCertStore, pki_types::PrivatePkcs8KeyDer};
use tokio::{net::UdpSocket, time::timeout};

#[path = "load/round_trip.rs"]
mod load;

const LOOPBACK: &str = "127.0.0.1:0";
const RECEIVE_TIMEOUT: Duration = Duration::from_secs(5);

fn endpoints() -> Result<(quinn::Endpoint, quinn::Endpoint)> {
    endpoints_with_receive_buffer(None)
}

fn endpoints_with_receive_buffer(
    requested: Option<usize>,
) -> Result<(quinn::Endpoint, quinn::Endpoint)> {
    endpoints_bound_to(LOOPBACK, requested)
}

fn endpoints_bound_to(
    bind: &str,
    requested: Option<usize>,
) -> Result<(quinn::Endpoint, quinn::Endpoint)> {
    let CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let key = PrivatePkcs8KeyDer::from(signing_key.serialize_der());
    let server_config = server_config(vec![cert.der().clone()], key.into())?;
    let buffered_endpoint = |config| -> Result<quinn::Endpoint> {
        let socket = std::net::UdpSocket::bind(LOOPBACK)?;
        if let Some(requested) = requested {
            let actual = set_udp_receive_buffer(&socket, requested)?;
            println!("  QUIC socket receive buffer requested={requested}, reported={actual}");
        }
        Ok(quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            config,
            socket,
            std::sync::Arc::new(quinn::TokioRuntime),
        )?)
    };
    let server = if requested.is_some() {
        buffered_endpoint(Some(server_config))?
    } else {
        quinn::Endpoint::server(server_config, bind.parse()?)?
    };
    let mut roots = RootCertStore::empty();
    roots.add(cert.der().clone())?;
    let mut client = if requested.is_some() {
        buffered_endpoint(None)?
    } else {
        quinn::Endpoint::client(LOOPBACK.parse()?)?
    };
    client.set_default_client_config(client_config(roots)?);
    Ok((server, client))
}

#[tokio::test]
async fn wildcard_listener_requires_client_identity_or_explicit_policy() -> Result<()> {
    let (address, echo) = echo_endpoint().await?;
    for explicit_policy in [false, true] {
        let (server, endpoint) = endpoints_bound_to("0.0.0.0:0", None)?;
        let server_addr = SocketAddr::from(([127, 0, 0, 1], server.local_addr()?.port()));
        let mut proxy = Proxy::new([address], false)?;
        if explicit_policy {
            proxy = proxy.with_authorizer(|_| async { Authorization::Allow });
        }
        let server = tokio::spawn(async move { proxy.serve(&server).await });
        let client = Client::connect(&endpoint, server_addr, "localhost".parse()?, false).await?;
        let target = Target::new("127.0.0.1", address.port())?;
        let result = client.open_tunnel(&target).await;
        if explicit_policy {
            let mut tunnel = result?;
            tunnel.send(b"explicit policy").await?;
            expect_packet(&mut tunnel, b"explicit policy").await?;
        } else {
            rejection(
                &result.err().expect("identity required"),
                StatusCode::FORBIDDEN,
            );
        }
        server.abort();
    }
    echo.abort();
    Ok(())
}

#[tokio::test]
async fn connection_and_tunnel_quotas_apply_across_connections_and_release() -> Result<()> {
    let (server, endpoint) = endpoints()?;
    let (address, echo) = echo_endpoint().await?;
    let proxy = std::sync::Arc::new(Proxy::with_limits(
        [address],
        false,
        ProxyLimits {
            connections_per_source: 2,
            tunnels_per_principal: 1,
            ..ProxyLimits::default()
        },
    )?);
    let server_addr = server.local_addr()?;
    let running = proxy.clone();
    let server = tokio::spawn(async move { running.serve(&server).await });
    let connect = || Client::connect(&endpoint, server_addr, "localhost".parse().unwrap(), false);
    let first = connect().await?;
    let second = connect().await?;
    let target = Target::new("127.0.0.1", address.port())?;
    let tunnel = first.open_tunnel(&target).await?;
    let refused = second
        .open_tunnel(&target)
        .await
        .err()
        .expect("principal quota");
    rejection(&refused, StatusCode::SERVICE_UNAVAILABLE);
    assert!(timeout(RECEIVE_TIMEOUT, connect()).await?.is_err());

    tunnel.close().await?;
    first.close();
    let (replacement, mut tunnel) = timeout(RECEIVE_TIMEOUT, async {
        loop {
            if let Ok(replacement) = connect().await
                && let Ok(tunnel) = replacement.open_tunnel(&target).await
            {
                break (replacement, tunnel);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    tunnel.send(b"released").await?;
    expect_packet(&mut tunnel, b"released").await?;
    replacement.close();
    second.close();
    server.abort();
    echo.abort();
    Ok(())
}

async fn echo_endpoint() -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let echo = UdpSocket::bind(LOOPBACK).await?;
    let address = echo.local_addr()?;
    let task = tokio::spawn(async move {
        let mut buffer = vec![0; 65_535];
        while let Ok((length, sender)) = echo.recv_from(&mut buffer).await {
            echo.send_to(&buffer[..length], sender).await.unwrap();
        }
    });
    Ok((address, task))
}

async fn expect_packet(tunnel: &mut Tunnel, expected: &[u8]) -> Result<()> {
    let received = timeout(RECEIVE_TIMEOUT, tunnel.recv()).await??;
    assert_eq!(received.as_deref(), Some(expected));
    Ok(())
}

#[tokio::test]
async fn multiplexed_quic_datagrams_and_destination_policy() -> Result<()> {
    let (server, endpoint) = endpoints()?;
    let (address, echo) = echo_endpoint().await?;
    let rejected_socket = UdpSocket::bind(LOOPBACK).await?;
    let proxy = Proxy::new([address], true)?;
    let server_addr = server.local_addr()?;
    let server = tokio::spawn(async move { proxy.serve(&server).await });
    let client = Client::connect(&endpoint, server_addr, "localhost".parse()?, true).await?;
    let target = Target::new("127.0.0.1", address.port())?;
    let mut first = client.open_tunnel(&target).await?;
    let mut second = client.open_tunnel(&target).await?;
    assert!(first.max_payload_size() < 65_527);

    let rejected = Target::new("127.0.0.1", rejected_socket.local_addr()?.port())?;
    let rejection = client
        .open_tunnel(&rejected)
        .await
        .err()
        .expect("forbidden");
    assert!(rejection.to_string().contains("403"));

    // Send on both streams before receiving to detect incorrect quarter-stream ID routing.
    first.send(b"first").await?;
    second.send(b"second").await?;
    expect_packet(&mut second, b"second").await?;
    expect_packet(&mut first, b"first").await?;
    assert!(second.send(&vec![0; 65_527]).await.is_err());
    second.send(b"").await?;
    expect_packet(&mut second, b"").await?;
    first.close().await?;
    second.send(b"still open").await?;
    expect_packet(&mut second, b"still open").await?;
    second.close().await?;
    server.abort();
    echo.abort();
    Ok(())
}

#[tokio::test]
async fn capsule_fallback_with_large_and_empty_packets() -> Result<()> {
    let (server, endpoint) = endpoints()?;
    let (address, echo) = echo_endpoint().await?;
    let proxy = Proxy::new([address], false)?;
    let server_addr = server.local_addr()?;
    let server = tokio::spawn(async move { proxy.serve(&server).await });
    let client = Client::connect(&endpoint, server_addr, "localhost".parse()?, true).await?;
    let target = Target::new("localhost", address.port())?;
    let tunnel = client.open_tunnel(&target).await?;
    assert_eq!(tunnel.max_payload_size(), 65_527);
    let (mut sender, mut receiver) = tunnel.split();
    let packet = vec![0xa1; 40_000];
    sender.send(&packet).await?;
    let received = timeout(RECEIVE_TIMEOUT, receiver.recv()).await??;
    ensure!(
        received.as_deref() == Some(&packet),
        "large capsule round trip failed"
    );
    sender.send(&[]).await?;
    assert_eq!(
        timeout(RECEIVE_TIMEOUT, receiver.recv()).await??.as_deref(),
        Some(&[][..])
    );
    sender.finish().await?;
    assert!(timeout(RECEIVE_TIMEOUT, receiver.recv()).await??.is_none());
    server.abort();
    echo.abort();
    Ok(())
}

fn rejection(error: &anyhow::Error, expected: StatusCode) -> &TunnelRejected {
    let response = error
        .downcast_ref::<TunnelRejected>()
        .expect("HTTP rejection");
    assert_eq!(response.status(), expected);
    response
}

#[tokio::test]
async fn authorizes_each_request_before_dns_and_intersects_address_policy() -> Result<()> {
    let (server, endpoint) = endpoints()?;
    let server_addr = server.local_addr()?;
    let (address, echo) = echo_endpoint().await?;
    let unapproved = UdpSocket::bind(LOOPBACK).await?;
    let proxy = Proxy::new([address, unapproved.local_addr()?], true)?.with_authorizer(
        move |request| async move {
            assert!(request.peer_addr.ip().is_loopback());
            assert_eq!(request.authority.host(), "localhost");
            if let Some(credential) = request.headers.get(header::PROXY_AUTHORIZATION) {
                assert!(credential.is_sensitive());
            }
            match request
                .headers
                .get(header::PROXY_AUTHORIZATION)
                .map(HeaderValue::as_bytes)
            {
                Some(b"Bearer test-token") => Authorization::AllowOnly(vec![address]),
                Some(_) => Authorization::Deny,
                None => Authorization::Challenge(HeaderValue::from_static("Bearer realm=\"test\"")),
            }
        },
    );
    let server = tokio::spawn(async move { proxy.serve(&server).await });
    let client = Client::connect(&endpoint, server_addr, "localhost".parse()?, true).await?;
    let unresolved = Target::new("never-resolve.invalid", address.port())?;
    let err = client
        .open_tunnel(&unresolved)
        .await
        .err()
        .expect("challenge");
    let error = rejection(&err, StatusCode::PROXY_AUTHENTICATION_REQUIRED);
    assert_eq!(
        error.headers()[header::PROXY_AUTHENTICATE],
        "Bearer realm=\"test\""
    );

    let mut headers = HeaderMap::new();
    headers.insert(
        header::PROXY_AUTHORIZATION,
        HeaderValue::from_static("Bearer wrong"),
    );
    let err = client
        .open_tunnel_with_headers(&unresolved, headers.clone())
        .await
        .err()
        .expect("denial");
    rejection(&err, StatusCode::FORBIDDEN);

    headers.insert(
        header::PROXY_AUTHORIZATION,
        HeaderValue::from_static("Bearer test-token"),
    );
    let target = Target::new("localhost", address.port())?;
    let mut tunnel = client
        .open_tunnel_with_headers(&target, headers.clone())
        .await?;
    assert_eq!(tunnel.response_headers()["capsule-protocol"], "?1");
    tunnel.send(b"authorized").await?;
    expect_packet(&mut tunnel, b"authorized").await?;

    let target = Target::new("127.0.0.1", unapproved.local_addr()?.port())?;
    let err = client
        .open_tunnel_with_headers(&target, headers)
        .await
        .err()
        .expect("address restriction");
    rejection(&err, StatusCode::FORBIDDEN);
    server.abort();
    echo.abort();
    Ok(())
}

#[tokio::test]
async fn bounds_policy_time_and_releases_capacity_after_idle_tunnel() -> Result<()> {
    let (server, endpoint) = endpoints()?;
    let server_addr = server.local_addr()?;
    let (address, echo) = echo_endpoint().await?;
    let limits = ProxyLimits {
        tunnels: 1,
        authorization_timeout: Duration::from_millis(50),
        idle_timeout: Duration::from_millis(500),
        ..ProxyLimits::default()
    };
    let proxy =
        Proxy::with_limits([address], false, limits)?.with_authorizer(|request| async move {
            if request.headers.contains_key("x-wait") {
                std::future::pending().await
            } else {
                Authorization::Allow
            }
        });
    let server = tokio::spawn(async move { proxy.serve(&server).await });
    let client = Client::connect(&endpoint, server_addr, "localhost".parse()?, false).await?;
    let target = Target::new("127.0.0.1", address.port())?;
    let mut headers = HeaderMap::new();
    headers.insert("x-wait", HeaderValue::from_static("1"));
    let err = client
        .open_tunnel_with_headers(&target, headers)
        .await
        .err()
        .expect("timeout");
    rejection(&err, StatusCode::SERVICE_UNAVAILABLE);
    let mut first = client.open_tunnel(&target).await?;
    let err = client
        .open_tunnel(&target)
        .await
        .err()
        .expect("capacity rejection");
    rejection(&err, StatusCode::SERVICE_UNAVAILABLE);
    assert!(timeout(RECEIVE_TIMEOUT, first.recv()).await??.is_none());
    assert!(first.recv().await?.is_none());
    let mut next = client.open_tunnel(&target).await?;
    next.send(b"capacity restored").await?;
    expect_packet(&mut next, b"capacity restored").await?;
    server.abort();
    echo.abort();
    Ok(())
}

#[tokio::test]
async fn mtls_verifies_client_and_exposes_certificate_to_policy() -> Result<()> {
    let CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = CertifiedIssuer::self_signed(params, KeyPair::generate()?)?;
    let client_key = KeyPair::generate()?;
    let mut params = CertificateParams::new(vec!["client.test".into()])?;
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let client_cert = params.signed_by(&client_key, &issuer)?.der().clone();
    let mut client_roots = RootCertStore::empty();
    client_roots.add(issuer.der().clone())?;
    let server = quinn::Endpoint::server(
        server_config_with_client_ca(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
            client_roots,
        )?,
        LOOPBACK.parse()?,
    )?;
    let server_addr = server.local_addr()?;
    let (address, echo) = echo_endpoint().await?;
    let expected_cert = client_cert.clone();
    let proxy = Proxy::new([address], true)?.with_authorizer(move |request| {
        let approved = request.peer_certificates.first() == Some(&expected_cert);
        async move {
            if approved {
                Authorization::Allow
            } else {
                Authorization::Deny
            }
        }
    });
    let server = tokio::spawn(async move { proxy.serve(&server).await });
    let mut roots = RootCertStore::empty();
    roots.add(cert.der().clone())?;
    let mut endpoint = quinn::Endpoint::client(LOOPBACK.parse()?)?;
    endpoint.set_default_client_config(client_config(roots.clone())?);
    assert!(
        Client::connect(&endpoint, server_addr, "localhost".parse()?, true)
            .await
            .is_err()
    );
    endpoint.set_default_client_config(client_config_with_identity(
        roots,
        vec![client_cert],
        PrivatePkcs8KeyDer::from(client_key.serialize_der()).into(),
    )?);
    let client = Client::connect(&endpoint, server_addr, "localhost".parse()?, true).await?;
    let mut tunnel = client
        .open_tunnel(&Target::new("127.0.0.1", address.port())?)
        .await?;
    tunnel.send(b"mTLS").await?;
    expect_packet(&mut tunnel, b"mTLS").await?;
    server.abort();
    echo.abort();
    Ok(())
}

#[tokio::test]
async fn early_quic_datagram_waits_for_authorization() -> Result<()> {
    use std::{future::poll_fn, sync::Arc, task::Poll};

    use bytes::Bytes;
    use h3::{ConnectionState, ext::Protocol};
    use tokio::{
        sync::{Notify, oneshot},
        time::sleep,
    };

    let (server, endpoint) = endpoints()?;
    let server_addr = server.local_addr()?;
    let backend = UdpSocket::bind(LOOPBACK).await?;
    let address = backend.local_addr()?;
    let entered = Arc::new(Notify::new());
    let allow = Arc::new(Notify::new());
    let proxy = Proxy::with_limits(
        [address],
        true,
        ProxyLimits {
            early_datagrams: 8,
            early_datagram_window: Some(Duration::from_millis(250)),
            ..ProxyLimits::default()
        },
    )?
    .with_authorizer({
        let entered = entered.clone();
        let allow = allow.clone();
        move |_| {
            let allow = allow.clone();
            entered.notify_one();
            async move {
                allow.notified().await;
                Authorization::Allow
            }
        }
    });
    let server = tokio::spawn(async move { proxy.serve(&server).await });
    let conn = endpoint.connect(server_addr, "localhost")?.await?;
    let (mut driver, mut requests) = h3::client::builder()
        .enable_datagram(true)
        .build::<_, _, Bytes>(h3_quinn::Connection::new(conn.clone()))
        .await?;
    let (ready, settings) = oneshot::channel();
    let driver = tokio::spawn(async move {
        let negotiated = poll_fn(|cx| {
            let closed = driver.poll_close(cx);
            if driver.settings().enable_datagram() {
                Poll::Ready(Ok(()))
            } else {
                closed.map(Err)
            }
        })
        .await;
        let _ = ready.send(negotiated);
        driver.wait_idle().await;
    });
    timeout(RECEIVE_TIMEOUT, settings).await???;

    let uri = format!(
        "https://localhost/.well-known/masque/udp/127.0.0.1/{}/",
        address.port()
    );
    let mut request = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(uri)
        .header("capsule-protocol", "?1")
        .body(())?;
    request.extensions_mut().insert(Protocol::CONNECT_UDP);
    let mut stream = requests.send_request(request).await?;
    assert_eq!(stream.id().index(), 0);
    timeout(RECEIVE_TIMEOUT, entered.notified()).await?;
    conn.send_datagram(Bytes::from_static(b"\0\0early packet"))?;
    sleep(Duration::from_millis(20)).await;
    let mut packet = [0; 32];
    assert_eq!(
        backend.try_recv_from(&mut packet).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    allow.notify_one();
    let response = timeout(RECEIVE_TIMEOUT, stream.recv_response()).await??;
    assert_eq!(response.status(), StatusCode::OK);
    let (length, _) = timeout(RECEIVE_TIMEOUT, backend.recv_from(&mut packet))
        .await
        .map_err(|error| anyhow::anyhow!("waiting for buffered packet: {error}"))??;
    assert_eq!(&packet[..length], b"early packet");
    driver.abort();
    server.abort();
    Ok(())
}

#[tokio::test]
async fn revoking_one_grant_keeps_other_tunnels_open_and_releases_capacity() -> Result<()> {
    let (server, endpoint) = endpoints()?;
    let server_addr = server.local_addr()?;
    let (address, echo) = echo_endpoint().await?;
    let (grant, handle) = TunnelGrant::new(Instant::now() + Duration::from_secs(30));
    assert!(handle.renew(Instant::now() + Duration::from_secs(60)));
    let proxy = Proxy::with_limits(
        [address],
        false,
        ProxyLimits {
            tunnels: 2,
            ..ProxyLimits::default()
        },
    )?
    .with_authorizer(move |request| {
        let grant = grant.clone();
        async move {
            if request.headers.contains_key("x-revocable-test-session") {
                Authorization::Granted {
                    grant,
                    allowed: Some(vec![address]),
                }
            } else {
                Authorization::Allow
            }
        }
    });
    let server = tokio::spawn(async move { proxy.serve(&server).await });
    let client = Client::connect(&endpoint, server_addr, "localhost".parse()?, false).await?;
    let target = Target::new("127.0.0.1", address.port())?;
    let mut headers = HeaderMap::new();
    headers.insert("x-revocable-test-session", HeaderValue::from_static("1"));
    let mut revoked = client
        .open_tunnel_with_headers(&target, headers.clone())
        .await?;
    let mut unaffected = client.open_tunnel(&target).await?;
    revoked.send(b"before revocation").await?;
    expect_packet(&mut revoked, b"before revocation").await?;

    handle.revoke();
    assert!(!handle.renew(Instant::now() + Duration::from_secs(120)));
    let err = timeout(RECEIVE_TIMEOUT, revoked.recv())
        .await?
        .expect_err("revoked tunnel reset");
    assert!(err.to_string().contains("H3_REQUEST_CANCELLED"), "{err:#}");
    assert!(revoked.send(b"after revocation").await.is_err());
    let err = client
        .open_tunnel_with_headers(&target, headers)
        .await
        .err()
        .expect("revoked grant");
    rejection(&err, StatusCode::FORBIDDEN);

    unaffected.send(b"unaffected").await?;
    expect_packet(&mut unaffected, b"unaffected").await?;
    let mut replacement = client.open_tunnel(&target).await?;
    replacement.send(b"capacity restored").await?;
    expect_packet(&mut replacement, b"capacity restored").await?;
    server.abort();
    echo.abort();
    Ok(())
}

#[tokio::test]
async fn grant_expires_and_dropped_handles_fail_closed() -> Result<()> {
    let (server, endpoint) = endpoints()?;
    let server_addr = server.local_addr()?;
    let (address, echo) = echo_endpoint().await?;
    let (grant, handle) = TunnelGrant::new(Instant::now() + Duration::from_millis(500));
    let (second, second_handle) = TunnelGrant::new(Instant::now() + Duration::from_secs(30));
    let proxy = Proxy::new([address], true)?.with_authorizer(move |request| {
        let grant = if request.headers.contains_key("x-drop-test-handle") {
            second.clone()
        } else {
            grant.clone()
        };
        async move {
            Authorization::Granted {
                grant,
                allowed: None,
            }
        }
    });
    let server = tokio::spawn(async move { proxy.serve(&server).await });
    let client = Client::connect(&endpoint, server_addr, "localhost".parse()?, true).await?;
    let target = Target::new("127.0.0.1", address.port())?;
    let mut expiring = client.open_tunnel(&target).await?;
    let mut headers = HeaderMap::new();
    headers.insert("x-drop-test-handle", HeaderValue::from_static("1"));
    let mut dropped = client.open_tunnel_with_headers(&target, headers).await?;
    drop(second_handle);
    assert!(timeout(RECEIVE_TIMEOUT, dropped.recv()).await?.is_err());
    assert!(timeout(RECEIVE_TIMEOUT, expiring.recv()).await?.is_err());
    assert!(!handle.renew(Instant::now() + Duration::from_secs(30)));
    server.abort();
    echo.abort();
    Ok(())
}

#[tokio::test]
async fn revoked_grant_cannot_be_admitted_after_waiting_on_policy() -> Result<()> {
    use std::sync::Arc;
    use tokio::sync::Notify;

    let (server, endpoint) = endpoints()?;
    let server_addr = server.local_addr()?;
    let backend = UdpSocket::bind(LOOPBACK).await?;
    let address = backend.local_addr()?;
    let (grant, handle) = TunnelGrant::new(Instant::now() + Duration::from_secs(30));
    let evaluating = Arc::new(Notify::new());
    let complete = Arc::new(Notify::new());
    let proxy = Proxy::new([address], true)?.with_authorizer({
        let evaluating = evaluating.clone();
        let complete = complete.clone();
        move |_| {
            let grant = grant.clone();
            let complete = complete.clone();
            evaluating.notify_one();
            async move {
                complete.notified().await;
                Authorization::Granted {
                    grant,
                    allowed: None,
                }
            }
        }
    });
    let server = tokio::spawn(async move { proxy.serve(&server).await });
    let client = Client::connect(&endpoint, server_addr, "localhost".parse()?, true).await?;
    let target = Target::new("127.0.0.1", address.port())?;
    let attempt = tokio::spawn(async move { client.open_tunnel(&target).await });
    timeout(RECEIVE_TIMEOUT, evaluating.notified()).await?;
    handle.revoke();
    complete.notify_one();
    let err = timeout(RECEIVE_TIMEOUT, attempt)
        .await??
        .err()
        .expect("revoked during setup");
    rejection(&err, StatusCode::FORBIDDEN);
    let mut packet = [0; 32];
    assert_eq!(
        backend.try_recv_from(&mut packet).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    server.abort();
    Ok(())
}
