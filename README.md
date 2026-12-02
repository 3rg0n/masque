# MASQUE in Rust

Rust client library and standalone proxy service for [RFC 9298 CONNECT-UDP](https://www.rfc-editor.org/info/rfc9298/) over HTTP/3. One QUIC connection can carry multiple UDP tunnels. Each tunnel uses QUIC DATAGRAM frames when negotiated, with [RFC 9297 DATAGRAM capsules](https://www.rfc-editor.org/rfc/rfc9297.html) available when QUIC DATAGRAM is unavailable or disabled.

[Run the proxy](#run-the-proxy) · [Embed the client](#use-the-rust-client) · [Authorize tunnels](#embed-the-proxy-with-per-tunnel-authorization) · [Test performance](#testing-and-performance) · [MIT license](LICENSE)

- Run the proxy as a service with destination allowlists and optional mTLS.
- Embed the client or proxy and apply custom authorization per tunnel, including revocable grants.
- Set receive and send queue limits, apply shared pacing, and inspect packet and transport counters.

The Cargo package is `masque-connect-udp`. It provides the Rust library `masque` and the `masque` binary. Stable Rust is required. To build from a checkout, run `cargo build --locked --release`.

## Run the proxy

```sh
cargo install masque-connect-udp --locked
masque --listen 127.0.0.1:4433 --cert cert.pem --key key.pem --allow 127.0.0.1:9000
```

From a source checkout, use `cargo run --locked --` in place of `masque`.

The service listens on UDP. Pass a PEM certificate chain and private key. Repeat `--allow` to permit more destination IP and port pairs. The proxy resolves DNS names and connects to an approved IP and port. The service defaults to loopback. For a non-loopback listener, use `--client-ca clients-ca.pem` to require client certificates. `--allow-unauthenticated` explicitly permits access without client certificates for deployments that enforce access separately.

Set `--capsules-only` to use the reliable stream transport. In QUIC DATAGRAM mode, the proxy drops replies that exceed the current datagram size limit. ICMP Packet Too Big generation is outside the current implementation.

For bursty traffic, `--quic-recv-buffer-bytes 1048576` requests a larger receive buffer on the proxy's QUIC socket. The service logs the size the OS actually grants. The client example accepts the same flag. Library users can call `set_udp_receive_buffer` before passing a socket to `quinn::Endpoint::new`.

The default datagram send policy waits for send-queue space without evicting queued packets. Use `--datagram-wait-ms 2` on the service or example to bound that wait, or set the policy with `with_datagram_send_policy` in the library. A wait timeout drops the proxy reply or returns an I/O timeout to the client caller. Use `DatagramSendPolicy::Immediate` to opt in to Quinn's immediate enqueue and eviction policy.

Use `--datagram-bytes-per-second 64500000 --datagram-burst-bytes 33024` to apply one reply budget across all connections served by the proxy. Library callers can pass a `DatagramPacer` to `Proxy::with_datagram_pacer` or `Client::with_datagram_pacer`. Clone the same pacer across clients sharing a Quinn endpoint. The budget counts HTTP Datagram bytes and uses Tokio timers. The burst allowance bounds accumulated credit. A datagram larger than that allowance can proceed once the budget is full and is charged in full.

Use `--datagram-receive-queue` or `with_datagram_receive_queue` to set the number of inbound packets buffered per tunnel. The default is 32. Use `--quic-datagram-buffer-bytes` for the proxy's per-connection Quinn DATAGRAM send and receive limits. Library users can set `datagram_send_buffer_size` and `datagram_receive_buffer_size` on `quinn::TransportConfig`. This is separate from the OS socket receive buffer.

`packet_stats()` on the client and proxy reports queue, route, datagram, and backend counters. `transport_stats()` gives Quinn snapshots for the client connection or the proxy's active connections. Saturated receive queues can still drop unreliable datagrams. Capsules use stream flow control on the QUIC hop. The backend hop still uses UDP.

Set `--early-datagrams 64` to briefly retain up to 64 packets per QUIC connection when datagrams arrive ahead of a CONNECT request or while its authorization is pending. An early packet can reach only its original tunnel after the proxy admits it. The default is zero. The library exposes the packet limit and retention window through `ProxyLimits`.

## Use the Rust client

For library-only builds, set `default-features = false` in the Cargo dependency declaration to omit the CLI dependencies.

```toml
[dependencies]
masque = { package = "masque-connect-udp", version = "0.1", default-features = false }
```

Build a Quinn endpoint with a trust store for the proxy certificate. The authority supplies the TLS server name and HTTP authority, and the socket address selects the QUIC peer.

```rust
use masque::{Client, Target, client_config};

async fn example(roots: rustls::RootCertStore) -> anyhow::Result<()> {
    let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse()?)?;
    endpoint.set_default_client_config(client_config(roots)?);
    let client = Client::connect(
        &endpoint,
        "127.0.0.1:4433".parse()?,
        "localhost:4433".parse()?,
        true,
    ).await?;

    let mut tunnel = client.open_tunnel(&Target::new("127.0.0.1", 9000)?).await?;
    tunnel.send(b"hello").await?;
    if let Some(packet) = tunnel.recv().await? {
        println!("{packet:?}");
    }
    tunnel.close().await
}
```

Each call to `open_tunnel` creates a separate tunnel on the same connection. Use `Tunnel::split` for independent send and receive tasks and `max_payload_size` to query the current size limit.

Use `Client::open_tunnel_with_headers` to send per-tunnel credentials such as `Proxy-Authorization`. On a rejection, downcast the error to `TunnelRejected` to inspect its HTTP status and headers. `client_config_with_identity` configures a client certificate and key for mTLS.

With a UDP echo service running at the allowed destination, you can also run the client example. Use the trusted CA PEM for `--ca`, or the certificate itself for a self-signed test certificate. The certificate must cover the name in `--authority`.

```sh
cargo run --locked --example echo_client -- --proxy 127.0.0.1:4433 --authority localhost:4433 --ca ca.pem --target-host 127.0.0.1 --target-port 9000
```

Add `--client-cert client.pem --client-key client.key` when the proxy requires mTLS.

## Embed the proxy with per-tunnel authorization

Use `Proxy::with_authorizer` to evaluate a requested target, headers, and peer information before DNS resolution or outbound socket setup. The hook can allow a tunnel, narrow its destination addresses, attach a revocable grant, return a `407 Proxy Authentication Required` challenge, deny with `403`, or report an unavailable policy service with `503`. Address authorization always intersects the proxy's configured allowlist.

```rust
use masque::{Authorization, GrantHandle, TunnelGrant, proxy::Proxy};
use rustls::pki_types::CertificateDer;
use std::{net::SocketAddr, time::{Duration, Instant}};

fn proxy_for_device(
    backend: SocketAddr,
    approved_leaf: CertificateDer<'static>,
) -> anyhow::Result<(Proxy, GrantHandle)> {
    let (grant, handle) = TunnelGrant::new(Instant::now() + Duration::from_secs(60));
    let proxy = Proxy::new([backend], true)?.with_authorizer(move |request| {
        // Serve this proxy on an endpoint configured with server_config_with_client_ca.
        let approved = request.peer_certificates.first() == Some(&approved_leaf);
        let grant = grant.clone();
        async move {
            if approved {
                Authorization::Granted { grant, allowed: Some(vec![backend]) }
            } else {
                Authorization::Deny
            }
        }
    });
    Ok((proxy, handle))
}
```

The policy service retains the `GrantHandle`. Call `revoke()` to close the tunnels sharing that grant, or `renew(new_deadline)` to extend a grant that is still active. Expiry and dropping the last handle also close its tunnels. Use a separate grant for each session or identity whose access should be revoked independently. In a multi-replica deployment, deliver revocation to every proxy that holds a grant for the affected identity.

Use `Proxy::with_limits` to tune concurrent connections, tunnels, DNS lookups, and setup and session deadlines. The default authorization deadline is 3 seconds, inactivity timeout is 2 minutes, and maximum tunnel lifetime is 1 hour. The tunnel lifetime limit still applies to renewed grants. The standalone CLI accepts TLS client credentials but has no built-in policy service or revocation event receiver. See the [threat model and code review](SECURITY.md).

On non-loopback endpoints, `Proxy::serve` requires a verified client certificate or an explicit authorizer before it permits a tunnel. Configure mTLS with `server_config_with_client_ca`. With an authorizer, the application owns credential verification and the allow decision.

The default quotas are 16 connections per source IP, 128 tunnels per principal, and four concurrent DNS lookups per principal. The principal is the authenticated leaf certificate or, for clients without a certificate, their source IP. They also count toward the proxy-wide limits. Adjust the per-principal limits with `ProxyLimits` or `--connections-per-source`, `--tunnels-per-principal`, and `--dns-lookups-per-principal` on the service.

The `masque::admission` tracing target records a status, stream and connection identifiers, and a process-local subject reference. A fixed output budget bounds audit logging during spikes and reports the suppressed count on the next emitted event.

## Standards and interoperability

The implementation uses the default `/.well-known/masque/udp/{target_host}/{target_port}/` URI template with HTTP/3 Extended CONNECT. Current scope is UDP tunnelling over HTTP/3. CONNECT-IP, other HTTP versions, custom URI templates, and draft extensions are outside this initial implementation.

- [RFC 9484](https://www.rfc-editor.org/rfc/rfc9484.html) adds CONNECT-IP and updates RFC 9298's well-known URI registration through the MASQUE URI suffix registry. The `udp` suffix still identifies UDP proxying.
- [RFC 9931](https://www.rfc-editor.org/rfc/rfc9931.html#section-6.3) updates optimistic sending for HTTP/1.1 upgrades. The Rust HTTP/3 client waits for a successful CONNECT response before sending tunnel traffic.
- The [2020 MASQUE Protocol draft](https://www.ietf.org/archive/id/draft-schinazi-masque-protocol-02.html) is historical. The [MASQUE Architecture draft](https://datatracker.ietf.org/doc/draft-schinazi-masque-proxy/) is its successor. The [working group](https://datatracker.ietf.org/wg/masque/documents/) also tracks bound UDP, Ethernet, and QUIC-aware proxying.
- UDP echo interoperability with [masque-go v0.6.0](https://github.com/quic-go/masque-go/releases/tag/v0.6.0) was checked in both directions over HTTP/3 DATAGRAMs.

The weekly GitHub Actions workflow compares the IETF working group documents, published RFC updates, verified errata, and the latest masque-go release against [standards.json](standards.json). Run `python tools/check_standards.py` locally to see the diff. After reviewing upstream changes, run `python tools/check_standards.py --write` to record the reviewed baseline. A separate workflow checks `Cargo.lock` against RustSec weekly and on dependency changes.

## Testing and performance

With a 512 KiB receive-buffer request on each QUIC socket and pacing off, the local release benchmark delivered all 2 million 256-byte echoes across 128 tunnels and 16 connections. It observed zero library queue drops and zero QUIC queue gaps after drain.

| Loopback environment | Echoes/s | p99 RTT | Reported socket receive buffer |
| --- | ---: | ---: | ---: |
| Native Windows | 126,194 | 13.05 ms | 512 KiB |
| Linux in Podman | 663,723 | 2.38 ms | 1 MiB |

The benchmark used a provisional gate of 15 ms p99 and zero missing echoes. QUIC DATAGRAM delivery can still be lost on a live network or under sustained overload.

Run `cargo test --locked` for tests covering multiplexing, capsule fallback, mTLS, grant revocation and expiry, early datagrams, and HTTP/3 receive and destination limits.

The ignored load test runs on Windows and Linux. On Linux, the separate-process smoke test also exercises the service and client example.

```sh
cargo build --locked --release --bins --examples
python3 tools/smoke_test.py target/release/masque target/release/examples/echo_client
cargo test --locked --release --test connect_udp udp_round_trip_load -- --ignored --nocapture
```

The test uses 16 QUIC connections and 128 simultaneous tunnels. It compares immediate send, a 2 ms send wait, and capsule mode. It reports Linux UDP buffer errors when available and separately counts echoes recovered during the final drain.

```sh
MASQUE_LOAD_TOTAL_PACKETS=1000 cargo test --locked --release --test connect_udp udp_round_trip_load -- --ignored --nocapture
MASQUE_LOAD_TOTAL_PACKETS=1000000 MASQUE_LOAD_QUIC_RCVBUF=1048576 cargo test --locked --release --test connect_udp udp_round_trip_load -- --ignored --nocapture
```

Omit `MASQUE_LOAD_QUIC_RCVBUF` to use the OS defaults. `MASQUE_LOAD_RATE` and `MASQUE_LOAD_PROXY_RATE` set the client and proxy pacing targets in benchmark packets per second. `MASQUE_LOAD_BURST_BYTES` sets their burst allowance. `MASQUE_LOAD_WINDOW` sets the number of packets sent per tunnel before waiting for echoes. It defaults to 8. `MASQUE_LOAD_MODE=backpressure` selects the default library send policy for a single run.

Set `MASQUE_LOAD_STRICT=1` to fail on library drop counters or QUIC send and receive queue gaps after drain. `MASQUE_LOAD_P99_MS` sets the RTT budget for delivered echoes. Use `MASQUE_LOAD_MAX_MISSES=0` to also require every echo. `MASQUE_LOAD_ROUTE_QUEUE` overrides the per-tunnel receive capacity on both ends. The [review notes](SECURITY.md) record the earlier local Podman results.

```sh
MASQUE_LOAD_TOTAL_PACKETS=2000000 MASQUE_LOAD_QUIC_RCVBUF=524288 \
MASQUE_LOAD_MODE=backpressure MASQUE_LOAD_STRICT=1 MASQUE_LOAD_MAX_MISSES=0 \
MASQUE_LOAD_P99_MS=15 cargo test --locked --release --test connect_udp udp_round_trip_load -- --ignored --nocapture
```

## Contributing and license

See [CONTRIBUTING.md](CONTRIBUTING.md) for development checks and [SECURITY.md](SECURITY.md) for the threat model and operational limits. MASQUE is available under the [MIT license](LICENSE).
