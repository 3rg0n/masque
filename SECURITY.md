# CONNECT-UDP threat model and code review

The proxy accepts HTTP/3 over QUIC and forwards UDP to destinations selected by a static IP-and-port allowlist and optional per-tunnel policy. The trust boundaries are the public or private QUIC listener, TLS client identity or request credentials, the policy callback, DNS, and the outbound network. This review covers the Rust library and standalone CLI. It does not cover the operator's identity provider or the downstream UDP application's authentication.

| Risk found in review | Remediation |
| --- | --- |
| A peer could reach any configured destination without an identity check. | Added an async hook per tunnel before DNS or socket setup. The CLI can require mTLS and requires an explicit override to bind a non-loopback listener without it. The callback can narrow destination addresses and cannot expand the allowlist. |
| DNS results could affect destination selection. | Test the requested port before lookup, filter every resolved address against both policies, and connect to the selected numeric address. Reject unspecified, multicast, and limited-broadcast addresses in configuration. Apply network egress rules appropriate to the deployment. |
| A peer could hold connections, tunnels, or resolver work open. | Validate source addresses using QUIC Retry. Bound connection, stream-task, tunnel, and DNS concurrency. Bound HTTP setup, policy, DNS-response wait, tunnel inactivity, and lifetime. A timed-out blocking DNS lookup retains its permit until it actually finishes. Excessive unresolved requests on a connection close it. |
| An identity could retain UDP access after its permission was withdrawn. | An embedding policy can issue a renewable `TunnelGrant`. Revocation, expiry, or loss of its last control handle closes the grant's tunnels, removes their datagram routes, and releases admission capacity. The proxy checks grants before UDP setup and forwarding. |
| The upstream HTTP/3 decoder could buffer compressed frames before checking the decoded field-section limit. | Guard inbound QUIC streams on both client and server. Check encoded header and control frame lengths before forwarding their bodies, discard unknown frames incrementally, and account for retained input chunks across streams. Close the connection with `H3_EXCESSIVE_LOAD` when the guard reaches its budget. |
| Early datagrams could use memory or reach a backend before a decision. | Early buffering is opt-in, bounded by packet count and packet size, with a short lifetime based on measured RTT. Buffering stays per connection and stream. A forwarding route is installed after policy, DNS, and the UDP socket have been approved. |
| Bursty traffic can fill a shared QUIC send queue or a slow tunnel's receive queue. | Default to send backpressure. Optionally pace outgoing datagrams across connections with a bounded byte budget. Bound the receive queue per tunnel, count overflow, and continue dispatching to other tunnels. A waiting proxy reply uses its existing tunnel task and remains subject to revocation and tunnel deadlines. |
| A client can compete with other clients for shared admission capacity. | Limit connections per validated source IP and limit tunnels and DNS work per verified leaf certificate or source IP. Keep global caps and retain DNS permits until blocking work returns. |
| An embedded non-loopback listener can accidentally forward traffic without client authentication. | Require a client certificate verified by the endpoint's TLS policy or an explicit embedding authorizer. Keep the loopback development mode and the CLI's explicit trusted-perimeter override. |
| Admission decisions can be hard to attribute, and peer-supplied text can distort logs. | Emit bounded structured decisions with process-local subject and connection IDs. Use fixed admission reasons and diagnostic messages. |
| External telemetry can expose sensitive request or network information. | Require `--otlp` to export. Restrict exported logs to admission events and use aggregate packet and connection metrics. Exporters disallow redirects. The operator chooses and authenticates the receiver. |
| External standards responses can redirect a scan or consume excessive resources. | Limit requests and redirects to approved HTTPS origins. Cap response bytes and pagination and reject repeated pages. |
| A new advisory can affect a previously reviewed lockfile. | Run the RustSec scan on a schedule and on dependency changes. |
| A cancelled capsule send could leave the HTTP stream partially written. | Reset that stream on cancellation or drop, and keep the sending half closed on subsequent calls. The receive half also stays closed after EOF or a terminal receive error. |
| Authentication metadata could appear in diagnostics. | Mark common credential headers sensitive in request and response metadata. Format client rejection errors using only the HTTP status and offer explicit access to response headers. The service does not log request headers or UDP payloads. Embedders must redact custom credentials in policy logs. |
| Library consumers inherited CLI dependencies and the CLI used an unmaintained PEM parser. | Make CLI dependencies optional and use rustls's maintained PEM API. The Linux CLI also handles SIGTERM for container shutdown. |

## Remaining exposure

- An authorized client can send arbitrary UDP data to its approved backend. Keep the allowlist narrow and enforce backend authentication and network egress policy. Packet-rate limits and per-identity quotas are the responsibility of the embedding application or deployment.
- Use grants for identities that require active-session revocation. Static allowlist decisions and CLI mTLS sessions use the proxy's session deadlines. Embedders own the mapping from identity or session ID to grant and cross-replica revocation delivery.
- The HTTP/3 guard caps encoded header frames at 64 KiB, recognized control frame payloads at 4 KiB, and retained input chunks at a shared 1 MiB per connection. Hyperium still enforces the 16 KiB decoded field-section limit. The shared budget covers input at the HTTP/3 receive boundary. QUIC transport buffers, decoded header allocations, application state, and capsule buffers use separate limits.
- QUIC DATAGRAM mode is unreliable. The proxy drops packets that exceed the usable datagram size and does not synthesize ICMP Packet Too Big messages. Both proxy modes still traverse UDP sockets at the backend.
- This was a code review and local verification exercise. It did not include an external penetration test or a production WAN benchmark.

The protocol security requirements are described in [RFC 9298 §7](https://www.rfc-editor.org/rfc/rfc9298.html#section-7) and [RFC 9297 §4](https://www.rfc-editor.org/rfc/rfc9297.html#section-4).

## Local verification

Linux tests ran in an offline Podman container with four CPUs and a 1.5 GiB memory limit. The CLI smoke test ran the client, proxy, and UDP echo endpoint separately. It covered native datagrams, capsule fallback, mTLS enforcement, destination denial, and SIGTERM shutdown. UDP echo also passed in both directions against `masque-go` v0.6.0. Tests verified grant expiry, revocation during setup, capacity release, and preservation of unrelated tunnels. Parser tests checked limits before body reads and shared accounting across concurrent readers.

The load test used 16 QUIC connections, 128 tunnels, 16 UDP echo sockets, and 1.28 million 256-byte packets per mode. It checked the payload and tunnel identity for every echo. The table gives the range across two loopback runs.

| Transport | Echoes per second | Echo loss | p99 round trip |
| --- | ---: | ---: | ---: |
| QUIC DATAGRAM | 634,783–637,156 | 0.350–0.358% | 1.55–1.58 ms |
| DATAGRAM capsule | 472,370–477,166 | 0% | 4.40–4.45 ms |

An initial run targeting a single echo socket showed 1.86% echo loss along with Linux UDP receive-buffer drops. The reported run distributed the workload across 16 echo sockets. RustSec reported no advisories or warnings on the final lockfile after the unmaintained PEM dependency was removed.

### Datagram loss follow-up

The instrumented Podman benchmark used the same 16 connections and 128 tunnels. All 1,000 packets arrived with the default socket sizes. At one million unpaced packets, the immediate and 2 ms wait modes missed 0.364% and 0.357% of echoes, respectively. There were no send wait timeouts or per-tunnel queue drops. In each datagram run, every packet forwarded to the echo backends returned to the proxy. Linux reported 410 receive-buffer drops in the immediate run and 391 in the wait run.

Two changes each produced zero observed loss at one million packets on this host. Pacing at approximately 250,000 packets per second worked with the default socket buffers. Requesting a 1 MiB receive buffer on both QUIC sockets allowed two unpaced runs to complete without a missing echo or a kernel receive-buffer drop. Linux reported 2 MiB per socket. The tuned immediate-send runs measured approximately 603,000–677,000 echoes per second, with p99 round-trip latency of 2.34–2.75 ms. The default-buffer immediate run measured 1.66 ms p99 with 0.364% missing. QUIC DATAGRAM remains unreliable on live networks.
