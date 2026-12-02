use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use anyhow::{Result, ensure};
use masque::{
    Authorization, Client, DatagramPacer, DatagramSendPolicy, PacketStats, Target, Tunnel,
    proxy::{Proxy, ProxyLimits},
};
use tokio::{
    net::UdpSocket,
    sync::Barrier,
    task::JoinSet,
    time::{Instant, sleep_until, timeout, timeout_at},
};

use super::{LOOPBACK, endpoints_with_receive_buffer};

const CONNECTIONS: usize = 16;
const TUNNELS_PER_CONNECTION: usize = 8;
const TOTAL_TUNNELS: usize = CONNECTIONS * TUNNELS_PER_CONNECTION;
const PACKET_BYTES: usize = 256;
const DEFAULT_WINDOW: usize = 8;
const PACING_BURST: usize = 128;
const DATAGRAM_BYTES: usize = PACKET_BYTES + 2;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "local load test"]
async fn udp_round_trip_load() -> Result<()> {
    let total = if let Ok(value) = std::env::var("MASQUE_LOAD_TOTAL_PACKETS") {
        value.parse::<usize>()?
    } else {
        let packets = std::env::var("MASQUE_LOAD_PACKETS_PER_TUNNEL")
            .map_or(Ok(1000), |value| value.parse::<usize>())?;
        packets
            .checked_mul(TOTAL_TUNNELS)
            .ok_or_else(|| anyhow::anyhow!("total packet count overflow"))?
    };
    ensure!(
        (TOTAL_TUNNELS..=TOTAL_TUNNELS * 50_000).contains(&total),
        "total packets outside the supported range"
    );
    let mode = std::env::var("MASQUE_LOAD_MODE").ok();
    let modes = [
        ("immediate", true, DatagramSendPolicy::Immediate),
        (
            "wait",
            true,
            DatagramSendPolicy::Wait(Duration::from_millis(2)),
        ),
        ("backpressure", true, DatagramSendPolicy::Backpressure),
        ("capsules", false, DatagramSendPolicy::Backpressure),
    ];
    ensure!(
        mode.as_deref()
            .is_none_or(|mode| modes.iter().any(|entry| entry.0 == mode)),
        "unknown MASQUE_LOAD_MODE"
    );
    timeout(Duration::from_secs(90), async {
        for (name, datagrams, policy) in modes {
            if mode
                .as_deref()
                .map_or(name != "backpressure", |mode| mode == name)
            {
                run(name, datagrams, policy, total).await?;
            }
        }
        Ok(())
    })
    .await?
}

fn load_pacer(enabled: bool, variable: &str) -> Result<Option<DatagramPacer>> {
    let rate = std::env::var(variable).map_or(Ok(0), |value| value.parse::<u64>())?;
    if !enabled || rate == 0 {
        return Ok(None);
    }
    let burst = std::env::var("MASQUE_LOAD_BURST_BYTES")
        .map_or(Ok(PACING_BURST * DATAGRAM_BYTES), |value| {
            value.parse::<usize>()
        })?;
    let bytes_per_second = rate
        .checked_mul(DATAGRAM_BYTES as u64)
        .ok_or_else(|| anyhow::anyhow!("pacing rate overflow"))?;
    println!("  {variable}: {rate} packets/s, burst {burst} bytes");
    Ok(Some(DatagramPacer::new(bytes_per_second, burst)?))
}

async fn run(name: &str, datagrams: bool, policy: DatagramSendPolicy, sent: usize) -> Result<()> {
    let client_pacer = load_pacer(datagrams, "MASQUE_LOAD_RATE")?;
    let proxy_pacer = load_pacer(datagrams, "MASQUE_LOAD_PROXY_RATE")?;
    let window = std::env::var("MASQUE_LOAD_WINDOW")
        .map_or(Ok(DEFAULT_WINDOW), |value| value.parse::<usize>())?;
    ensure!(window > 0, "MASQUE_LOAD_WINDOW must be positive");
    let route_queue =
        std::env::var("MASQUE_LOAD_ROUTE_QUEUE").map_or(Ok(32), |value| value.parse::<usize>())?;
    let buffer = std::env::var("MASQUE_LOAD_QUIC_RCVBUF")
        .ok()
        .map(|value| value.parse::<usize>())
        .transpose()?;
    let (server, endpoint) = endpoints_with_receive_buffer(buffer)?;
    let server_addr = server.local_addr()?;
    let mut backends = Vec::new();
    let mut echo_tasks = Vec::new();
    let backend_echoes = Arc::new(AtomicU64::new(0));
    for _ in 0..CONNECTIONS {
        let (address, echo) = counted_echo(backend_echoes.clone()).await?;
        backends.push(address);
        echo_tasks.push(echo);
    }
    let limits = ProxyLimits {
        early_datagrams: 64,
        ..ProxyLimits::default()
    };
    let mut proxy = Proxy::with_limits(backends.iter().copied(), datagrams, limits)?
        .with_authorizer(|_| async { Authorization::Allow })
        .with_datagram_receive_queue(route_queue)?
        .with_datagram_send_policy(policy);
    if let Some(pacer) = proxy_pacer {
        proxy = proxy.with_datagram_pacer(pacer);
    }
    let proxy = Arc::new(proxy);
    let running = proxy.clone();
    let server = tokio::spawn(async move { running.serve(&server).await });
    let mut clients = Vec::new();
    let mut tunnels = Vec::new();
    for backend in backends {
        let target = Target::new("127.0.0.1", backend.port())?;
        let mut client = Client::connect(&endpoint, server_addr, "localhost".parse()?, datagrams)
            .await?
            .with_datagram_receive_queue(route_queue)?
            .with_datagram_send_policy(policy);
        if let Some(pacer) = &client_pacer {
            client = client.with_datagram_pacer(pacer.clone());
        }
        for _ in 0..TUNNELS_PER_CONNECTION {
            tunnels.push(client.open_tunnel(&target).await?);
        }
        clients.push(client);
    }
    let barrier = Arc::new(Barrier::new(tunnels.len() + 1));
    let mut tasks = JoinSet::new();
    let kernel_before = kernel_udp_errors();
    let start = Instant::now() + Duration::from_millis(10);
    for (id, tunnel) in tunnels.into_iter().enumerate() {
        let packets = sent / TOTAL_TUNNELS + usize::from(id < sent % TOTAL_TUNNELS);
        tasks.spawn(round_trips(
            tunnel,
            id,
            packets,
            barrier.clone(),
            start,
            window,
        ));
    }
    barrier.wait().await;
    let mut samples = Vec::new();
    let mut latest = start;
    let mut late = 0;
    while let Some(report) = tasks.join_next().await {
        let report = report??;
        latest = latest.max(report.end);
        late += report.late;
        samples.extend(report.samples);
    }
    let elapsed = latest - start;
    let received = samples.len();
    ensure!(received > 0, "no echoes received");
    samples.sort_unstable();
    let quantile = |p: usize| samples[(received * p).div_ceil(100) - 1];
    let milliseconds = |duration: Duration| duration.as_secs_f64() * 1000.0;
    println!(
        "{name}: {CONNECTIONS} connections, {TOTAL_TUNNELS} tunnels, window {window}, {sent} attempts, {received} echoes ({:.3}% missing, {late} recovered in final drain), {:.0} echoes/s before drain, {:.3} s, RTT p50 {:.3} ms, p95 {:.3} ms, p99 {:.3} ms",
        (sent - received) as f64 * 100.0 / sent as f64,
        (received - late) as f64 / elapsed.as_secs_f64(),
        elapsed.as_secs_f64(),
        milliseconds(quantile(50)),
        milliseconds(quantile(95)),
        milliseconds(quantile(99)),
    );
    let local_drops = print_stats(
        &clients,
        &proxy,
        backend_echoes.load(Ordering::Relaxed),
        kernel_before,
    );

    drop(clients);
    server.abort();
    for echo in echo_tasks {
        echo.abort();
    }
    if std::env::var("MASQUE_LOAD_STRICT").as_deref() == Ok("1") {
        ensure!(
            local_drops == 0,
            "{local_drops} packets missing within the MASQUE or QUIC queues"
        );
    }
    if let Ok(value) = std::env::var("MASQUE_LOAD_MAX_MISSES") {
        let budget = value.parse::<usize>()?;
        ensure!(
            sent - received <= budget,
            "{} missing echoes exceeds budget {budget}",
            sent - received
        );
    }
    if let Ok(value) = std::env::var("MASQUE_LOAD_P99_MS") {
        let budget = value.parse::<u64>()?;
        ensure!(
            quantile(99) <= Duration::from_millis(budget),
            "p99 {:.3} ms exceeds budget {budget} ms",
            milliseconds(quantile(99))
        );
    }
    // Both modes traverse a UDP socket at the proxy and at the target.
    ensure!(
        received * 100 >= sent * 99,
        "more than 1% loopback echo loss"
    );
    Ok(())
}

fn print_stats(
    clients: &[Client],
    proxy: &Proxy,
    echoes: u64,
    kernel_before: Option<(u64, u64)>,
) -> u64 {
    let client_sum = |field: fn(PacketStats) -> u64| {
        clients.iter().map(|c| field(c.packet_stats())).sum::<u64>()
    };
    let transport_counts = |stats: (u64, u64, u64), next: quinn::ConnectionStats| {
        (
            stats.0 + next.frame_tx.datagram,
            stats.1 + next.frame_rx.datagram,
            stats.2 + next.path.lost_packets,
        )
    };
    let client_quic = clients
        .iter()
        .map(Client::transport_stats)
        .fold((0, 0, 0), transport_counts);
    let proxy_quic = proxy
        .transport_stats()
        .into_iter()
        .fold((0, 0, 0), transport_counts);
    let proxy_stats = proxy.packet_stats();
    println!(
        "  client enqueue={}, wire sent={}, wire received={}, dequeued={}, queue drops={}, no-route drops={}, send timeouts={}, oversize={}, QUIC packets declared lost={}",
        client_sum(|s| s.quic_enqueued),
        client_quic.0,
        client_quic.1,
        client_sum(|s| s.quic_received),
        client_sum(|s| s.route_queue_drops),
        client_sum(|s| s.unrouted_drops),
        client_sum(|s| s.send_timeouts),
        client_sum(|s| s.oversized_drops),
        client_quic.2
    );
    println!("  proxy {proxy_stats:?}, echo backend sent={echoes}");
    println!(
        "  proxy wire sent={}, wire received={}, QUIC packets declared lost={}",
        proxy_quic.0, proxy_quic.1, proxy_quic.2
    );
    let missing_from_send_queues = client_sum(|s| s.quic_enqueued).saturating_sub(client_quic.0)
        + proxy_stats.quic_enqueued.saturating_sub(proxy_quic.0);
    let missing_from_receive_queues = client_quic
        .1
        .saturating_sub(client_sum(|s| s.quic_received))
        + proxy_quic.1.saturating_sub(proxy_stats.quic_received);
    println!(
        "  QUIC queue gaps after drain: send={missing_from_send_queues}, receive={missing_from_receive_queues}"
    );
    if let (Some(before), Some(after)) = (kernel_before, kernel_udp_errors()) {
        println!(
            "  Linux UDP receive-buffer drops={}, send-buffer errors={}",
            after.0.saturating_sub(before.0),
            after.1.saturating_sub(before.1)
        );
    }
    let counted_drops = |s: PacketStats| {
        s.route_queue_drops + s.unrouted_drops + s.send_timeouts + s.oversized_drops
    };
    client_sum(counted_drops)
        + counted_drops(proxy_stats)
        + missing_from_send_queues
        + missing_from_receive_queues
}

struct Report {
    samples: Vec<Duration>,
    end: Instant,
    late: usize,
}

async fn round_trips(
    mut tunnel: Tunnel,
    id: usize,
    packets: usize,
    barrier: Arc<Barrier>,
    start: Instant,
    window: usize,
) -> Result<Report> {
    assert!(tunnel.max_payload_size() >= PACKET_BYTES);
    let mut sent_at = Vec::with_capacity(packets);
    let mut seen = vec![false; packets];
    let mut samples = Vec::with_capacity(packets);
    let mut packet = [0x71; PACKET_BYTES];
    packet[..4].copy_from_slice(&(id as u32).to_be_bytes());
    barrier.wait().await;
    sleep_until(start).await;
    let mut record = |reply: &[u8], sent_at: &[Instant], seen: &mut [bool]| {
        ensure!(
            reply.len() == PACKET_BYTES
                && reply[..4] == (id as u32).to_be_bytes()
                && reply[8..].iter().all(|byte| *byte == 0x71),
            "UDP payload corrupted or routed to the wrong tunnel"
        );
        let sequence = u32::from_be_bytes(reply[4..8].try_into()?) as usize;
        ensure!(
            sequence < sent_at.len() && !seen[sequence],
            "unexpected or duplicate echo"
        );
        seen[sequence] = true;
        samples.push(sent_at[sequence].elapsed());
        Ok(())
    };
    for first in (0..packets).step_by(window) {
        let end = first.saturating_add(window).min(packets);
        for sequence in first..end {
            packet[4..8].copy_from_slice(&(sequence as u32).to_be_bytes());
            sent_at.push(Instant::now());
            if let Err(error) = tunnel.send(&packet).await
                && !error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|error| error.kind() == std::io::ErrorKind::TimedOut)
            {
                return Err(error);
            }
        }
        let deadline = Instant::now() + Duration::from_millis(150);
        while seen[first..end].iter().any(|seen| !seen) {
            let Ok(reply) = timeout_at(deadline, tunnel.recv()).await else {
                break;
            };
            let reply = reply?.ok_or_else(|| anyhow::anyhow!("tunnel closed during load"))?;
            record(&reply, &sent_at, &mut seen)?;
        }
    }
    let end = Instant::now();
    let deadline = end + Duration::from_millis(200);
    let mut late = 0;
    while seen.iter().any(|seen| !seen) {
        let Ok(reply) = timeout_at(deadline, tunnel.recv()).await else {
            break;
        };
        let reply = reply?.ok_or_else(|| anyhow::anyhow!("tunnel closed during final drain"))?;
        record(&reply, &sent_at, &mut seen)?;
        late += 1;
    }
    tunnel.close().await?;
    Ok(Report { samples, end, late })
}

async fn counted_echo(count: Arc<AtomicU64>) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let echo = UdpSocket::bind(LOOPBACK).await?;
    let address = echo.local_addr()?;
    let task = tokio::spawn(async move {
        let mut bytes = [0; 65_535];
        while let Ok((length, peer)) = echo.recv_from(&mut bytes).await {
            echo.send_to(&bytes[..length], peer).await.unwrap();
            count.fetch_add(1, Ordering::Relaxed);
        }
    });
    Ok((address, task))
}

fn kernel_udp_errors() -> Option<(u64, u64)> {
    let text = std::fs::read_to_string("/proc/net/snmp").ok()?;
    let mut udp = text.lines().filter_map(|line| line.strip_prefix("Udp:"));
    let names = udp.next()?;
    let values: Vec<_> = udp.next()?.split_ascii_whitespace().collect();
    let value = |name| {
        values
            .get(
                names
                    .split_ascii_whitespace()
                    .position(|field| field == name)?,
            )?
            .parse()
            .ok()
    };
    Some((value("RcvbufErrors")?, value("SndbufErrors")?))
}
