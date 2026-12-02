use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use tokio::{
    sync::{Mutex, Semaphore},
    time::{Instant, sleep},
};

/// How to handle a full local QUIC datagram send buffer.
#[derive(Clone, Copy, Debug, Default)]
pub enum DatagramSendPolicy {
    /// Enqueue immediately. Quinn may evict an older unsent datagram.
    Immediate,
    /// Wait up to this duration for space without evicting an older datagram.
    Wait(Duration),
    /// Wait for local send-buffer space without evicting queued datagrams.
    #[default]
    Backpressure,
}

/// A shared outgoing QUIC DATAGRAM byte budget. Clone it across clients that
/// use the same endpoint, or share it with every connection served by a proxy.
/// It accounts for HTTP Datagram bytes, excluding QUIC and UDP packet overhead.
#[derive(Clone, Debug)]
pub struct DatagramPacer(Arc<PacingBudget>);

#[derive(Debug)]
struct PacingBudget {
    bytes_per_second: f64,
    burst_bytes: f64,
    balance: Mutex<Balance>,
}

#[derive(Debug)]
struct Balance {
    updated: Instant,
    bytes: f64,
}

impl DatagramPacer {
    /// Set a positive byte rate and burst allowance. A datagram larger than
    /// the burst can send once the budget is full and is charged in full.
    pub fn new(bytes_per_second: u64, burst_bytes: usize) -> anyhow::Result<Self> {
        anyhow::ensure!(
            bytes_per_second > 0 && burst_bytes > 0,
            "pacing rate and burst must be positive"
        );
        Ok(Self(Arc::new(PacingBudget {
            bytes_per_second: bytes_per_second as f64,
            burst_bytes: burst_bytes as f64,
            balance: Mutex::new(Balance {
                updated: Instant::now(),
                bytes: burst_bytes as f64,
            }),
        })))
    }

    pub(crate) async fn acquire(&self, bytes: usize) {
        let cost = bytes as f64;
        let required = cost.min(self.0.burst_bytes);
        // Tokio's FIFO mutex gives waiting senders a turn across connections.
        let mut balance = self.0.balance.lock().await;
        loop {
            let now = Instant::now();
            balance.bytes = (balance.bytes
                + (now - balance.updated).as_secs_f64() * self.0.bytes_per_second)
                .min(self.0.burst_bytes);
            balance.updated = now;
            if balance.bytes >= required {
                balance.bytes -= cost;
                return;
            }
            let delay = (required - balance.bytes) / self.0.bytes_per_second;
            sleep(Duration::from_secs_f64(delay).max(Duration::from_nanos(1))).await;
        }
    }
}

#[derive(Clone)]
pub(crate) struct DatagramOptions {
    pub policy: DatagramSendPolicy,
    pub pacer: Option<DatagramPacer>,
    pub receive_queue: usize,
}

impl Default for DatagramOptions {
    fn default() -> Self {
        Self {
            policy: DatagramSendPolicy::default(),
            pacer: None,
            receive_queue: 32,
        }
    }
}

impl DatagramOptions {
    pub fn set_receive_queue(&mut self, packets: usize) -> anyhow::Result<()> {
        anyhow::ensure!(
            (1..=Semaphore::MAX_PERMITS).contains(&packets),
            "invalid per-tunnel datagram receive queue size"
        );
        self.receive_queue = packets;
        Ok(())
    }
}

/// A snapshot of CONNECT-UDP packet observations on one client or proxy.
#[derive(Clone, Copy, Debug, Default)]
pub struct PacketStats {
    /// QUIC DATAGRAMs pulled from Quinn, before flow dispatch.
    pub quic_received: u64,
    /// Drops because the per-tunnel application queue was full.
    pub route_queue_drops: u64,
    /// Drops for missing routes, including evicted or expired early datagrams.
    pub unrouted_drops: u64,
    /// QUIC DATAGRAMs accepted by Quinn's send queue.
    pub quic_enqueued: u64,
    /// Datagrams dropped when waiting for Quinn's send buffer timed out.
    pub send_timeouts: u64,
    /// Packets rejected by the outgoing path's datagram size limit.
    pub oversized_drops: u64,
    /// Packets sent on the proxy's UDP socket toward the backend.
    pub backend_sent: u64,
    /// Packets read from the proxy's backend UDP socket.
    pub backend_received: u64,
}

#[derive(Default)]
pub(crate) struct PacketCounters {
    pub quic_received: AtomicU64,
    pub route_queue_drops: AtomicU64,
    pub unrouted_drops: AtomicU64,
    pub quic_enqueued: AtomicU64,
    pub send_timeouts: AtomicU64,
    pub oversized_drops: AtomicU64,
    pub backend_sent: AtomicU64,
    pub backend_received: AtomicU64,
}

impl PacketCounters {
    pub fn snapshot(&self) -> PacketStats {
        PacketStats {
            quic_received: self.quic_received.load(Ordering::Relaxed),
            route_queue_drops: self.route_queue_drops.load(Ordering::Relaxed),
            unrouted_drops: self.unrouted_drops.load(Ordering::Relaxed),
            quic_enqueued: self.quic_enqueued.load(Ordering::Relaxed),
            send_timeouts: self.send_timeouts.load(Ordering::Relaxed),
            oversized_drops: self.oversized_drops.load(Ordering::Relaxed),
            backend_sent: self.backend_sent.load(Ordering::Relaxed),
            backend_received: self.backend_received.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn shared_pacing_charges_large_datagrams_and_survives_cancellation() {
        let pacer = DatagramPacer::new(1000, 100).unwrap();
        let shared = pacer.clone();
        let start = Instant::now();
        pacer.acquire(200).await;
        assert_eq!(start.elapsed(), Duration::ZERO);

        assert!(
            tokio::time::timeout(Duration::from_millis(50), shared.acquire(100))
                .await
                .is_err()
        );
        shared.acquire(100).await;
        assert_eq!(start.elapsed(), Duration::from_millis(200));
    }
}
