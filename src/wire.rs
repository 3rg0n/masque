use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    sync::{Arc, Mutex, atomic::Ordering},
    time::{Duration, Instant},
};

use anyhow::{Result, bail, ensure};
use bytes::{Buf, Bytes, BytesMut};
use h3::{ConnectionState, error::Code, proto::varint::VarInt};
use http::HeaderMap;
use tokio::sync::mpsc;

use crate::{DatagramPacer, DatagramSendPolicy, datagram::PacketCounters};

pub(crate) const MAX_UDP_PAYLOAD: usize = 65_527;
pub(crate) const CAPSULE_PROTOCOL: &str = "capsule-protocol";

pub(crate) fn has_content_headers(headers: &HeaderMap) -> bool {
    ["content-length", "content-type", "transfer-encoding"]
        .iter()
        .any(|name| headers.contains_key(*name))
}

pub(crate) fn mark_credentials_sensitive(headers: &mut HeaderMap) {
    for (name, value) in headers {
        if matches!(
            name.as_str(),
            "authorization" | "proxy-authorization" | "cookie" | "set-cookie"
        ) {
            value.set_sensitive(true);
        }
    }
}

pub(crate) fn udp_payload(mut bytes: Bytes) -> Option<Bytes> {
    (VarInt::decode(&mut bytes).ok()?.into_inner() == 0 && bytes.len() <= MAX_UDP_PAYLOAD)
        .then_some(bytes)
}

#[derive(Clone, Default)]
pub(crate) struct Routes {
    table: Arc<Mutex<RouteTable>>,
    pub(crate) counters: Arc<PacketCounters>,
}

#[derive(Default)]
struct RouteTable {
    active: HashMap<u64, mpsc::Sender<Bytes>>,
    pending: VecDeque<EarlyPacket>,
    early_capacity: usize,
}

struct EarlyPacket {
    id: u64,
    payload: Bytes,
    expires: Instant,
}

impl RouteTable {
    fn expire(&mut self, now: Instant) -> u64 {
        let before = self.pending.len();
        while self
            .pending
            .front()
            .is_some_and(|packet| packet.expires <= now)
        {
            self.pending.pop_front();
        }
        (before - self.pending.len()) as u64
    }
}

impl Routes {
    #[cfg(test)]
    fn with_early_capacity(early_capacity: usize) -> Self {
        Self::with_counters(early_capacity, Arc::default())
    }

    pub(crate) fn with_counters(early_capacity: usize, counters: Arc<PacketCounters>) -> Self {
        Self {
            table: Arc::new(Mutex::new(RouteTable {
                early_capacity,
                ..RouteTable::default()
            })),
            counters,
        }
    }

    fn deliver(&self, tx: &mpsc::Sender<Bytes>, payload: Bytes) {
        match tx.try_send(payload) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.counters
                    .route_queue_drops
                    .fetch_add(1, Ordering::Relaxed);
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.counters.unrouted_drops.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn expire(&self, table: &mut RouteTable, now: Instant) {
        let expired = table.expire(now);
        if expired != 0 {
            self.counters
                .unrouted_drops
                .fetch_add(expired, Ordering::Relaxed);
        }
    }

    pub(crate) fn register(&self, id: u64, capacity: usize) -> Route {
        let (tx, rx) = mpsc::channel(capacity);
        let mut table = self.table.lock().unwrap();
        self.expire(&mut table, Instant::now());
        table.pending.retain(|packet| {
            if packet.id == id {
                self.deliver(&tx, packet.payload.clone());
                return false;
            }
            true
        });
        table.active.insert(id, tx);
        Route {
            id,
            rx,
            routes: self.clone(),
        }
    }

    fn route(&self, id: u64, payload: Bytes, age: Duration) {
        let mut table = self.table.lock().unwrap();
        if let Some(tx) = table.active.get(&id) {
            // QUIC datagrams are unreliable. Drop when the tunnel queue is full.
            self.deliver(tx, payload);
        } else if table.early_capacity > 0 && payload.len() <= 2048 {
            let now = Instant::now();
            self.expire(&mut table, now);
            if table.pending.len() == table.early_capacity {
                table.pending.pop_front();
                self.counters.unrouted_drops.fetch_add(1, Ordering::Relaxed);
            }
            table.pending.push_back(EarlyPacket {
                id,
                payload,
                expires: now + age,
            });
        } else {
            self.counters.unrouted_drops.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) async fn dispatch(self, conn: quinn::Connection, window: Option<Duration>) {
        let buffer_early = self.table.lock().unwrap().early_capacity != 0;
        let age = window.unwrap_or_else(|| {
            conn.rtt()
                .clamp(Duration::from_millis(10), Duration::from_millis(250))
        });
        loop {
            let expiry = buffer_early
                .then(|| {
                    self.table
                        .lock()
                        .unwrap()
                        .pending
                        .front()
                        .map(|packet| packet.expires)
                })
                .flatten();
            let packet = if let Some(expiry) = expiry {
                tokio::select! {
                    result = conn.read_datagram() => result,
                    _ = tokio::time::sleep_until(expiry.into()) => {
                        self.expire(&mut self.table.lock().unwrap(), Instant::now());
                        continue;
                    }
                }
            } else {
                conn.read_datagram().await
            };
            let Ok(mut packet) = packet else { return };
            self.counters.quic_received.fetch_add(1, Ordering::Relaxed);
            let id = match VarInt::decode(&mut packet) {
                Ok(id) if id.into_inner() < (1 << 60) => id.into_inner(),
                _ => {
                    conn.close(
                        quinn::VarInt::from_u32(0x33),
                        b"invalid HTTP/3 quarter stream ID",
                    );
                    return;
                }
            };
            if let Some(payload) = udp_payload(packet) {
                self.route(id, payload, age);
            }
        }
    }
}

pub(crate) struct Route {
    id: u64,
    rx: mpsc::Receiver<Bytes>,
    routes: Routes,
}

impl Drop for Route {
    fn drop(&mut self) {
        self.routes.table.lock().unwrap().active.remove(&self.id);
    }
}

#[derive(Default)]
struct CapsuleDecoder {
    bytes: BytesMut,
    skip: u64,
    context: Option<u64>,
    length: Option<usize>,
}

impl CapsuleDecoder {
    fn next(&mut self) -> Result<Option<Bytes>> {
        loop {
            if self.skip != 0 {
                let consumed = self.skip.min(self.bytes.len() as u64);
                self.bytes.advance(consumed as usize);
                self.skip -= consumed;
                if self.skip != 0 {
                    return Ok(None);
                }
            }

            if let Some(length) = self.length {
                if self.bytes.len() < length {
                    return Ok(None);
                }
                self.length = None;
                return Ok(Some(self.bytes.split_to(length).freeze()));
            }

            if let Some(length) = self.context {
                ensure!(length != 0, "DATAGRAM capsule has no Context ID");
                let Some(&first) = self.bytes.first() else {
                    return Ok(None);
                };
                let size = VarInt::encoded_size(first);
                ensure!(
                    length >= size as u64,
                    "DATAGRAM capsule has a truncated Context ID"
                );
                let Ok(context) = VarInt::decode(&mut self.bytes.as_ref()) else {
                    return Ok(None);
                };
                self.context = None;
                self.bytes.advance(size);
                let remaining = length - size as u64;
                if context.into_inner() == 0 {
                    ensure!(remaining <= MAX_UDP_PAYLOAD as u64, "oversized UDP payload");
                    self.length = Some(remaining as usize);
                } else {
                    self.skip = remaining;
                }
                continue;
            }

            let mut header = self.bytes.as_ref();
            let (Ok(kind), Ok(length)) = (VarInt::decode(&mut header), VarInt::decode(&mut header))
            else {
                return Ok(None);
            };
            self.bytes.advance(self.bytes.len() - header.len());
            if kind.into_inner() == 0 {
                self.context = Some(length.into_inner());
            } else {
                self.skip = length.into_inner();
            }
        }
    }

    fn is_complete(&self) -> bool {
        self.skip == 0 && self.context.is_none() && self.length.is_none() && self.bytes.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::{CapsuleDecoder, Routes, SendStream, Sender};
    use anyhow::Result;
    use bytes::Bytes;
    use h3::error::Code;
    use std::{
        future::Future,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::{Context, Waker},
        time::Duration,
    };

    #[test]
    fn skips_unknown_values_and_decodes_fragmented_capsules() {
        let mut decoder = CapsuleDecoder::default();
        // Unknown capsule followed by unknown context, then a two-byte encoding of context 0.
        let data = [0x17, 2, 9, 9, 0, 2, 1, 8, 0, 4, 0x40, 0, b'o', b'k'];
        for byte in &data[..data.len() - 1] {
            decoder.bytes.extend_from_slice(&[*byte]);
            assert!(decoder.next().unwrap().is_none());
        }
        decoder.bytes.extend_from_slice(b"k");
        assert_eq!(decoder.next().unwrap().unwrap().as_ref(), b"ok");
        assert!(decoder.is_complete());
    }

    #[test]
    fn rejects_a_context_id_that_crosses_the_capsule_boundary() {
        let mut decoder = CapsuleDecoder::default();
        decoder.bytes.extend_from_slice(&[0, 1, 0x40, 0]);
        assert!(decoder.next().is_err());
    }

    #[test]
    fn early_packets_are_bounded_expire_and_only_reach_their_stream() {
        let age = Duration::from_secs(1);
        let routes = Routes::with_early_capacity(2);
        routes.route(0, Bytes::from_static(b"expired"), Duration::ZERO);
        routes.route(0, Bytes::from_static(b"evicted"), age);
        routes.route(1, Bytes::from_static(b"other stream"), age);
        routes.route(0, Bytes::from_static(b"kept"), age);
        routes.route(0, Bytes::from(vec![0; 2049]), age);

        let mut zero = routes.register(0, 32);
        assert_eq!(zero.rx.try_recv().unwrap(), b"kept"[..]);
        assert!(zero.rx.try_recv().is_err());
        let mut one = routes.register(1, 32);
        assert_eq!(one.rx.try_recv().unwrap(), b"other stream"[..]);

        let disabled = Routes::default();
        disabled.route(0, Bytes::from_static(b"discarded"), age);
        assert!(disabled.register(0, 32).rx.try_recv().is_err());
    }

    #[test]
    fn counts_full_tunnel_queues_and_missing_routes() {
        let routes = Routes::default();
        let _active = routes.register(0, 2);
        for _ in 0..3 {
            routes.route(0, Bytes::from_static(b"queued"), Duration::ZERO);
        }
        routes.route(1, Bytes::from_static(b"no route"), Duration::ZERO);
        let stats = routes.counters.snapshot();
        assert_eq!(stats.route_queue_drops, 1);
        assert_eq!(stats.unrouted_drops, 1);
    }

    struct StalledWriter(Arc<AtomicUsize>);

    impl SendStream for StalledWriter {
        async fn send_data(&mut self, _data: Bytes) -> Result<()> {
            std::future::pending().await
        }

        async fn finish(&mut self) -> Result<()> {
            panic!("a partially written DATA frame must not be finished");
        }

        fn reset(&mut self, code: Code) {
            assert_eq!(code, Code::H3_REQUEST_CANCELLED);
            self.0.fetch_add(1, Ordering::Relaxed);
        }

        fn peer_datagrams(&self) -> bool {
            false
        }
    }

    #[tokio::test]
    async fn cancelled_capsule_write_resets_only_its_stream() {
        let resets = Arc::new(AtomicUsize::new(0));
        for retry in [true, false] {
            let mut sender = Sender::new(StalledWriter(resets.clone()), None, 0);
            let mut send = Box::pin(sender.send(b"partial"));
            assert!(
                send.as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            drop(send);
            if retry {
                assert!(sender.send(b"retry").await.is_err());
                assert!(sender.send(b"closed").await.is_err());
            }
        }
        assert_eq!(resets.load(Ordering::Relaxed), 2);
    }
}

pub(crate) trait SendStream {
    fn send_data(&mut self, data: Bytes) -> impl Future<Output = Result<()>> + Send;
    fn finish(&mut self) -> impl Future<Output = Result<()>> + Send;
    fn reset(&mut self, code: Code);
    fn peer_datagrams(&self) -> bool;
}

pub(crate) trait RecvStream {
    fn recv_data(&mut self) -> impl Future<Output = Result<Option<Bytes>>> + Send;
    fn stop(&mut self, code: Code);
}

macro_rules! impl_stream {
    ($module:ident) => {
        impl SendStream for h3::$module::RequestStream<h3_quinn::SendStream<Bytes>, Bytes> {
            async fn send_data(&mut self, data: Bytes) -> Result<()> {
                Ok(self.send_data(data).await?)
            }

            async fn finish(&mut self) -> Result<()> {
                Ok(self.finish().await?)
            }

            fn reset(&mut self, code: Code) {
                self.stop_stream(code);
            }

            fn peer_datagrams(&self) -> bool {
                self.settings().enable_datagram()
            }
        }

        impl RecvStream for h3::$module::RequestStream<crate::h3_guard::Recv, Bytes> {
            async fn recv_data(&mut self) -> Result<Option<Bytes>> {
                Ok(self
                    .recv_data()
                    .await?
                    .map(|mut data| data.copy_to_bytes(data.remaining())))
            }

            fn stop(&mut self, code: Code) {
                self.stop_sending(code);
            }
        }
    };
}

impl_stream!(client);
impl_stream!(server);

pub(crate) struct Sender<S: SendStream> {
    stream: S,
    quic: Option<DatagramOutlet>,
    id: VarInt,
    state: SendState,
}

pub(crate) struct DatagramOutlet {
    pub conn: quinn::Connection,
    pub policy: DatagramSendPolicy,
    pub pacer: Option<DatagramPacer>,
    pub counters: Arc<PacketCounters>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SendOutcome {
    Sent,
    Oversized,
    BackpressureTimeout,
}

#[derive(PartialEq, Eq)]
enum SendState {
    Ready,
    Writing,
    Closed,
}

impl<S: SendStream> Sender<S> {
    pub(crate) fn new(stream: S, quic: Option<DatagramOutlet>, id: u64) -> Self {
        Self {
            stream,
            quic,
            id: VarInt::from_u64(id).expect("valid quarter stream ID"),
            state: SendState::Ready,
        }
    }

    pub(crate) fn max_payload_size(&self) -> usize {
        self.quic
            .as_ref()
            .filter(|_| self.stream.peer_datagrams())
            .and_then(|outlet| outlet.conn.max_datagram_size())
            .map_or(MAX_UDP_PAYLOAD, |size| {
                size.saturating_sub(self.id.size() + 1)
            })
            .min(MAX_UDP_PAYLOAD)
    }

    pub(crate) async fn send(&mut self, payload: &[u8]) -> Result<SendOutcome> {
        match self.state {
            SendState::Ready => {}
            SendState::Writing => {
                self.reset(Code::H3_REQUEST_CANCELLED);
                bail!("a previous capsule write did not complete");
            }
            SendState::Closed => bail!("tunnel sending side is closed"),
        }
        if payload.len() > self.max_payload_size() {
            if let Some(quic) = &self.quic {
                quic.counters
                    .oversized_drops
                    .fetch_add(1, Ordering::Relaxed);
            }
            return Ok(SendOutcome::Oversized);
        }
        if let Some(quic) = &self.quic
            && self.stream.peer_datagrams()
        {
            let length = self.id.size() + 1 + payload.len();
            if let Some(pacer) = &quic.pacer {
                tokio::select! {
                    biased;
                    error = quic.conn.closed() => return Err(error.into()),
                    _ = pacer.acquire(length) => {}
                }
            }
            let mut datagram = BytesMut::with_capacity(length);
            self.id.encode(&mut datagram);
            VarInt::from_u32(0).encode(&mut datagram);
            datagram.extend_from_slice(payload);
            let datagram = datagram.freeze();
            let result = match quic.policy {
                DatagramSendPolicy::Immediate => quic.conn.send_datagram(datagram),
                DatagramSendPolicy::Backpressure => quic.conn.send_datagram_wait(datagram).await,
                DatagramSendPolicy::Wait(deadline) => {
                    match tokio::time::timeout(deadline, quic.conn.send_datagram_wait(datagram))
                        .await
                    {
                        Ok(result) => result,
                        Err(_) => {
                            quic.counters.send_timeouts.fetch_add(1, Ordering::Relaxed);
                            return Ok(SendOutcome::BackpressureTimeout);
                        }
                    }
                }
            };
            match result {
                Ok(()) => {
                    quic.counters.quic_enqueued.fetch_add(1, Ordering::Relaxed);
                    return Ok(SendOutcome::Sent);
                }
                // The path MTU can change between max_datagram_size and send_datagram.
                Err(quinn::SendDatagramError::TooLarge) => {
                    quic.counters
                        .oversized_drops
                        .fetch_add(1, Ordering::Relaxed);
                    return Ok(SendOutcome::Oversized);
                }
                Err(err) => return Err(err.into()),
            }
        }

        let mut capsule = BytesMut::with_capacity(10 + payload.len());
        VarInt::from_u32(0).encode(&mut capsule); // DATAGRAM Capsule Type
        VarInt::from_u32((payload.len() + 1) as u32).encode(&mut capsule);
        VarInt::from_u32(0).encode(&mut capsule); // CONNECT-UDP Context ID
        capsule.extend_from_slice(payload);
        self.state = SendState::Writing;
        self.stream.send_data(capsule.freeze()).await?;
        self.state = SendState::Ready;
        Ok(SendOutcome::Sent)
    }

    pub(crate) async fn finish(&mut self) -> Result<()> {
        match self.state {
            SendState::Ready => {
                self.state = SendState::Closed;
                self.stream.finish().await
            }
            SendState::Writing => {
                self.reset(Code::H3_REQUEST_CANCELLED);
                Ok(())
            }
            SendState::Closed => Ok(()),
        }
    }

    pub(crate) fn reset(&mut self, code: Code) {
        self.stream.reset(code);
        self.state = SendState::Closed;
    }
}

impl<S: SendStream> Drop for Sender<S> {
    fn drop(&mut self) {
        if self.state == SendState::Writing {
            self.reset(Code::H3_REQUEST_CANCELLED);
        }
    }
}

pub(crate) struct Receiver<R> {
    stream: R,
    route: Option<Route>,
    decoder: CapsuleDecoder,
    closed: bool,
}

impl<R: RecvStream> Receiver<R> {
    pub(crate) fn new(stream: R, route: Option<Route>) -> Self {
        Self {
            stream,
            route,
            decoder: CapsuleDecoder::default(),
            closed: false,
        }
    }

    pub(crate) async fn recv(&mut self) -> Result<Option<Bytes>> {
        if self.closed {
            return Ok(None);
        }
        loop {
            match self.decoder.next() {
                Ok(Some(packet)) => return Ok(Some(packet)),
                Ok(None) => {}
                Err(err) => {
                    self.stop(Code::H3_MESSAGE_ERROR);
                    return Err(err);
                }
            }

            let chunk = if let Some(route) = &mut self.route {
                tokio::select! {
                    chunk = self.stream.recv_data() => chunk,
                    Some(packet) = route.rx.recv() => return Ok(Some(packet)),
                }
            } else {
                self.stream.recv_data().await
            };
            match chunk {
                Ok(Some(data)) => {
                    self.decoder.bytes.extend_from_slice(&data);
                }
                Ok(None) if self.decoder.is_complete() => {
                    self.closed = true;
                    self.route = None;
                    return Ok(None);
                }
                Ok(None) => {
                    self.stop(Code::H3_MESSAGE_ERROR);
                    bail!("truncated Capsule Protocol stream");
                }
                Err(err) => {
                    self.closed = true;
                    self.route = None;
                    return Err(err);
                }
            }
        }
    }

    fn stop(&mut self, code: Code) {
        self.closed = true;
        self.route = None;
        self.stream.stop(code);
    }
}
