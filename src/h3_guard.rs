//! Validate frame lengths before Hyperium can buffer their payloads.

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, ready},
};

use bytes::{Buf, Bytes};
use h3::{
    error::Code,
    proto::varint::VarInt,
    quic::{
        self, BidiStream as _, ConnectionErrorIncoming, OpenStreams, RecvStream, SendStream,
        StreamErrorIncoming, StreamId, WriteBuf,
    },
};

const HEADER_LIMIT: u64 = 64 * 1024;
const CONTROL_LIMIT: u64 = 4 * 1024;
const CONNECTION_BUDGET: usize = 1024 * 1024;
// Account for the chunk owner, shared allocation, and the parser queue entry.
const CHUNK_OVERHEAD: usize = 128;
pub(crate) const FIELD_SECTION_LIMIT: u64 = 16 * 1024;
pub(crate) type Connection = Transport<h3_quinn::Connection>;
pub(crate) type Opener = Transport<h3_quinn::OpenStreams>;
type SendHalf = h3_quinn::SendStream<Bytes>;

struct Budget {
    retained: AtomicUsize,
    limit: usize,
}

impl Budget {
    fn track(self: &Arc<Self>, data: &[u8]) -> Option<Bytes> {
        let cost = data.len().checked_add(CHUNK_OVERHEAD)?;
        let mut used = self.retained.load(Ordering::Relaxed);
        loop {
            let total = used
                .checked_add(cost)
                .filter(|total| *total <= self.limit)?;
            match self.retained.compare_exchange_weak(
                used,
                total,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(current) => used = current,
            }
        }
        // Copy to exact-sized storage. A slice of a QUIC packet may otherwise
        // retain the entire packet even when only a few bytes are visible.
        Some(Bytes::from_owner(TrackedChunk {
            data: data.into(),
            cost,
            budget: self.clone(),
        }))
    }
}

struct TrackedChunk {
    data: Box<[u8]>,
    cost: usize,
    budget: Arc<Budget>,
}

impl AsRef<[u8]> for TrackedChunk {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

impl Drop for TrackedChunk {
    fn drop(&mut self) {
        self.budget.retained.fetch_sub(self.cost, Ordering::Relaxed);
    }
}

struct Guard {
    connection: quinn::Connection,
    budget: Arc<Budget>,
}

impl Guard {
    fn close(&self, code: Code) -> StreamErrorIncoming {
        self.connection.close(
            quinn::VarInt::from_u64(code.value()).expect("HTTP/3 error code"),
            b"HTTP/3 receive guard",
        );
        StreamErrorIncoming::ConnectionErrorIncoming {
            connection_error: ConnectionErrorIncoming::ApplicationClose {
                error_code: code.value(),
            },
        }
    }

    fn track(&self, data: &[u8]) -> Result<Bytes, StreamErrorIncoming> {
        self.budget
            .track(data)
            .ok_or_else(|| self.close(Code::H3_EXCESSIVE_LOAD))
    }
}

#[derive(Clone)]
pub(crate) struct Transport<T> {
    inner: T,
    guard: Arc<Guard>,
}

impl Connection {
    pub(crate) fn new(connection: quinn::Connection) -> Self {
        Self {
            inner: h3_quinn::Connection::new(connection.clone()),
            guard: Arc::new(Guard {
                connection,
                budget: Arc::new(Budget {
                    retained: AtomicUsize::new(0),
                    limit: CONNECTION_BUDGET,
                }),
            }),
        }
    }
}

impl<T> OpenStreams<Bytes> for Transport<T>
where
    T: OpenStreams<Bytes, BidiStream = h3_quinn::BidiStream<Bytes>, SendStream = SendHalf>,
{
    type BidiStream = Bidi;
    type SendStream = SendHalf;

    fn poll_open_bidi(&mut self, cx: &mut Context<'_>) -> Poll<Result<Bidi, StreamErrorIncoming>> {
        self.inner
            .poll_open_bidi(cx)
            .map_ok(|stream| Bidi::new(stream, &self.guard))
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<SendHalf, StreamErrorIncoming>> {
        self.inner.poll_open_send(cx)
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.inner.close(code, reason);
    }
}

impl quic::Connection<Bytes> for Connection {
    type RecvStream = Recv;
    type OpenStreams = Opener;

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Recv, ConnectionErrorIncoming>> {
        quic::Connection::<Bytes>::poll_accept_recv(&mut self.inner, cx)
            .map_ok(|stream| Recv::new(stream, &self.guard, ReadState::UniType))
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Bidi, ConnectionErrorIncoming>> {
        self.inner
            .poll_accept_bidi(cx)
            .map_ok(|stream| Bidi::new(stream, &self.guard))
    }

    fn opener(&self) -> Opener {
        Opener {
            inner: quic::Connection::<Bytes>::opener(&self.inner),
            guard: self.guard.clone(),
        }
    }
}

pub(crate) struct Bidi {
    send: SendHalf,
    recv: Recv,
}

impl Bidi {
    fn new(stream: h3_quinn::BidiStream<Bytes>, guard: &Arc<Guard>) -> Self {
        let (send, recv) = stream.split();
        Self {
            send,
            recv: Recv::new(recv, guard, ReadState::Frame),
        }
    }
}

impl quic::BidiStream<Bytes> for Bidi {
    type SendStream = SendHalf;
    type RecvStream = Recv;

    fn split(self) -> (SendHalf, Recv) {
        (self.send, self.recv)
    }
}

impl SendStream<Bytes> for Bidi {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_ready(cx)
    }

    fn send_data<T: Into<WriteBuf<Bytes>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        self.send.send_data(data)
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_finish(cx)
    }

    fn reset(&mut self, code: u64) {
        self.send.reset(code);
    }

    fn send_id(&self) -> StreamId {
        self.send.send_id()
    }
}

impl RecvStream for Bidi {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        self.recv.poll_data(cx)
    }

    fn stop_sending(&mut self, code: u64) {
        self.recv.stop_sending(code);
    }

    fn recv_id(&self) -> StreamId {
        self.recv.recv_id()
    }
}

pub(crate) struct Recv {
    inner: Option<h3_quinn::RecvStream>,
    id: StreamId,
    guard: Arc<Guard>,
    input: Bytes,
    frames: Framer,
    reading: bool,
}

impl Recv {
    fn new(inner: h3_quinn::RecvStream, guard: &Arc<Guard>, state: ReadState) -> Self {
        Self {
            id: inner.recv_id(),
            inner: Some(inner),
            guard: guard.clone(),
            input: Bytes::new(),
            frames: Framer {
                state,
                prefix: [0; 16],
                len: 0,
            },
            reading: false,
        }
    }
}

impl RecvStream for Recv {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        for _ in 0..16 {
            if self.input.is_empty() {
                let Some(inner) = &mut self.inner else {
                    return Poll::Ready(Ok(None));
                };
                self.reading = true;
                let chunk = ready!(inner.poll_data(cx));
                self.reading = false;
                let Some(chunk) = chunk? else {
                    return Poll::Ready(if self.frames.incomplete() {
                        Err(self.guard.close(Code::H3_FRAME_ERROR))
                    } else {
                        Ok(None)
                    });
                };
                if chunk.is_empty() {
                    continue;
                }
                self.input = self.guard.track(&chunk)?;
            }

            let output = self
                .frames
                .next(&mut self.input)
                .map_err(|code| self.guard.close(code))?;
            if self.input.is_empty() {
                self.input = Bytes::new();
            }
            match output {
                Some(Output::Shared(data)) => return Poll::Ready(Ok(Some(data))),
                Some(Output::Prefix) => {
                    let prefix = self.frames.take_prefix();
                    return Poll::Ready(Ok(Some(self.guard.track(prefix)?)));
                }
                None => {}
            }
        }
        // Skipping unknown frames must also give other streams a turn.
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn stop_sending(&mut self, code: u64) {
        if let Some(mut inner) = self.inner.take() {
            // h3-quinn stores the receive stream in its read future while
            // pending. Dropping that future stops it without calling into it.
            if !self.reading {
                inner.stop_sending(code);
            }
        }
        self.input = Bytes::new();
    }

    fn recv_id(&self) -> StreamId {
        self.id
    }
}

#[derive(Clone, Copy)]
enum ReadState {
    UniType,
    PushId,
    Frame,
    Body { remaining: u64, forward: bool },
    Opaque,
}

enum Output {
    Shared(Bytes),
    Prefix,
}

struct Framer {
    state: ReadState,
    prefix: [u8; 16],
    len: usize,
}

impl Framer {
    fn incomplete(&self) -> bool {
        self.len != 0 || matches!(self.state, ReadState::PushId | ReadState::Body { .. })
    }

    fn take_prefix(&mut self) -> &[u8] {
        let len = std::mem::take(&mut self.len);
        &self.prefix[..len]
    }

    fn read_varint(&mut self, offset: usize, input: &mut Bytes) -> Option<u64> {
        if self.len == offset && !input.is_empty() {
            self.prefix[self.len] = input.get_u8();
            self.len += 1;
        }
        if self.len == offset {
            return None;
        }
        let end = offset + VarInt::encoded_size(self.prefix[offset]);
        let take = end.saturating_sub(self.len).min(input.len());
        input.copy_to_slice(&mut self.prefix[self.len..self.len + take]);
        self.len += take;
        VarInt::decode(&mut &self.prefix[offset..self.len])
            .ok()
            .map(VarInt::into_inner)
    }

    fn next(&mut self, input: &mut Bytes) -> Result<Option<Output>, Code> {
        match self.state {
            ReadState::Opaque => Ok(Some(Output::Shared(std::mem::take(input)))),
            ReadState::Body { remaining, forward } => {
                let take = remaining.min(input.len() as u64) as usize;
                self.set_body(remaining - take as u64, forward);
                if forward {
                    Ok(Some(Output::Shared(input.split_to(take))))
                } else {
                    input.advance(take);
                    Ok(None)
                }
            }
            ReadState::UniType | ReadState::PushId | ReadState::Frame => self.read_prefix(input),
        }
    }

    fn read_prefix(&mut self, input: &mut Bytes) -> Result<Option<Output>, Code> {
        let original = (self.len == 0).then(|| input.clone());
        let Some(kind) = self.read_varint(0, input) else {
            return Ok(None);
        };
        if matches!(self.state, ReadState::UniType | ReadState::PushId) {
            self.state = match (self.state, kind) {
                (ReadState::UniType, 0) | (ReadState::PushId, _) => ReadState::Frame,
                (ReadState::UniType, 1) => ReadState::PushId,
                _ => ReadState::Opaque,
            };
            return Ok(Some(self.prefix_output(original, 0, input)));
        }
        // HTTP/3 frame types from RFC 9114. Extensions such as WebTransport
        // are disabled by this library.
        let limit = match kind {
            0x0 => Some(VarInt::MAX.into_inner().min(usize::MAX as u64)), // DATA is streamed.
            0x1 | 0x5 => Some(HEADER_LIMIT),                              // HEADERS, PUSH_PROMISE
            0x3 | 0x4 | 0x7 | 0xd => Some(CONTROL_LIMIT),
            0x2 | 0x6 | 0x8 | 0x9 => return Err(Code::H3_FRAME_UNEXPECTED),
            _ => None,
        };
        let type_len = VarInt::encoded_size(self.prefix[0]);
        let Some(length) = self.read_varint(type_len, input) else {
            return Ok(None);
        };
        let Some(limit) = limit else {
            self.len = 0;
            self.set_body(length, false);
            return Ok(None);
        };
        if length > limit {
            return Err(Code::H3_EXCESSIVE_LOAD);
        }
        let take = if original.is_some() {
            length.min(input.len() as u64)
        } else {
            0
        };
        self.set_body(length - take, true);
        Ok(Some(self.prefix_output(original, take as usize, input)))
    }

    fn prefix_output(&mut self, original: Option<Bytes>, body: usize, input: &mut Bytes) -> Output {
        if let Some(original) = original {
            let end = self.len + body;
            self.len = 0;
            input.advance(body);
            Output::Shared(original.slice(..end))
        } else {
            Output::Prefix
        }
    }

    fn set_body(&mut self, remaining: u64, forward: bool) {
        self.state = if remaining == 0 {
            ReadState::Frame
        } else {
            ReadState::Body { remaining, forward }
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BytesMut;

    fn frame_header(kind: u32, length: u64) -> Bytes {
        let mut frame = BytesMut::new();
        VarInt::from_u32(kind).encode(&mut frame);
        VarInt::from_u64(length).unwrap().encode(&mut frame);
        frame.freeze()
    }

    fn framer(state: ReadState) -> Framer {
        Framer {
            state,
            prefix: [0; 16],
            len: 0,
        }
    }

    #[test]
    fn validates_headers_and_control_lengths_before_reading_a_body() {
        let mut reader = framer(ReadState::Frame);
        assert!(matches!(
            reader.next(&mut frame_header(1, HEADER_LIMIT)),
            Ok(Some(_))
        ));
        let mut reader = framer(ReadState::Frame);
        assert!(matches!(
            reader.next(&mut frame_header(1, HEADER_LIMIT + 1)),
            Err(Code::H3_EXCESSIVE_LOAD),
        ));
        let mut control = framer(ReadState::UniType);
        assert!(matches!(
            control.next(&mut Bytes::from_static(b"\0")),
            Ok(Some(_))
        ));
        assert!(matches!(
            control.next(&mut frame_header(4, CONTROL_LIMIT + 1)),
            Err(Code::H3_EXCESSIVE_LOAD),
        ));
    }

    #[test]
    fn skips_unknown_frames_and_streams_data_across_chunks() {
        let mut reader = framer(ReadState::Frame);
        let unknown = frame_header(0x21, 2);
        assert!(reader.next(&mut unknown.slice(..1)).unwrap().is_none());
        assert!(reader.next(&mut unknown.slice(1..)).unwrap().is_none());
        assert!(
            reader
                .next(&mut Bytes::from_static(b"a"))
                .unwrap()
                .is_none()
        );
        let mut next = Bytes::from_static(b"b\x00\x03x");
        assert!(reader.next(&mut next).unwrap().is_none());
        let Some(Output::Shared(data)) = reader.next(&mut next).unwrap() else {
            panic!("DATA header")
        };
        assert_eq!(data, &b"\x00\x03x"[..]);
        let Some(Output::Shared(data)) = reader.next(&mut Bytes::from_static(b"yz")).unwrap()
        else {
            panic!("DATA continuation")
        };
        assert_eq!(data, &b"yz"[..]);
        assert!(!reader.incomplete());
    }

    #[test]
    fn passes_fragmented_known_headers_in_order() {
        let mut reader = framer(ReadState::Frame);
        assert!(
            reader
                .next(&mut Bytes::from_static(b"\x01\x40"))
                .unwrap()
                .is_none()
        );
        let mut rest = Bytes::from_static(b"\x02ab");
        assert!(matches!(
            reader.next(&mut rest).unwrap(),
            Some(Output::Prefix)
        ));
        assert_eq!(reader.take_prefix(), b"\x01\x40\x02");
        let Some(Output::Shared(body)) = reader.next(&mut rest).unwrap() else {
            panic!("HEADERS body")
        };
        assert_eq!(body, &b"ab"[..]);
        assert!(!reader.incomplete());
    }

    #[test]
    fn shared_budget_is_held_until_the_last_slice_is_dropped() {
        let budget = Arc::new(Budget {
            retained: AtomicUsize::new(0),
            limit: 2 * CHUNK_OVERHEAD + 8,
        });
        let first = budget.track(b"1234").unwrap();
        let second = budget.track(b"5678").unwrap();
        let slice = first.slice(1..2);
        drop(first);
        assert!(budget.track(b"x").is_none());
        drop(slice);
        assert!(budget.track(b"1234").is_some());
        drop(second);
        assert_eq!(budget.retained.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn concurrent_readers_share_one_budget() {
        let cost = CHUNK_OVERHEAD + 1;
        let budget = Arc::new(Budget {
            retained: AtomicUsize::new(0),
            limit: 4 * cost,
        });
        let stage = std::sync::Barrier::new(9);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                let stage = &stage;
                let budget = &budget;
                scope.spawn(move || {
                    stage.wait();
                    let retained = budget.track(b"x");
                    stage.wait();
                    stage.wait();
                    drop(retained);
                });
            }
            stage.wait();
            stage.wait();
            let retained = budget.retained.load(Ordering::Relaxed);
            stage.wait();
            assert_eq!(retained, 4 * cost);
        });
        assert_eq!(budget.retained.load(Ordering::Relaxed), 0);
    }
}
