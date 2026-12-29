//! Multiplexed stream & datagram transport over TLS 1.3 / TCP fallback.
//!
//! Used automatically when UDP/QUIC is blocked or throttled by a censor.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use saturn_core::stream::{MuxFrame, MAX_MUX_PAYLOAD};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, Mutex, Notify};

const ACCEPT_CHAN_CAP: usize = 256;
const DATAGRAM_CHAN_CAP: usize = 128;
const STREAM_SOFT_WINDOW: usize = 4 * 1024 * 1024;
const STREAM_HARD_CAP: usize = 32 * 1024 * 1024;
const WINDOW_UPDATE_THRESHOLD: usize = 256 * 1024;
const DEFAULT_MUX_IDLE_TIMEOUT_MS: u64 = 60_000;

#[derive(Clone)]
pub struct MuxConnection {
    inner: Arc<MuxInner>,
}

struct StreamRecvInner {
    chunks: VecDeque<Vec<u8>>,
    queued_bytes: usize,
    remote_fin: bool,
    remote_reset: bool,
    waker: Option<Waker>,
}

struct StreamRecvState {
    inner: StdMutex<StreamRecvInner>,
}

impl StreamRecvState {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: StdMutex::new(StreamRecvInner {
                chunks: VecDeque::new(),
                queued_bytes: 0,
                remote_fin: false,
                remote_reset: false,
                waker: None,
            }),
        })
    }

    fn wake(&self) {
        if let Some(w) = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .waker
            .take()
        {
            w.wake();
        }
    }
}

struct StreamSendInner {
    send_window: i64,
    waker: Option<Waker>,
}

struct StreamSendState {
    inner: StdMutex<StreamSendInner>,
}

impl StreamSendState {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: StdMutex::new(StreamSendInner {
                send_window: STREAM_SOFT_WINDOW as i64,
                waker: None,
            }),
        })
    }

    fn wake(&self) {
        if let Some(w) = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .waker
            .take()
        {
            w.wake();
        }
    }
}

struct MuxInner {
    write_tx: mpsc::Sender<MuxFrame>,
    write_waiters: StdMutex<HashMap<u32, Waker>>,
    pending_window_updates: StdMutex<HashMap<u32, u32>>,
    window_notify: Notify,
    accept_rx: Mutex<mpsc::Receiver<(MuxSendStream, MuxRecvStream)>>,
    datagram_rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    streams: StdMutex<HashMap<u32, Arc<StreamRecvState>>>,
    send_streams: StdMutex<HashMap<u32, Arc<StreamSendState>>>,
    next_stream_id: AtomicU32,
    closed: AtomicBool,
    close_notify: Notify,
    peer_supports_fc: AtomicBool,
    rtt_ms: AtomicU64,
    idle_timeout_ms: AtomicU64,
    last_pong_ms: AtomicU64,
    oldest_unanswered_ping_ms: AtomicU64,
    pending_pings: Mutex<HashMap<u64, Instant>>,
}

impl MuxInner {
    fn wake_all_waiters(&self) {
        let waiters: Vec<Waker> = {
            let mut map = self.write_waiters.lock().unwrap_or_else(|e| e.into_inner());
            map.drain().map(|(_, w)| w).collect()
        };
        for w in waiters {
            w.wake();
        }
        let send_states: Vec<Arc<StreamSendState>> = {
            let map = self.send_streams.lock().unwrap_or_else(|e| e.into_inner());
            map.values().cloned().collect()
        };
        for s in send_states {
            s.wake();
        }
        let recv_states: Vec<Arc<StreamRecvState>> = {
            let mut map = self.streams.lock().unwrap_or_else(|e| e.into_inner());
            map.drain().map(|(_, s)| s).collect()
        };
        for r in recv_states {
            {
                let mut guard = r.inner.lock().unwrap_or_else(|e| e.into_inner());
                guard.remote_fin = true;
            }
            r.wake();
        }
    }
}

impl MuxConnection {
    /// Wrap an authenticated TLS stream into a multiplexed bidirectional connection.
    ///
    /// `is_client` controls stream ID parity (`1, 3, 5...` for client; `2, 4, 6...` for server).
    pub fn new<S>(stream: S, is_client: bool) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut rd, mut wr) = tokio::io::split(stream);
        let (write_tx, mut write_rx) = mpsc::channel::<MuxFrame>(256);
        let (accept_tx, accept_rx) =
            mpsc::channel::<(MuxSendStream, MuxRecvStream)>(ACCEPT_CHAN_CAP);
        let (datagram_tx, datagram_rx) = mpsc::channel::<Vec<u8>>(DATAGRAM_CHAN_CAP);
        let now = crate::now_ms();

        let inner = Arc::new(MuxInner {
            write_tx: write_tx.clone(),
            write_waiters: StdMutex::new(HashMap::new()),
            pending_window_updates: StdMutex::new(HashMap::new()),
            window_notify: Notify::new(),
            accept_rx: Mutex::new(accept_rx),
            datagram_rx: Mutex::new(datagram_rx),
            streams: StdMutex::new(HashMap::new()),
            send_streams: StdMutex::new(HashMap::new()),
            next_stream_id: AtomicU32::new(if is_client { 1 } else { 2 }),
            closed: AtomicBool::new(false),
            close_notify: Notify::new(),
            peer_supports_fc: AtomicBool::new(false),
            rtt_ms: AtomicU64::new(0),
            idle_timeout_ms: AtomicU64::new(DEFAULT_MUX_IDLE_TIMEOUT_MS),
            last_pong_ms: AtomicU64::new(now),
            oldest_unanswered_ping_ms: AtomicU64::new(0),
            pending_pings: Mutex::new(HashMap::new()),
        });

        // Signal cooperative flow-control capability cleanly; v1.0.0 peers ignore WindowUpdate.
        let _ = write_tx.try_send(MuxFrame::WindowUpdate {
            stream_id: 0,
            increment: 0,
        });

        // Writer task: encodes frames in order with coalesced flush, never dropping WindowUpdate.
        let w_inner = inner.clone();
        tokio::spawn(async move {
            let mut buf = Vec::with_capacity(8192);
            loop {
                buf.clear();
                {
                    let mut map = w_inner
                        .pending_window_updates
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    for (stream_id, increment) in map.drain() {
                        let _ = MuxFrame::WindowUpdate {
                            stream_id,
                            increment,
                        }
                        .encode(&mut buf);
                    }
                }
                while buf.len() < 64 * 1024 {
                    match write_rx.try_recv() {
                        Ok(more) => {
                            let _ = more.encode(&mut buf);
                        }
                        Err(_) => break,
                    }
                }
                if buf.is_empty() {
                    tokio::select! {
                        _ = w_inner.close_notify.notified() => break,
                        _ = w_inner.window_notify.notified() => continue,
                        maybe = write_rx.recv() => match maybe {
                            Some(f) => {
                                let _ = f.encode(&mut buf);
                                while buf.len() < 64 * 1024 {
                                    match write_rx.try_recv() {
                                        Ok(more) => {
                                            let _ = more.encode(&mut buf);
                                        }
                                        Err(_) => break,
                                    }
                                }
                            }
                            None => break,
                        }
                    }
                }
                {
                    let mut map = w_inner
                        .pending_window_updates
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    for (stream_id, increment) in map.drain() {
                        let _ = MuxFrame::WindowUpdate {
                            stream_id,
                            increment,
                        }
                        .encode(&mut buf);
                    }
                }
                // Wake writers waiting on write_tx capacity after draining batch.
                let waiters: Vec<Waker> = {
                    let mut map = w_inner
                        .write_waiters
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    map.drain().map(|(_, w)| w).collect()
                };
                for w in waiters {
                    w.wake();
                }

                if buf.is_empty() {
                    continue;
                }
                if wr.write_all(&buf).await.is_err() {
                    break;
                }
                if wr.flush().await.is_err() {
                    break;
                }
            }
            w_inner.closed.store(true, Ordering::Release);
            w_inner.close_notify.notify_waiters();
            w_inner.wake_all_waiters();
        });

        // Reader task: non-blocking per-stream dispatch so one stalled stream never blocks others.
        let r_inner = inner.clone();
        tokio::spawn(async move {
            let mut hdr = [0u8; 5];
            loop {
                let read_hdr = tokio::select! {
                    _ = r_inner.close_notify.notified() => break,
                    res = rd.read_exact(&mut hdr) => res,
                };
                if read_hdr.is_err() {
                    break;
                }
                let kind = hdr[0];
                let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
                if len > 4 + MAX_MUX_PAYLOAD && kind != MuxFrame::KIND_PAD {
                    break;
                }
                if len > u16::MAX as usize && kind == MuxFrame::KIND_PAD {
                    break;
                }
                let mut body = vec![0u8; len];
                if len > 0 {
                    let read_body = tokio::select! {
                        _ = r_inner.close_notify.notified() => break,
                        res = rd.read_exact(&mut body) => res,
                    };
                    if read_body.is_err() {
                        break;
                    }
                }
                let Ok(frame) = MuxFrame::decode_body(kind, &body) else {
                    break;
                };
                match frame {
                    MuxFrame::Open { stream_id } => {
                        let recv_state = StreamRecvState::new();
                        let send_state = StreamSendState::new();
                        {
                            r_inner
                                .streams
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .insert(stream_id, recv_state.clone());
                            r_inner
                                .send_streams
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .insert(stream_id, send_state.clone());
                        }
                        let send = MuxSendStream::new(stream_id, r_inner.clone(), send_state);
                        let recv = MuxRecvStream::new(stream_id, r_inner.clone(), recv_state);
                        match accept_tx.try_send((send, recv)) {
                            Ok(()) => {}
                            Err(mpsc::error::TrySendError::Full(_)) => {
                                r_inner
                                    .streams
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .remove(&stream_id);
                                r_inner
                                    .send_streams
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .remove(&stream_id);
                                let _ = r_inner
                                    .write_tx
                                    .try_send(MuxFrame::Reset { stream_id, code: 2 });
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => break,
                        }
                    }
                    MuxFrame::Data { stream_id, payload } => {
                        let state = r_inner
                            .streams
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .get(&stream_id)
                            .cloned();
                        if let Some(state) = state {
                            let overflow = {
                                let mut guard =
                                    state.inner.lock().unwrap_or_else(|e| e.into_inner());
                                if guard.queued_bytes.saturating_add(payload.len())
                                    > STREAM_HARD_CAP
                                {
                                    guard.remote_reset = true;
                                    guard.remote_fin = true;
                                    true
                                } else {
                                    guard.queued_bytes += payload.len();
                                    guard.chunks.push_back(payload);
                                    false
                                }
                            };
                            if overflow {
                                r_inner
                                    .streams
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .remove(&stream_id);
                                let _ = r_inner
                                    .write_tx
                                    .try_send(MuxFrame::Reset { stream_id, code: 1 });
                            }
                            state.wake();
                        }
                    }
                    MuxFrame::Fin { stream_id } => {
                        let state = r_inner
                            .streams
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&stream_id);
                        if let Some(state) = state {
                            {
                                let mut guard =
                                    state.inner.lock().unwrap_or_else(|e| e.into_inner());
                                guard.remote_fin = true;
                            }
                            state.wake();
                        }
                    }
                    MuxFrame::Reset { stream_id, .. } => {
                        let state = r_inner
                            .streams
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&stream_id);
                        if let Some(state) = state {
                            {
                                let mut guard =
                                    state.inner.lock().unwrap_or_else(|e| e.into_inner());
                                guard.remote_reset = true;
                                guard.remote_fin = true;
                            }
                            state.wake();
                        }
                    }
                    MuxFrame::WindowUpdate {
                        stream_id,
                        increment,
                    } => {
                        r_inner.peer_supports_fc.store(true, Ordering::Release);
                        if stream_id != 0 && increment > 0 {
                            let state = r_inner
                                .send_streams
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .get(&stream_id)
                                .cloned();
                            if let Some(state) = state {
                                {
                                    let mut guard =
                                        state.inner.lock().unwrap_or_else(|e| e.into_inner());
                                    guard.send_window = guard
                                        .send_window
                                        .saturating_add(increment as i64)
                                        .min(STREAM_HARD_CAP as i64);
                                }
                                state.wake();
                            }
                        }
                    }
                    MuxFrame::Pad { .. } => {}
                    MuxFrame::Ping { nonce } => {
                        let _ = r_inner.write_tx.try_send(MuxFrame::Pong { nonce });
                    }
                    MuxFrame::Pong { nonce } => {
                        r_inner
                            .last_pong_ms
                            .store(crate::now_ms(), Ordering::Relaxed);
                        r_inner
                            .oldest_unanswered_ping_ms
                            .store(0, Ordering::Relaxed);
                        if let Some(sent_at) = r_inner.pending_pings.lock().await.remove(&nonce) {
                            let ms = sent_at.elapsed().as_millis().max(1) as u64;
                            r_inner.rtt_ms.store(ms, Ordering::Relaxed);
                        }
                    }
                    MuxFrame::UdpDatagram { payload } => {
                        let _ = datagram_tx.try_send(payload);
                    }
                }
            }
            r_inner.closed.store(true, Ordering::Release);
            r_inner.close_notify.notify_waiters();
            r_inner.wake_all_waiters();
        });

        Self { inner }
    }

    pub fn set_idle_timeout(&self, timeout: Duration) {
        let ms = (timeout.as_millis() as u64).max(1_000);
        self.inner.idle_timeout_ms.store(ms, Ordering::Relaxed);
    }

    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Acquire)
    }

    pub fn rtt_ms(&self) -> Option<u64> {
        let v = self.inner.rtt_ms.load(Ordering::Relaxed);
        if v > 0 {
            Some(v)
        } else {
            None
        }
    }

    pub async fn send_ping(&self) -> io::Result<()> {
        if self.is_closed() {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "mux closed"));
        }
        let now = crate::now_ms();
        let idle_ms = self.inner.idle_timeout_ms.load(Ordering::Relaxed);
        let unanswered_since = self.inner.oldest_unanswered_ping_ms.load(Ordering::Relaxed);
        let last_pong = self.inner.last_pong_ms.load(Ordering::Relaxed);
        if unanswered_since != 0
            && now.saturating_sub(unanswered_since) >= idle_ms
            && now.saturating_sub(last_pong) >= idle_ms
        {
            self.close();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "mux keepalive pong timeout",
            ));
        }

        let _ = self.inner.oldest_unanswered_ping_ms.compare_exchange(
            0,
            now,
            Ordering::Relaxed,
            Ordering::Relaxed,
        );

        let nonce = crate::tunnel::rand_u64();
        let mut pings = self.inner.pending_pings.lock().await;
        if pings.len() > 64 {
            pings.clear();
        }
        pings.insert(nonce, Instant::now());
        drop(pings);
        if self
            .inner
            .write_tx
            .send(MuxFrame::Ping { nonce })
            .await
            .is_err()
        {
            self.close();
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mux write closed",
            ));
        }
        Ok(())
    }

    pub async fn open_bi(&self) -> io::Result<(MuxSendStream, MuxRecvStream)> {
        if self.is_closed() {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "mux closed"));
        }
        let id = self.inner.next_stream_id.fetch_add(2, Ordering::Relaxed);
        let recv_state = StreamRecvState::new();
        let send_state = StreamSendState::new();
        {
            self.inner
                .streams
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(id, recv_state.clone());
            self.inner
                .send_streams
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(id, send_state.clone());
        }
        if self
            .inner
            .write_tx
            .send(MuxFrame::Open { stream_id: id })
            .await
            .is_err()
        {
            self.inner
                .streams
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&id);
            self.inner
                .send_streams
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&id);
            self.close();
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mux write closed",
            ));
        }
        Ok((
            MuxSendStream::new(id, self.inner.clone(), send_state),
            MuxRecvStream::new(id, self.inner.clone(), recv_state),
        ))
    }

    pub async fn accept_bi(&self) -> Option<(MuxSendStream, MuxRecvStream)> {
        self.inner.accept_rx.lock().await.recv().await
    }

    pub async fn send_datagram(&self, payload: Vec<u8>) -> io::Result<()> {
        if self.is_closed() {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "mux closed"));
        }
        if payload.len() > MAX_MUX_PAYLOAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "mux datagram exceeds limit",
            ));
        }
        self.inner
            .write_tx
            .send(MuxFrame::UdpDatagram { payload })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "mux write closed"))
    }

    pub async fn recv_datagram(&self) -> io::Result<Vec<u8>> {
        self.inner
            .datagram_rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "mux closed"))
    }

    pub fn close(&self) {
        self.inner.closed.store(true, Ordering::Release);
        self.inner.close_notify.notify_waiters();
        self.inner.wake_all_waiters();
    }
}

pub struct MuxSendStream {
    stream_id: u32,
    inner: Arc<MuxInner>,
    send_state: Arc<StreamSendState>,
    finished: bool,
}

impl MuxSendStream {
    fn new(stream_id: u32, inner: Arc<MuxInner>, send_state: Arc<StreamSendState>) -> Self {
        Self {
            stream_id,
            inner,
            send_state,
            finished: false,
        }
    }

    pub async fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        AsyncWriteExt::write_all(self, data).await
    }

    pub async fn finish(&mut self) -> io::Result<()> {
        if !self.finished {
            self.finished = true;
            let _ = self
                .inner
                .write_tx
                .send(MuxFrame::Fin {
                    stream_id: self.stream_id,
                })
                .await;
        }
        Ok(())
    }
}

impl Drop for MuxSendStream {
    fn drop(&mut self) {
        self.inner
            .write_waiters
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.stream_id);
        self.inner
            .send_streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.stream_id);
        if !self.finished {
            let _ = self.inner.write_tx.try_send(MuxFrame::Fin {
                stream_id: self.stream_id,
            });
        }
    }
}

impl AsyncWrite for MuxSendStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.finished || self.inner.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "stream finished or mux closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if self.inner.peer_supports_fc.load(Ordering::Acquire) {
            let mut guard = self
                .send_state
                .inner
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if guard.send_window <= 0 {
                guard.waker = Some(cx.waker().clone());
                if self.inner.closed.load(Ordering::Acquire) {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "mux closed",
                    )));
                }
                return Poll::Pending;
            }
        }

        let n = buf.len().min(MAX_MUX_PAYLOAD);
        let frame = MuxFrame::Data {
            stream_id: self.stream_id,
            payload: buf[..n].to_vec(),
        };
        match self.inner.write_tx.try_send(frame) {
            Ok(()) => {
                let mut guard = self
                    .send_state
                    .inner
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                guard.send_window -= n as i64;
                Poll::Ready(Ok(n))
            }
            Err(mpsc::error::TrySendError::Full(frame)) => {
                {
                    let mut waiters = self
                        .inner
                        .write_waiters
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    waiters.insert(self.stream_id, cx.waker().clone());
                }
                match self.inner.write_tx.try_send(frame) {
                    Ok(()) => {
                        self.inner
                            .write_waiters
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&self.stream_id);
                        let mut guard = self
                            .send_state
                            .inner
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        guard.send_window -= n as i64;
                        Poll::Ready(Ok(n))
                    }
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        if self.inner.closed.load(Ordering::Acquire) {
                            Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                "mux closed",
                            )))
                        } else {
                            Poll::Pending
                        }
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        self.inner
                            .write_waiters
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&self.stream_id);
                        Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "mux closed")))
                    }
                }
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "mux closed")))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.finished {
            self.finished = true;
            let _ = self.inner.write_tx.try_send(MuxFrame::Fin {
                stream_id: self.stream_id,
            });
        }
        Poll::Ready(Ok(()))
    }
}

pub struct MuxRecvStream {
    stream_id: u32,
    inner: Arc<MuxInner>,
    state: Arc<StreamRecvState>,
    pending: Vec<u8>,
    pos: usize,
    eof: bool,
    unacked_consumed: usize,
}

impl MuxRecvStream {
    fn new(stream_id: u32, inner: Arc<MuxInner>, state: Arc<StreamRecvState>) -> Self {
        Self {
            stream_id,
            inner,
            state,
            pending: Vec::new(),
            pos: 0,
            eof: false,
            unacked_consumed: 0,
        }
    }

    fn maybe_send_window_update(&mut self, consumed: usize) {
        self.unacked_consumed = self.unacked_consumed.saturating_add(consumed);
        if self.unacked_consumed >= WINDOW_UPDATE_THRESHOLD {
            let inc = self.unacked_consumed.min(u32::MAX as usize) as u32;
            self.unacked_consumed = 0;
            if self
                .inner
                .write_tx
                .try_send(MuxFrame::WindowUpdate {
                    stream_id: self.stream_id,
                    increment: inc,
                })
                .is_err()
            {
                // Queue into pending_window_updates so a full write_tx never drops WindowUpdate.
                let mut map = self
                    .inner
                    .pending_window_updates
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let entry = map.entry(self.stream_id).or_insert(0);
                *entry = entry.saturating_add(inc);
                drop(map);
                self.inner.window_notify.notify_one();
            }
        }
    }

    pub async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        tokio::io::AsyncReadExt::read(self, buf).await
    }

    pub async fn read_exact(&mut self, buf: &mut [u8]) -> io::Result<()> {
        let mut filled = 0;
        while filled < buf.len() {
            let n = self.read(&mut buf[filled..]).await?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "stream eof"));
            }
            filled += n;
        }
        Ok(())
    }
}

impl Drop for MuxRecvStream {
    fn drop(&mut self) {
        self.inner
            .pending_window_updates
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.stream_id);
        self.inner
            .streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.stream_id);
    }
}

impl AsyncRead for MuxRecvStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.pending.len() {
            let avail = self.pending.len() - self.pos;
            let n = avail.min(buf.remaining());
            buf.put_slice(&self.pending[self.pos..self.pos + n]);
            self.pos += n;
            if self.pos >= self.pending.len() {
                self.pending.clear();
                self.pos = 0;
            }
            self.maybe_send_window_update(n);
            return Poll::Ready(Ok(()));
        }
        if self.eof {
            return Poll::Ready(Ok(()));
        }

        enum Step {
            Chunk(Vec<u8>),
            Eof,
            Reset,
            Pending,
        }

        let step = {
            let mut guard = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(chunk) = guard.chunks.pop_front() {
                guard.queued_bytes = guard.queued_bytes.saturating_sub(chunk.len());
                Step::Chunk(chunk)
            } else if guard.remote_reset {
                Step::Reset
            } else if guard.remote_fin || self.inner.closed.load(Ordering::Acquire) {
                Step::Eof
            } else {
                guard.waker = Some(cx.waker().clone());
                Step::Pending
            }
        };

        match step {
            Step::Chunk(chunk) => {
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    self.pending = chunk;
                    self.pos = n;
                }
                self.maybe_send_window_update(n);
                Poll::Ready(Ok(()))
            }
            Step::Eof => {
                self.eof = true;
                Poll::Ready(Ok(()))
            }
            Step::Reset => {
                self.eof = true;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "stream reset",
                )))
            }
            Step::Pending => Poll::Pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stalled_stream_does_not_block_other_streams_or_pings() {
        let (c_io, s_io) = tokio::io::duplex(64 * 1024);
        let client = MuxConnection::new(c_io, true);
        let server = MuxConnection::new(s_io, false);

        // Stream 1: client sends >3 MiB while server never reads from Stream 1.
        let (mut c_send_stalled, _c_recv_stalled) = client.open_bi().await.unwrap();
        let (_s_send_stalled, _s_recv_stalled) = server.accept_bi().await.unwrap();

        let big = vec![0xAB; 3 * 1024 * 1024];
        let writer_task = tokio::spawn(async move {
            let _ = c_send_stalled.write_all(&big).await;
        });

        // Give writer a moment to fill stream 1 queue beyond the old 2 MiB (64*32KB) cap.
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Stream 2 must open, transfer, and close without deadlocking!
        let (mut c_send2, mut c_recv2) =
            tokio::time::timeout(Duration::from_secs(2), client.open_bi())
                .await
                .unwrap()
                .unwrap();
        let (mut s_send2, mut s_recv2) =
            tokio::time::timeout(Duration::from_secs(2), server.accept_bi())
                .await
                .unwrap()
                .unwrap();

        c_send2.write_all(b"fast-lane").await.unwrap();
        c_send2.finish().await.unwrap();

        let mut buf = [0u8; 9];
        tokio::time::timeout(Duration::from_secs(2), s_recv2.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"fast-lane");
        s_send2.write_all(b"pong-ok").await.unwrap();
        s_send2.finish().await.unwrap();

        let mut rbuf = [0u8; 7];
        tokio::time::timeout(Duration::from_secs(2), c_recv2.read_exact(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rbuf, b"pong-ok");

        // Ping/Pong must also succeed while stream 1 is stalled.
        tokio::time::timeout(Duration::from_secs(2), client.send_ping())
            .await
            .unwrap()
            .unwrap();

        writer_task.abort();
        client.close();
        server.close();
    }

    #[tokio::test]
    async fn v1_peer_ignoring_window_update_transfers_over_2_mib() {
        // Simulate a v1.0.0 peer that sends >3 MiB without waiting for WindowUpdate
        // and never sends WindowUpdate back.
        let (c_io, mut raw_peer) = tokio::io::duplex(256 * 1024);
        let client = MuxConnection::new(c_io, true);

        let peer_task = tokio::spawn(async move {
            let mut open = Vec::new();
            MuxFrame::Open { stream_id: 2 }.encode(&mut open).unwrap();
            raw_peer.write_all(&open).await.unwrap();
            let payload = vec![0x5Au8; 32 * 1024];
            // Send 100 frames = 3.2 MiB (>2 MiB old cap, <32 MiB hard cap)
            for _ in 0..100 {
                let mut f = Vec::new();
                MuxFrame::Data {
                    stream_id: 2,
                    payload: payload.clone(),
                }
                .encode(&mut f)
                .unwrap();
                raw_peer.write_all(&f).await.unwrap();
            }
            let mut fin = Vec::new();
            MuxFrame::Fin { stream_id: 2 }.encode(&mut fin).unwrap();
            raw_peer.write_all(&fin).await.unwrap();
            raw_peer.flush().await.unwrap();
            // Keep reading (ignoring any WindowUpdate) until closed.
            let mut sink = [0u8; 4096];
            while let Ok(n) = raw_peer.read(&mut sink).await {
                if n == 0 {
                    break;
                }
            }
        });

        let (_send, mut recv) = client.accept_bi().await.unwrap();
        let mut total = 0usize;
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = recv.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            total += n;
        }
        assert_eq!(total, 100 * 32 * 1024);
        client.close();
        peer_task.abort();
    }

    #[tokio::test]
    async fn keepalive_pong_timeout_closes_blackholed_mux() {
        let (c_io, _blackhole) = tokio::io::duplex(4096);
        let client = MuxConnection::new(c_io, true);
        client.set_idle_timeout(Duration::from_millis(1000));

        // First ping records unanswered ping timestamp.
        client.send_ping().await.unwrap();
        tokio::time::sleep(Duration::from_millis(1100)).await;
        // Second ping beyond idle_timeout sees no Pong and closes mux.
        let err = client.send_ping().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(client.is_closed());
    }

    #[tokio::test]
    async fn cooperative_window_update_throttles_and_completes_large_transfer() {
        let (c_io, s_io) = tokio::io::duplex(64 * 1024);
        let client = MuxConnection::new(c_io, true);
        let server = MuxConnection::new(s_io, false);

        // Give connections a moment to exchange initial WindowUpdate(0, 0).
        tokio::time::sleep(Duration::from_millis(20)).await;

        let (mut c_send, _c_recv) = client.open_bi().await.unwrap();
        let (_s_send, mut s_recv) = server.accept_bi().await.unwrap();

        let total_bytes = 6 * 1024 * 1024; // > 4 MiB STREAM_SOFT_WINDOW
        let send_task = tokio::spawn(async move {
            let chunk = vec![0x77u8; 64 * 1024];
            let mut remaining = total_bytes;
            while remaining > 0 {
                let n = remaining.min(chunk.len());
                c_send.write_all(&chunk[..n]).await.unwrap();
                remaining -= n;
            }
            c_send.finish().await.unwrap();
        });

        let mut received = 0usize;
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            let n = tokio::time::timeout(Duration::from_secs(5), s_recv.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            if n == 0 {
                break;
            }
            received += n;
        }
        assert_eq!(received, total_bytes);
        tokio::time::timeout(Duration::from_secs(2), send_task)
            .await
            .unwrap()
            .unwrap();
        client.close();
        server.close();
    }

    #[tokio::test]
    async fn window_update_survives_flooded_write_tx_during_4_5_mib_transfer() {
        let (c_io, s_io) = tokio::io::duplex(64 * 1024);
        let client = MuxConnection::new(c_io, true);
        let server = MuxConnection::new(s_io, false);

        tokio::time::sleep(Duration::from_millis(20)).await;

        // Stream 1: 4.5 MiB client -> server (> 4 MiB STREAM_SOFT_WINDOW).
        let (mut c_send1, _c_recv1) = client.open_bi().await.unwrap();
        let (_s_send1, mut s_recv1) = server.accept_bi().await.unwrap();

        // Stream 2: server -> client floods server's write_tx (cap 256) while client briefly
        // pauses reading Stream 2, forcing server's write_tx full while server drains Stream 1.
        let (mut c_send2, mut c_recv2) = client.open_bi().await.unwrap();
        let (mut s_send2, _s_recv2) = server.accept_bi().await.unwrap();
        let _ = c_send2.write_all(b"x").await;

        let flood_task = tokio::spawn(async move {
            let pkt = vec![0x33u8; 4096];
            for _ in 0..400 {
                if s_send2.write_all(&pkt).await.is_err() {
                    break;
                }
            }
            let _ = s_send2.finish().await;
        });

        let total_bytes = (4 * 1024 + 512) * 1024; // 4.5 MiB
        let send1_task = tokio::spawn(async move {
            let chunk = vec![0x88u8; 64 * 1024];
            let mut rem = total_bytes;
            while rem > 0 {
                let n = rem.min(chunk.len());
                c_send1.write_all(&chunk[..n]).await.unwrap();
                rem -= n;
            }
            c_send1.finish().await.unwrap();
        });

        // Drain Stream 1 while write_tx on server is transiently flooded by Stream 2, then drain Stream 2.
        let recv1_task = tokio::spawn(async move {
            let mut got = 0usize;
            let mut buf = vec![0u8; 32 * 1024];
            loop {
                let n = s_recv1.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                got += n;
            }
            got
        });

        tokio::time::sleep(Duration::from_millis(30)).await;
        let recv2_task = tokio::spawn(async move {
            let mut got = 0usize;
            let mut buf = vec![0u8; 32 * 1024];
            while let Ok(n) = c_recv2.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                got += n;
            }
            got
        });

        let got1 = tokio::time::timeout(Duration::from_secs(5), recv1_task)
            .await
            .expect("4.5 MiB stream deadlocked at 4 MiB")
            .unwrap();
        assert_eq!(got1, total_bytes);
        tokio::time::timeout(Duration::from_secs(5), send1_task)
            .await
            .unwrap()
            .unwrap();
        let got2 = tokio::time::timeout(Duration::from_secs(5), recv2_task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got2, 400 * 4096);
        let _ = flood_task.await;
        client.close();
        server.close();
    }
}
