//! Lightweight L3/L4 user-space IPv4/IPv6 packet forwarder bridging `PacketIo` <-> `SessionPool`.
//!
//! Handles:
//! - ICMPv4 / ICMPv6 Echo Request -> immediate Echo Reply (ping works inside TUN)
//! - UDPv4 / UDPv6 datagrams (DNS port 53 via `STREAM_DNS`; general UDP via pooled cone-NAT `STREAM_UDP`)
//! - TCPv4 / TCPv6 streams -> terminated locally via `smoltcp` and relayed over Saturn `STREAM_TCP`
//!   with full half-close & non-aborting backpressure.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use saturn_core::stream::{
    TargetAddr, UdpPacket, MAX_UDP_PACKET, STREAM_DNS, STREAM_TCP, STREAM_UDP,
};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{
    Checksum, ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken,
};
use smoltcp::socket::tcp::{self, Socket as TcpSocket, SocketBuffer as TcpSocketBuffer};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpProtocol, Ipv4Packet, Ipv4Repr, Ipv6Address,
    Ipv6Packet, Ipv6Repr, TcpPacket, UdpPacket as SmolUdpPacket,
};
use tokio::sync::mpsc;

use crate::events;
use crate::tun::PacketIo;
use crate::tunnel::SessionPool;

const TCP_BUF_SIZE: usize = 64 * 1024;
const MAX_TCP_FLOWS: usize = 512;
const MAX_UDP_FLOWS: usize = 512;
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

struct TunDevice {
    rx_queue: VecDeque<Vec<u8>>,
    tx_out: Vec<Vec<u8>>,
    mtu: usize,
}

struct TunRxToken(Vec<u8>);
struct TunTxToken<'a>(&'a mut Vec<Vec<u8>>);

impl RxToken for TunRxToken {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        f(&mut self.0)
    }
}

impl<'a> TxToken for TunTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push(buf);
        res
    }
}

impl Device for TunDevice {
    type RxToken<'a>
        = TunRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = TunTxToken<'a>
    where
        Self: 'a;

    fn receive(&mut self, _ts: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((TunRxToken(pkt), TunTxToken(&mut self.tx_out)))
    }

    fn transmit(&mut self, _ts: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(TunTxToken(&mut self.tx_out))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps.checksum.ipv4 = Checksum::Both;
        caps.checksum.tcp = Checksum::Both;
        caps.checksum.udp = Checksum::Both;
        caps
    }
}

#[derive(Hash, Eq, PartialEq, Clone, Copy)]
struct FlowKey {
    src: SocketAddr,
    dst: SocketAddr,
}

struct TcpFlowBridge {
    handle: SocketHandle,
    to_remote: mpsc::Sender<Vec<u8>>,
    from_remote: mpsc::Receiver<Vec<u8>>,
    remote_eof: bool,
    local_closed: bool,
    pending_write: Vec<u8>,
}

struct UdpFlowEntry {
    tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    last_active: Instant,
}

/// Run the user-space TUN packet pump until `stop` is set or `io.recv_packet()` returns `None`.
pub async fn run_tun_stack(
    io: Arc<dyn PacketIo>,
    pool: Arc<SessionPool>,
    mtu: u16,
    stop: Arc<AtomicBool>,
) -> io::Result<()> {
    let mtu = mtu.clamp(576, 1500) as usize;
    let mut device = TunDevice {
        rx_queue: VecDeque::new(),
        tx_out: Vec::new(),
        mtu,
    };
    let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
    iface_cfg.random_seed = 0x5A70_9001;
    let mut iface = Interface::new(iface_cfg, &mut device, SmolInstant::now());
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::v4(0, 0, 0, 1), 0));
        let _ = addrs.push(IpCidr::new(IpAddress::v6(0, 0, 0, 0, 0, 0, 0, 1), 0));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(smoltcp::wire::Ipv4Address::new(0, 0, 0, 1));
    let _ = iface
        .routes_mut()
        .add_default_ipv6_route(Ipv6Address::new(0, 0, 0, 0, 0, 0, 0, 1));
    let mut sockets = SocketSet::new(vec![]);
    let mut flows: HashMap<FlowKey, TcpFlowBridge> = HashMap::new();
    let mut udp_flows: HashMap<SocketAddr, UdpFlowEntry> = HashMap::new();

    // Dedicated blocking reader thread feeds raw IP packets into an async channel.
    let (in_tx, mut in_rx) = mpsc::channel::<Vec<u8>>(512);
    let io_reader = io.clone();
    let stop_reader = stop.clone();
    let reader_handle = std::thread::spawn(move || {
        while !stop_reader.load(Ordering::Relaxed) {
            match io_reader.recv_packet() {
                Ok(Some(pkt)) if pkt.is_empty() => continue,
                Ok(Some(pkt)) => {
                    if in_tx.blocking_send(pkt).is_err() {
                        break;
                    }
                }
                Ok(None) | Err(_) => break,
            }
        }
    });

    // Dedicated UDP/DNS reply channel injected back into `io`.
    let (udp_out_tx, mut udp_out_rx) = mpsc::channel::<Vec<u8>>(256);
    let tcp_notify = Arc::new(tokio::sync::Notify::new());
    let mut last_stats = Instant::now();
    let mut next_wait = Duration::from_secs(1);

    events::emit_state("connected", pool.current_transport().await, Some("tun"));

    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }

        tokio::select! {
            maybe_raw = in_rx.recv() => {
                let Some(raw) = maybe_raw else {
                    break;
                };
                if raw.is_empty() {
                    continue;
                }
                match raw[0] >> 4 {
                    4 if raw.len() >= 20 => {
                        let Ok(ip_pkt) = Ipv4Packet::new_checked(&raw) else { continue; };
                        let src_ip = IpAddr::V4(Ipv4Addr::from(ip_pkt.src_addr().0));
                        let dst_ip = IpAddr::V4(Ipv4Addr::from(ip_pkt.dst_addr().0));
                        let proto = ip_pkt.next_header();
                        match proto {
                            IpProtocol::Icmp => {
                                if let Some(reply) = build_icmp_echo_reply(&raw) {
                                    let _ = io.send_packet(&reply);
                                }
                            }
                            IpProtocol::Udp => {
                                if let Ok(udp_pkt) = SmolUdpPacket::new_checked(ip_pkt.payload()) {
                                    let src = SocketAddr::new(src_ip, udp_pkt.src_port());
                                    let dst = SocketAddr::new(dst_ip, udp_pkt.dst_port());
                                    let payload = udp_pkt.payload().to_vec();
                                    dispatch_udp_datagram(
                                        &pool,
                                        &mut udp_flows,
                                        src,
                                        dst,
                                        payload,
                                        &udp_out_tx,
                                    );
                                }
                            }
                            IpProtocol::Tcp => {
                                if let Ok(tcp_pkt) = TcpPacket::new_checked(ip_pkt.payload()) {
                                    let key = FlowKey {
                                        src: SocketAddr::new(src_ip, tcp_pkt.src_port()),
                                        dst: SocketAddr::new(dst_ip, tcp_pkt.dst_port()),
                                    };
                                    let accepted = handle_tcp_packet(
                                        key,
                                        tcp_pkt.syn() && !tcp_pkt.ack(),
                                        &mut flows,
                                        &mut sockets,
                                        &pool,
                                        &tcp_notify,
                                    );
                                    if accepted || flows.contains_key(&key) {
                                        device.rx_queue.push_back(raw);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    6 if raw.len() >= 40 => {
                        let Ok(ip6_pkt) = Ipv6Packet::new_checked(&raw) else { continue; };
                        let src_ip = IpAddr::V6(Ipv6Addr::from(ip6_pkt.src_addr().0));
                        let dst_ip = IpAddr::V6(Ipv6Addr::from(ip6_pkt.dst_addr().0));
                        let proto = ip6_pkt.next_header();
                        match proto {
                            IpProtocol::Icmpv6 => {
                                if let Some(reply) = build_icmpv6_echo_reply(&raw) {
                                    let _ = io.send_packet(&reply);
                                }
                            }
                            IpProtocol::Udp => {
                                if let Ok(udp_pkt) = SmolUdpPacket::new_checked(ip6_pkt.payload()) {
                                    let src = SocketAddr::new(src_ip, udp_pkt.src_port());
                                    let dst = SocketAddr::new(dst_ip, udp_pkt.dst_port());
                                    let payload = udp_pkt.payload().to_vec();
                                    dispatch_udp_datagram(
                                        &pool,
                                        &mut udp_flows,
                                        src,
                                        dst,
                                        payload,
                                        &udp_out_tx,
                                    );
                                }
                            }
                            IpProtocol::Tcp => {
                                if let Ok(tcp_pkt) = TcpPacket::new_checked(ip6_pkt.payload()) {
                                    let key = FlowKey {
                                        src: SocketAddr::new(src_ip, tcp_pkt.src_port()),
                                        dst: SocketAddr::new(dst_ip, tcp_pkt.dst_port()),
                                    };
                                    let accepted = handle_tcp_packet(
                                        key,
                                        tcp_pkt.syn() && !tcp_pkt.ack(),
                                        &mut flows,
                                        &mut sockets,
                                        &pool,
                                        &tcp_notify,
                                    );
                                    if accepted || flows.contains_key(&key) {
                                        device.rx_queue.push_back(raw);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    _ => {}
                }
            }
            Some(udp_reply) = udp_out_rx.recv() => {
                let _ = io.send_packet(&udp_reply);
            }
            _ = tcp_notify.notified() => {}
            _ = tokio::time::sleep(next_wait) => {}
        }

        let now = SmolInstant::now();
        let _ = iface.poll(now, &mut device, &mut sockets);

        // Flush smoltcp outgoing IP packets back into TUN.
        for out_pkt in device.tx_out.drain(..) {
            let _ = io.send_packet(&out_pkt);
        }

        // Pump bytes between smoltcp sockets and Saturn stream tasks.
        let mut closed_keys = Vec::new();
        for (key, bridge) in flows.iter_mut() {
            let sock = sockets.get_mut::<TcpSocket>(bridge.handle);

            // Gate local RX on remote channel capacity so TCP flow control handles backpressure
            // cleanly instead of dropping/aborting active uploads.
            if sock.can_recv() && bridge.to_remote.capacity() > 0 {
                let mut tmp = vec![0u8; 16 * 1024];
                if let Ok(n) = sock.recv_slice(&mut tmp) {
                    if n > 0 {
                        pool.bytes_up.fetch_add(n as u64, Ordering::Relaxed);
                        tmp.truncate(n);
                        if let Err(mpsc::error::TrySendError::Closed(_)) =
                            bridge.to_remote.try_send(tmp)
                        {
                            sock.abort();
                        }
                    }
                }
            }

            // Pull data from Saturn remote stream -> local app (smoltcp)
            if bridge.pending_write.is_empty() && !bridge.remote_eof {
                match bridge.from_remote.try_recv() {
                    Ok(chunk) if chunk.is_empty() => bridge.remote_eof = true,
                    Ok(chunk) => bridge.pending_write = chunk,
                    Err(mpsc::error::TryRecvError::Disconnected) => bridge.remote_eof = true,
                    Err(mpsc::error::TryRecvError::Empty) => {}
                }
            }
            if !bridge.pending_write.is_empty() && sock.can_send() {
                if let Ok(n) = sock.send_slice(&bridge.pending_write) {
                    pool.bytes_down.fetch_add(n as u64, Ordering::Relaxed);
                    if n >= bridge.pending_write.len() {
                        bridge.pending_write.clear();
                    } else {
                        bridge.pending_write.drain(..n);
                    }
                }
            }
            if bridge.remote_eof && bridge.pending_write.is_empty() && !bridge.local_closed {
                sock.close();
                bridge.local_closed = true;
            }
            if sock.state() == tcp::State::Closed && !sock.may_recv() && !sock.may_send() {
                closed_keys.push(*key);
            }
        }
        for k in closed_keys {
            if let Some(b) = flows.remove(&k) {
                sockets.remove(b.handle);
            }
        }

        next_wait = match iface.poll_delay(now, &sockets) {
            Some(d) => Duration::from_micros(d.total_micros()).min(Duration::from_secs(1)),
            None => Duration::from_secs(1),
        };

        if last_stats.elapsed() >= Duration::from_secs(1) {
            last_stats = Instant::now();
            udp_flows
                .retain(|_, e| !e.tx.is_closed() && e.last_active.elapsed() < UDP_IDLE_TIMEOUT);
            let tr = pool.current_transport().await;
            let rtt = pool.rtt_ms.load(Ordering::Relaxed);
            events::emit_stats(
                pool.bytes_up.load(Ordering::Relaxed),
                pool.bytes_down.load(Ordering::Relaxed),
                (flows.len() + udp_flows.len()) as u32,
                if rtt > 0 { Some(rtt) } else { None },
                tr,
            );
        }
    }

    io.shutdown();
    drop(in_rx);
    let _ = tokio::task::spawn_blocking(move || {
        let _ = reader_handle.join();
    })
    .await;
    Ok(())
}

fn handle_tcp_packet(
    key: FlowKey,
    is_syn: bool,
    flows: &mut HashMap<FlowKey, TcpFlowBridge>,
    sockets: &mut SocketSet<'_>,
    pool: &Arc<SessionPool>,
    tcp_notify: &Arc<tokio::sync::Notify>,
) -> bool {
    if !is_syn || flows.contains_key(&key) {
        return flows.contains_key(&key);
    }
    if flows.len() >= MAX_TCP_FLOWS {
        return false;
    }
    let rx_buf = TcpSocketBuffer::new(vec![0u8; TCP_BUF_SIZE]);
    let tx_buf = TcpSocketBuffer::new(vec![0u8; TCP_BUF_SIZE]);
    let mut sock = TcpSocket::new(rx_buf, tx_buf);
    let dst_ep = match key.dst {
        SocketAddr::V4(v4) => {
            let o = v4.ip().octets();
            IpEndpoint::new(IpAddress::v4(o[0], o[1], o[2], o[3]), v4.port())
        }
        SocketAddr::V6(v6) => {
            IpEndpoint::new(IpAddress::Ipv6(Ipv6Address(v6.ip().octets())), v6.port())
        }
    };
    if sock.listen(dst_ep).is_err() {
        return false;
    }
    let handle = sockets.add(sock);
    let (to_rem_tx, to_rem_rx) = mpsc::channel::<Vec<u8>>(64);
    let (from_rem_tx, from_rem_rx) = mpsc::channel::<Vec<u8>>(64);
    flows.insert(
        key,
        TcpFlowBridge {
            handle,
            to_remote: to_rem_tx,
            from_remote: from_rem_rx,
            remote_eof: false,
            local_closed: false,
            pending_write: Vec::new(),
        },
    );
    let pool_c = pool.clone();
    let notify_c = tcp_notify.clone();
    let dst_addr = match key.dst {
        SocketAddr::V4(v4) => TargetAddr::Ipv4(v4.ip().octets(), v4.port()),
        SocketAddr::V6(v6) => TargetAddr::Ipv6(v6.ip().octets(), v6.port()),
    };
    tokio::spawn(async move {
        bridge_tcp_to_saturn(pool_c, dst_addr, to_rem_rx, from_rem_tx, notify_c).await;
    });
    true
}

fn dispatch_udp_datagram(
    pool: &Arc<SessionPool>,
    udp_flows: &mut HashMap<SocketAddr, UdpFlowEntry>,
    src: SocketAddr,
    dst: SocketAddr,
    payload: Vec<u8>,
    udp_out_tx: &mpsc::Sender<Vec<u8>>,
) {
    if dst.port() == 53 {
        let pool_c = pool.clone();
        let out_tx = udp_out_tx.clone();
        tokio::spawn(async move {
            let _ = forward_dns_packet(pool_c, src, dst, payload, out_tx).await;
        });
        return;
    }

    if let Some(entry) = udp_flows.get_mut(&src) {
        if !entry.tx.is_closed() {
            entry.last_active = Instant::now();
            let _ = entry.tx.try_send((dst, payload));
            return;
        }
        udp_flows.remove(&src);
    }

    if udp_flows.len() >= MAX_UDP_FLOWS {
        udp_flows.retain(|_, e| !e.tx.is_closed() && e.last_active.elapsed() < UDP_IDLE_TIMEOUT);
        if udp_flows.len() >= MAX_UDP_FLOWS {
            if let Some(oldest_key) = udp_flows
                .iter()
                .min_by_key(|(_, e)| e.last_active)
                .map(|(k, _)| *k)
            {
                udp_flows.remove(&oldest_key);
            }
        }
    }

    let (tx, rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(64);
    let _ = tx.try_send((dst, payload));
    udp_flows.insert(
        src,
        UdpFlowEntry {
            tx,
            last_active: Instant::now(),
        },
    );
    let pool_c = pool.clone();
    let out_tx = udp_out_tx.clone();
    tokio::spawn(async move {
        let _ = bridge_udp_to_saturn(pool_c, src, rx, out_tx).await;
    });
}

async fn bridge_tcp_to_saturn(
    pool: Arc<SessionPool>,
    target: TargetAddr,
    mut to_remote: mpsc::Receiver<Vec<u8>>,
    from_remote: mpsc::Sender<Vec<u8>>,
    tcp_notify: Arc<tokio::sync::Notify>,
) {
    let Ok((mut tsend, mut trecv)) = pool.open_bi().await else {
        let _ = from_remote.send(Vec::new()).await;
        tcp_notify.notify_one();
        return;
    };
    let mut hdr = vec![STREAM_TCP];
    if target.encode(&mut hdr).is_err() || tsend.write_all(&hdr).await.is_err() {
        let _ = from_remote.send(Vec::new()).await;
        tcp_notify.notify_one();
        return;
    }
    let Ok(Ok(0)) = tokio::time::timeout(Duration::from_secs(10), trecv.read_u8()).await else {
        let _ = from_remote.send(Vec::new()).await;
        tcp_notify.notify_one();
        return;
    };
    pool.active_streams.fetch_add(1, Ordering::Relaxed);
    let up_notify = tcp_notify.clone();
    let up = async {
        while let Some(chunk) = to_remote.recv().await {
            up_notify.notify_one();
            if tsend.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = tsend.finish().await;
    };
    let down = async {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match trecv.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if from_remote.send(buf[..n].to_vec()).await.is_err() {
                        break;
                    }
                    tcp_notify.notify_one();
                }
            }
        }
        let _ = from_remote.send(Vec::new()).await;
        tcp_notify.notify_one();
    };
    tokio::join!(up, down);
    pool.active_streams.fetch_sub(1, Ordering::Relaxed);
}

async fn forward_dns_packet(
    pool: Arc<SessionPool>,
    src: SocketAddr,
    dst: SocketAddr,
    payload: Vec<u8>,
    out_tx: mpsc::Sender<Vec<u8>>,
) -> io::Result<()> {
    let (mut tsend, mut trecv) = pool.open_bi().await?;
    tsend.write_u8(STREAM_DNS).await?;
    tsend.write_u16(payload.len() as u16).await?;
    tsend.write_all(&payload).await?;
    let _ = tsend.finish().await;
    pool.bytes_up
        .fetch_add(payload.len() as u64, Ordering::Relaxed);
    let rlen = tokio::time::timeout(Duration::from_secs(4), trecv.read_u16())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "dns timeout"))??
        as usize;
    if rlen > 0 && rlen <= 4096 {
        let mut reply = vec![0u8; rlen];
        trecv.read_exact(&mut reply).await?;
        pool.bytes_down.fetch_add(rlen as u64, Ordering::Relaxed);
        if let Some(pkt) = build_udp_ip_packet(dst, src, &reply) {
            let _ = out_tx.send(pkt).await;
        }
    }
    Ok(())
}

async fn bridge_udp_to_saturn(
    pool: Arc<SessionPool>,
    src: SocketAddr,
    mut rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    out_tx: mpsc::Sender<Vec<u8>>,
) -> io::Result<()> {
    let (mut tsend, mut trecv) = pool.open_bi().await?;
    tsend.write_u8(STREAM_UDP).await?;
    if tokio::time::timeout(Duration::from_secs(10), trecv.read_u8())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "udp status timeout"))??
        != 0
    {
        return Ok(());
    }
    pool.active_streams.fetch_add(1, Ordering::Relaxed);

    let mut len_buf = [0u8; 2];
    loop {
        tokio::select! {
            res = tokio::time::timeout(UDP_IDLE_TIMEOUT, rx.recv()) => {
                let Ok(Some((dst, payload))) = res else { break; };
                let addr = match dst {
                    SocketAddr::V4(v4) => TargetAddr::Ipv4(v4.ip().octets(), v4.port()),
                    SocketAddr::V6(v6) => TargetAddr::Ipv6(v6.ip().octets(), v6.port()),
                };
                let pkt = UdpPacket {
                    session_id: 1,
                    addr,
                    payload,
                };
                let mut wire = Vec::new();
                if pkt.encode(&mut wire).is_err() || wire.len() > u16::MAX as usize {
                    continue;
                }
                pool.bytes_up
                    .fetch_add(pkt.payload.len() as u64, Ordering::Relaxed);
                if tsend.write_u16(wire.len() as u16).await.is_err()
                    || tsend.write_all(&wire).await.is_err()
                {
                    break;
                }
            }
            res = trecv.read_exact(&mut len_buf) => {
                if res.is_err() {
                    break;
                }
                let rlen = u16::from_be_bytes(len_buf) as usize;
                if rlen == 0 || rlen > MAX_UDP_PACKET + 512 {
                    break;
                }
                let mut rwire = vec![0u8; rlen];
                if trecv.read_exact(&mut rwire).await.is_err() {
                    break;
                }
                if let Ok(rpkt) = UdpPacket::decode(&rwire) {
                    pool.bytes_down
                        .fetch_add(rpkt.payload.len() as u64, Ordering::Relaxed);
                    let remote_src = match (rpkt.addr, src) {
                        (TargetAddr::Ipv4(ip, port), SocketAddr::V4(_)) => {
                            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port))
                        }
                        (TargetAddr::Ipv6(ip, port), SocketAddr::V6(_)) => {
                            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), port))
                        }
                        _ => None,
                    };
                    if let Some(rsrc) = remote_src {
                        if let Some(ip_pkt) = build_udp_ip_packet(rsrc, src, &rpkt.payload) {
                            let _ = out_tx.send(ip_pkt).await;
                        }
                    }
                }
            }
        }
    }
    let _ = tsend.finish().await;
    pool.active_streams.fetch_sub(1, Ordering::Relaxed);
    Ok(())
}

fn build_icmp_echo_reply(req: &[u8]) -> Option<Vec<u8>> {
    if req.len() < 28 {
        return None;
    }
    let ihl = ((req[0] & 0x0F) as usize) * 4;
    if ihl < 20 || req.len() < ihl + 8 || req[ihl] != 8 {
        return None;
    }
    let mut reply = req.to_vec();
    for i in 0..4 {
        reply.swap(12 + i, 16 + i);
    }
    reply[ihl] = 0;
    reply[ihl + 2] = 0;
    reply[ihl + 3] = 0;
    let csum = inet_checksum(&reply[ihl..]);
    reply[ihl + 2..ihl + 4].copy_from_slice(&csum.to_be_bytes());
    reply[10] = 0;
    reply[11] = 0;
    let ip_csum = inet_checksum(&reply[..ihl]);
    reply[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    Some(reply)
}

fn build_icmpv6_echo_reply(req: &[u8]) -> Option<Vec<u8>> {
    if req.len() < 48 || (req[0] >> 4) != 6 || req[6] != 58 || req[40] != 128 {
        return None;
    }
    let mut reply = req.to_vec();
    for i in 0..16 {
        reply.swap(8 + i, 24 + i);
    }
    reply[40] = 129; // Echo Reply
    reply[42] = 0;
    reply[43] = 0;
    let icmp_len = (reply.len() - 40) as u32;
    let mut pseudo = Vec::with_capacity(40 + reply.len() - 40);
    pseudo.extend_from_slice(&reply[8..24]);
    pseudo.extend_from_slice(&reply[24..40]);
    pseudo.extend_from_slice(&icmp_len.to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, 58]);
    pseudo.extend_from_slice(&reply[40..]);
    let csum = inet_checksum(&pseudo);
    reply[42..44].copy_from_slice(&csum.to_be_bytes());
    Some(reply)
}

fn build_udp_ip_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
    match (src, dst) {
        (SocketAddr::V4(s4), SocketAddr::V4(d4)) => {
            build_udp_ipv4_packet(*s4.ip(), s4.port(), *d4.ip(), d4.port(), payload)
        }
        (SocketAddr::V6(s6), SocketAddr::V6(d6)) => {
            build_udp_ipv6_packet(*s6.ip(), s6.port(), *d6.ip(), d6.port(), payload)
        }
        _ => None,
    }
}

pub fn build_udp_ipv4_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let udp_len = 8 + payload.len();
    let total_len = 20 + udp_len;
    if total_len > u16::MAX as usize {
        return None;
    }
    let mut buf = vec![0u8; total_len];
    let repr = Ipv4Repr {
        src_addr: smoltcp::wire::Ipv4Address(src_ip.octets()),
        dst_addr: smoltcp::wire::Ipv4Address(dst_ip.octets()),
        next_header: IpProtocol::Udp,
        payload_len: udp_len,
        hop_limit: 64,
    };
    let mut ip_pkt = Ipv4Packet::new_unchecked(&mut buf);
    repr.emit(&mut ip_pkt, &ChecksumCapabilities::default());
    let mut udp_pkt = SmolUdpPacket::new_unchecked(ip_pkt.payload_mut());
    udp_pkt.set_src_port(src_port);
    udp_pkt.set_dst_port(dst_port);
    udp_pkt.set_len(udp_len as u16);
    udp_pkt.payload_mut().copy_from_slice(payload);
    udp_pkt.fill_checksum(
        &IpAddress::Ipv4(repr.src_addr),
        &IpAddress::Ipv4(repr.dst_addr),
    );
    Some(buf)
}

pub fn build_udp_ipv6_packet(
    src_ip: Ipv6Addr,
    src_port: u16,
    dst_ip: Ipv6Addr,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let udp_len = 8 + payload.len();
    let total_len = 40 + udp_len;
    if total_len > u16::MAX as usize {
        return None;
    }
    let mut buf = vec![0u8; total_len];
    let repr = Ipv6Repr {
        src_addr: Ipv6Address(src_ip.octets()),
        dst_addr: Ipv6Address(dst_ip.octets()),
        next_header: IpProtocol::Udp,
        payload_len: udp_len,
        hop_limit: 64,
    };
    let mut ip_pkt = Ipv6Packet::new_unchecked(&mut buf);
    repr.emit(&mut ip_pkt);
    let mut udp_pkt = SmolUdpPacket::new_unchecked(ip_pkt.payload_mut());
    udp_pkt.set_src_port(src_port);
    udp_pkt.set_dst_port(dst_port);
    udp_pkt.set_len(udp_len as u16);
    udp_pkt.payload_mut().copy_from_slice(payload);
    udp_pkt.fill_checksum(
        &IpAddress::Ipv6(repr.src_addr),
        &IpAddress::Ipv6(repr.dst_addr),
    );
    Some(buf)
}

fn inet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let chunks = data.chunks_exact(2);
    let rem = chunks.remainder();
    for c in chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let Some(&b) = rem.first() {
        sum += (b as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ServerConfig;
    use crate::server::start_saturn_server;
    use crate::tls::{ServerCertMode, TlsIdentity};
    use crate::tun::CallbackPacketIo;
    use crate::tunnel::SessionPoolConfig;
    use saturn_core::auth::{generate_signing_key, verifying_key_bytes};
    use saturn_core::session::DevicePolicy;
    use saturn_core::uri::TransportMode;
    use tokio::net::UdpSocket;

    fn build_icmp_v4_echo_req(src: Ipv4Addr, dst: Ipv4Addr, id: u16, seq: u16) -> Vec<u8> {
        let mut pkt = vec![0u8; 28];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 1; // ICMP
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        let ip_sum = inet_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());
        pkt[20] = 8; // Echo Request
        pkt[24..26].copy_from_slice(&id.to_be_bytes());
        pkt[26..28].copy_from_slice(&seq.to_be_bytes());
        let icmp_sum = inet_checksum(&pkt[20..]);
        pkt[22..24].copy_from_slice(&icmp_sum.to_be_bytes());
        pkt
    }

    fn build_icmp_v6_echo_req(src: Ipv6Addr, dst: Ipv6Addr, id: u16, seq: u16) -> Vec<u8> {
        let mut pkt = vec![0u8; 48];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&8u16.to_be_bytes());
        pkt[6] = 58; // ICMPv6
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt[40] = 128; // Echo Request
        pkt[44..46].copy_from_slice(&id.to_be_bytes());
        pkt[46..48].copy_from_slice(&seq.to_be_bytes());
        let mut pseudo = Vec::with_capacity(48);
        pseudo.extend_from_slice(&pkt[8..24]);
        pseudo.extend_from_slice(&pkt[24..40]);
        pseudo.extend_from_slice(&8u32.to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 58]);
        pseudo.extend_from_slice(&pkt[40..]);
        let csum = inet_checksum(&pseudo);
        pkt[42..44].copy_from_slice(&csum.to_be_bytes());
        pkt
    }

    #[test]
    fn icmp_v4_and_v6_echo_replies_are_valid() {
        let req4 = build_icmp_v4_echo_req(
            Ipv4Addr::new(172, 20, 2, 13),
            Ipv4Addr::new(1, 1, 1, 1),
            10,
            1,
        );
        let rep4 = build_icmp_echo_reply(&req4).unwrap();
        assert_eq!(rep4[20], 0);
        assert_eq!(&rep4[12..16], &[1, 1, 1, 1]);
        assert_eq!(&rep4[16..20], &[172, 20, 2, 13]);
        assert_eq!(inet_checksum(&rep4[..20]), 0);
        assert_eq!(inet_checksum(&rep4[20..]), 0);

        let src6: Ipv6Addr = "fdfd:29::2".parse().unwrap();
        let dst6: Ipv6Addr = "2001:4860:4860::8888".parse().unwrap();
        let req6 = build_icmp_v6_echo_req(src6, dst6, 11, 2);
        let rep6 = build_icmpv6_echo_reply(&req6).unwrap();
        assert_eq!(rep6[40], 129);
        assert_eq!(&rep6[8..24], &dst6.octets());
        assert_eq!(&rep6[24..40], &src6.octets());
    }

    #[tokio::test]
    async fn tun_stack_pools_multi_packet_udp_sessions() {
        let udp_target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target_addr = udp_target.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = udp_target.recv_from(&mut buf).await {
                let mut reply = b"echo:".to_vec();
                reply.extend_from_slice(&buf[..n]);
                let _ = udp_target.send_to(&reply, from).await;
            }
        });

        let server_key = generate_signing_key();
        let device_key = generate_signing_key();
        let identity = TlsIdentity::from_signing_key(&server_key, "localhost").unwrap();
        let pin = identity.leaf_sha256;

        let mut cfg = ServerConfig {
            listen_udp: "127.0.0.1:0".into(),
            stealth: true,
            ..Default::default()
        };
        cfg.egress.allow_private = true;
        let srv = start_saturn_server(
            cfg,
            identity,
            server_key,
            vec![(
                verifying_key_bytes(&device_key),
                DevicePolicy {
                    name: "tun-test".into(),
                    enabled: true,
                    ..Default::default()
                },
            )],
            None,
        )
        .await
        .unwrap();

        let pool = SessionPool::new(SessionPoolConfig {
            addresses: vec![srv.quic_addr.to_string()],
            sni: "localhost".into(),
            cert_mode: ServerCertMode::PinnedSha256(pin),
            device_key,
            enroll_grant: None,
            transport: TransportMode::Quic,
            stealth: true,
            padding: false,
            keepalive: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(30),
            protect_socket: None,
        });

        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let cb_io = CallbackPacketIo::new(Arc::new(move |pkt| {
            let _ = out_tx.send(pkt.to_vec());
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let stack_task = tokio::spawn(run_tun_stack(
            cb_io.clone(),
            pool.clone(),
            1350,
            stop.clone(),
        ));

        let src_ip = Ipv4Addr::new(172, 20, 2, 13);
        let dst_ip = match target_addr.ip() {
            IpAddr::V4(v4) => v4,
            _ => unreachable!(),
        };
        for payload in [b"pkt1".as_slice(), b"pkt2".as_slice()] {
            let raw =
                build_udp_ipv4_packet(src_ip, 50000, dst_ip, target_addr.port(), payload).unwrap();
            assert!(cb_io.push_inbound(raw));
        }

        let mut received = Vec::new();
        for _ in 0..2 {
            let pkt = tokio::time::timeout(Duration::from_secs(5), out_rx.recv())
                .await
                .unwrap()
                .unwrap();
            let ip_pkt = Ipv4Packet::new_checked(&pkt).unwrap();
            let udp_pkt = SmolUdpPacket::new_checked(ip_pkt.payload()).unwrap();
            received.push(udp_pkt.payload().to_vec());
        }
        assert!(received.contains(&b"echo:pkt1".to_vec()));
        assert!(received.contains(&b"echo:pkt2".to_vec()));

        stop.store(true, Ordering::Relaxed);
        cb_io.shutdown();
        let _ = tokio::time::timeout(Duration::from_secs(2), stack_task).await;
        pool.close().await;
        srv.shutdown().await;
        echo_task.abort();
    }

    #[allow(clippy::too_many_arguments)]
    fn build_tcp_ipv4_packet(
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        seq: u32,
        ack: Option<u32>,
        control: smoltcp::wire::TcpControl,
        payload: &[u8],
    ) -> Vec<u8> {
        let tcp_repr = smoltcp::wire::TcpRepr {
            src_port,
            dst_port,
            control,
            seq_number: smoltcp::wire::TcpSeqNumber(seq as i32),
            ack_number: ack.map(|a| smoltcp::wire::TcpSeqNumber(a as i32)),
            window_len: 65535,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            payload,
        };
        let ip_repr = Ipv4Repr {
            src_addr: smoltcp::wire::Ipv4Address(src_ip.octets()),
            dst_addr: smoltcp::wire::Ipv4Address(dst_ip.octets()),
            next_header: IpProtocol::Tcp,
            payload_len: tcp_repr.buffer_len(),
            hop_limit: 64,
        };
        let mut buf = vec![0u8; ip_repr.buffer_len() + tcp_repr.buffer_len()];
        let mut ip_pkt = Ipv4Packet::new_unchecked(&mut buf);
        ip_repr.emit(&mut ip_pkt, &ChecksumCapabilities::default());
        let mut tcp_pkt = TcpPacket::new_unchecked(ip_pkt.payload_mut());
        tcp_repr.emit(
            &mut tcp_pkt,
            &IpAddress::Ipv4(ip_repr.src_addr),
            &IpAddress::Ipv4(ip_repr.dst_addr),
            &ChecksumCapabilities::default(),
        );
        buf
    }

    #[tokio::test]
    async fn tun_stack_wakes_immediately_when_tcp_remote_delivers_data() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = tcp_listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            if let Ok((mut s, _)) = tcp_listener.accept().await {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf).await {
                    if n > 0 {
                        // Delay slightly so run_tun_stack parks with next_wait = 1s before reply arrives.
                        tokio::time::sleep(Duration::from_millis(80)).await;
                        let _ = s.write_all(b"delayed-pong").await;
                    }
                }
            }
        });

        let server_key = generate_signing_key();
        let device_key = generate_signing_key();
        let identity = TlsIdentity::from_signing_key(&server_key, "localhost").unwrap();
        let pin = identity.leaf_sha256;

        let mut cfg = ServerConfig {
            listen_udp: "127.0.0.1:0".into(),
            stealth: true,
            ..Default::default()
        };
        cfg.egress.allow_private = true;
        let srv = start_saturn_server(
            cfg,
            identity,
            server_key,
            vec![(
                verifying_key_bytes(&device_key),
                DevicePolicy {
                    name: "tun-tcp-wake".into(),
                    enabled: true,
                    ..Default::default()
                },
            )],
            None,
        )
        .await
        .unwrap();

        let pool = SessionPool::new(SessionPoolConfig {
            addresses: vec![srv.quic_addr.to_string()],
            sni: "localhost".into(),
            cert_mode: ServerCertMode::PinnedSha256(pin),
            device_key,
            enroll_grant: None,
            transport: TransportMode::Quic,
            stealth: true,
            padding: false,
            keepalive: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(30),
            protect_socket: None,
        });

        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let cb_io = CallbackPacketIo::new(Arc::new(move |pkt| {
            let _ = out_tx.send(pkt.to_vec());
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let stack_task = tokio::spawn(run_tun_stack(
            cb_io.clone(),
            pool.clone(),
            1350,
            stop.clone(),
        ));

        let src_ip = Ipv4Addr::new(172, 20, 2, 13);
        let dst_ip = match target_addr.ip() {
            IpAddr::V4(v4) => v4,
            _ => unreachable!(),
        };
        let src_port = 51000u16;
        let client_seq = 1000u32;

        // 1. Send SYN and wait for SYN-ACK from smoltcp.
        let syn = build_tcp_ipv4_packet(
            src_ip,
            src_port,
            dst_ip,
            target_addr.port(),
            client_seq,
            None,
            smoltcp::wire::TcpControl::Syn,
            &[],
        );
        assert!(cb_io.push_inbound(syn));

        let server_seq = loop {
            let pkt = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
                .await
                .unwrap()
                .unwrap();
            let ip_pkt = Ipv4Packet::new_checked(&pkt).unwrap();
            if ip_pkt.next_header() != IpProtocol::Tcp {
                continue;
            }
            let tcp_pkt = TcpPacket::new_checked(ip_pkt.payload()).unwrap();
            if tcp_pkt.syn() && tcp_pkt.ack() {
                break tcp_pkt.seq_number().0 as u32;
            }
        };

        // 2. Send ACK + payload; server delays 80ms, then replies. Must wake well under 1s!
        let psh = build_tcp_ipv4_packet(
            src_ip,
            src_port,
            dst_ip,
            target_addr.port(),
            client_seq + 1,
            Some(server_seq + 1),
            smoltcp::wire::TcpControl::Psh,
            b"ping",
        );
        assert!(cb_io.push_inbound(psh));

        let started = Instant::now();
        let got_reply = loop {
            let rem = Duration::from_millis(650).saturating_sub(started.elapsed());
            assert!(
                !rem.is_zero(),
                "timed out waiting for immediate TUN TCP wakeup"
            );
            let pkt = tokio::time::timeout(rem, out_rx.recv())
                .await
                .expect("TUN TCP stack stalled >650ms instead of waking immediately")
                .unwrap();
            let ip_pkt = Ipv4Packet::new_checked(&pkt).unwrap();
            if ip_pkt.next_header() != IpProtocol::Tcp {
                continue;
            }
            let tcp_pkt = TcpPacket::new_checked(ip_pkt.payload()).unwrap();
            if tcp_pkt.payload() == b"delayed-pong" {
                break true;
            }
        };
        assert!(got_reply);

        stop.store(true, Ordering::Relaxed);
        cb_io.shutdown();
        let _ = tokio::time::timeout(Duration::from_secs(2), stack_task).await;
        pool.close().await;
        srv.shutdown().await;
        echo_task.abort();
    }
}
