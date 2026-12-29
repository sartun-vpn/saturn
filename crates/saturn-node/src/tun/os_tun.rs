//! OS-specific TUN adapters: Windows Wintun (`wintun.dll`) and Unix raw `tun_fd`.

use std::io;
use std::sync::Arc;

use crate::tun::PacketIo;

/// Wrap a raw Unix file descriptor (Android `VpnService.establish().detachFd()`, Linux `/dev/net/tun`,
/// or macOS `utun`).
#[cfg(unix)]
pub struct TunFdPacketIo {
    fd: std::os::unix::io::RawFd,
    pipe_rd: std::os::unix::io::RawFd,
    pipe_wr: std::os::unix::io::RawFd,
    closed: std::sync::atomic::AtomicBool,
}

#[cfg(unix)]
impl TunFdPacketIo {
    /// Takes ownership of `fd` and closes it on drop.
    pub fn from_raw_fd(fd: std::os::unix::io::RawFd) -> Arc<Self> {
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags >= 0 {
                let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }
        let mut fds = [-1 as std::os::unix::io::RawFd; 2];
        let (pipe_rd, pipe_wr) = if unsafe { libc::pipe(fds.as_mut_ptr()) } == 0 {
            for &pfd in &fds {
                unsafe {
                    let fl = libc::fcntl(pfd, libc::F_GETFL);
                    if fl >= 0 {
                        let _ = libc::fcntl(pfd, libc::F_SETFL, fl | libc::O_NONBLOCK);
                    }
                    let fdfl = libc::fcntl(pfd, libc::F_GETFD);
                    if fdfl >= 0 {
                        let _ = libc::fcntl(pfd, libc::F_SETFD, fdfl | libc::FD_CLOEXEC);
                    }
                }
            }
            (fds[0], fds[1])
        } else {
            (-1, -1)
        };
        Arc::new(Self {
            fd,
            pipe_rd,
            pipe_wr,
            closed: std::sync::atomic::AtomicBool::new(false),
        })
    }
}

#[cfg(unix)]
impl PacketIo for TunFdPacketIo {
    fn recv_packet(&self) -> io::Result<Option<Vec<u8>>> {
        loop {
            if self.closed.load(std::sync::atomic::Ordering::Acquire) {
                return Ok(None);
            }
            let mut pfds = [
                libc::pollfd {
                    fd: self.fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: self.pipe_rd,
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            let nfds = if self.pipe_rd >= 0 { 2 } else { 1 };
            let timeout_ms = if self.pipe_rd >= 0 { -1 } else { 200 };
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), nfds, timeout_ms) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Ok(None);
            }
            if self.closed.load(std::sync::atomic::Ordering::Acquire) {
                return Ok(None);
            }
            if nfds == 2 && (pfds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0
            {
                return Ok(None);
            }
            if (pfds[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0
                && (pfds[0].revents & libc::POLLIN) == 0
            {
                return Ok(None);
            }
            if (pfds[0].revents & libc::POLLIN) == 0 {
                continue;
            }
            let mut buf = vec![0u8; 4096];
            let n =
                unsafe { libc::read(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.kind() == io::ErrorKind::Interrupted
                {
                    return Ok(Some(Vec::new()));
                }
                return Ok(None);
            }
            if n == 0 {
                return Ok(None);
            }
            buf.truncate(n as usize);
            return Ok(Some(buf));
        }
    }

    fn send_packet(&self, packet: &[u8]) -> io::Result<()> {
        if self.closed.load(std::sync::atomic::Ordering::Acquire) {
            return Ok(());
        }
        let n = unsafe {
            libc::write(
                self.fd,
                packet.as_ptr() as *const libc::c_void,
                packet.len(),
            )
        };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn shutdown(&self) {
        if !self.closed.swap(true, std::sync::atomic::Ordering::AcqRel) && self.pipe_wr >= 0 {
            let b = [1u8; 1];
            unsafe {
                let _ = libc::write(self.pipe_wr, b.as_ptr() as *const libc::c_void, 1);
            }
        }
    }
}

#[cfg(unix)]
impl Drop for TunFdPacketIo {
    fn drop(&mut self) {
        self.shutdown();
        unsafe {
            if self.fd >= 0 {
                libc::close(self.fd);
            }
            if self.pipe_rd >= 0 {
                libc::close(self.pipe_rd);
            }
            if self.pipe_wr >= 0 {
                libc::close(self.pipe_wr);
            }
        }
    }
}

/// Windows Wintun-backed `PacketIo`. Loads `wintun.dll` from the executable directory or PATH.
#[cfg(windows)]
pub struct WintunPacketIo {
    session: Arc<wintun::Session>,
    _adapter: Arc<wintun::Adapter>,
    closed: std::sync::atomic::AtomicBool,
    device_name: String,
    installed_v4_routes: std::sync::Mutex<Vec<(String, u32)>>,
    installed_v6_routes: std::sync::Mutex<Vec<(String, u32)>>,
}

#[cfg(windows)]
fn strip_dns_port(entry: &str) -> String {
    let t = entry.trim();
    if let Ok(sa) = t.parse::<std::net::SocketAddr>() {
        return sa.ip().to_string();
    }
    if let Some(stripped) = t.strip_prefix('[').and_then(|s| s.split(']').next()) {
        return stripped.to_string();
    }
    t.to_string()
}

#[cfg(windows)]
impl WintunPacketIo {
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        device_name: &str,
        ipv4: &str,
        ipv6: Option<&str>,
        mtu: u16,
        dns: &[String],
        included_routes: &[String],
        excluded_routes: &[String],
        server_ips: &[std::net::IpAddr],
    ) -> io::Result<Arc<Self>> {
        // Prefer wintun.dll next to the running binary.
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()));
        let dll_path = exe_dir
            .as_ref()
            .map(|d| d.join("wintun.dll"))
            .filter(|p| p.exists())
            .unwrap_or_else(|| std::path::PathBuf::from("wintun.dll"));

        let wintun_lib = unsafe { wintun::load_from_path(&dll_path) }.map_err(|e| {
            io::Error::new(io::ErrorKind::NotFound, format!("wintun load failed: {e}"))
        })?;

        let adapter = wintun::Adapter::create(&wintun_lib, device_name, "Saturn", None)
            .or_else(|_| wintun::Adapter::open(&wintun_lib, device_name))
            .map_err(|e| io::Error::other(format!("wintun adapter error: {e}")))?;

        let session = Arc::new(
            adapter
                .start_session(wintun::MAX_RING_CAPACITY)
                .map_err(|e| io::Error::other(format!("wintun session error: {e}")))?,
        );

        let ip_only = ipv4.split('/').next().unwrap_or("172.20.2.13");
        let _ = std::process::Command::new("netsh")
            .args([
                "interface",
                "ip",
                "set",
                "address",
                &format!("name={device_name}"),
                "static",
                ip_only,
                "255.255.255.255",
            ])
            .status();
        let _ = std::process::Command::new("netsh")
            .args([
                "interface",
                "ipv4",
                "set",
                "subinterface",
                device_name,
                &format!("mtu={mtu}"),
                "store=active",
            ])
            .status();
        if let Some(primary_dns) = dns.first() {
            let dns_ip = strip_dns_port(primary_dns);
            if !dns_ip.is_empty() {
                let _ = std::process::Command::new("netsh")
                    .args([
                        "interface",
                        "ip",
                        "set",
                        "dns",
                        &format!("name={device_name}"),
                        "static",
                        &dns_ip,
                        "primary",
                    ])
                    .status();
            }
        }

        // Compute split routes excluding VPN server IPs and user-configured exclusions.
        let mut parsed_inc: Vec<saturn_core::routing::Cidr> = included_routes
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect();
        if !parsed_inc
            .iter()
            .any(|c| matches!(c, saturn_core::routing::Cidr::V4 { .. }))
        {
            parsed_inc.push("0.0.0.0/0".parse().unwrap());
        }
        let mut parsed_exc: Vec<saturn_core::routing::Cidr> = excluded_routes
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect();
        for ip in server_ips {
            match ip {
                std::net::IpAddr::V4(v4) => {
                    if let Ok(c) = saturn_core::routing::Cidr::v4(u32::from(*v4), 32) {
                        parsed_exc.push(c);
                    }
                }
                std::net::IpAddr::V6(v6) => {
                    if let Ok(c) = saturn_core::routing::Cidr::v6(u128::from(*v6), 128) {
                        parsed_exc.push(c);
                    }
                }
            }
        }
        let routes = saturn_core::routing::exclude_cidrs(&parsed_inc, &parsed_exc);
        let mut v4_installed = Vec::new();
        let mut v6_installed = Vec::new();
        if let Ok(idx) = adapter.get_adapter_index() {
            for r in &routes {
                match r {
                    saturn_core::routing::Cidr::V4 { .. } => {
                        let cidr_str = r.to_string();
                        if std::process::Command::new("route")
                            .args([
                                "add",
                                &cidr_str,
                                "0.0.0.0",
                                "if",
                                &idx.to_string(),
                                "metric",
                                "5",
                            ])
                            .status()
                            .is_ok_and(|s| s.success())
                        {
                            v4_installed.push((cidr_str, idx));
                        }
                    }
                    saturn_core::routing::Cidr::V6 { .. } if ipv6.is_some() => {
                        let cidr_str = r.to_string();
                        if std::process::Command::new("netsh")
                            .args([
                                "interface",
                                "ipv6",
                                "add",
                                "route",
                                &cidr_str,
                                &format!("interface={idx}"),
                                "metric=5",
                                "store=active",
                            ])
                            .status()
                            .is_ok_and(|s| s.success())
                        {
                            v6_installed.push((cidr_str, idx));
                        }
                    }
                    _ => {}
                }
            }
        }

        if let Some(v6_cidr) = ipv6 {
            let v6_ip = v6_cidr.split('/').next().unwrap_or(v6_cidr).trim();
            if !v6_ip.is_empty() {
                let _ = std::process::Command::new("netsh")
                    .args([
                        "interface",
                        "ipv6",
                        "set",
                        "address",
                        &format!("interface={device_name}"),
                        &format!("address={v6_ip}"),
                    ])
                    .status();
            }
        }

        Ok(Arc::new(Self {
            session,
            _adapter: adapter,
            closed: std::sync::atomic::AtomicBool::new(false),
            device_name: device_name.to_string(),
            installed_v4_routes: std::sync::Mutex::new(v4_installed),
            installed_v6_routes: std::sync::Mutex::new(v6_installed),
        }))
    }
}

#[cfg(windows)]
impl PacketIo for WintunPacketIo {
    fn recv_packet(&self) -> io::Result<Option<Vec<u8>>> {
        if self.closed.load(std::sync::atomic::Ordering::Relaxed) {
            return Ok(None);
        }
        match self.session.receive_blocking() {
            Ok(pkt) => Ok(Some(pkt.bytes().to_vec())),
            Err(_) => {
                if self.closed.load(std::sync::atomic::Ordering::Relaxed) {
                    Ok(None)
                } else {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                    Ok(Some(Vec::new()))
                }
            }
        }
    }

    fn send_packet(&self, packet: &[u8]) -> io::Result<()> {
        if self.closed.load(std::sync::atomic::Ordering::Relaxed) {
            return Ok(());
        }
        let mut wp = self
            .session
            .allocate_send_packet(packet.len() as u16)
            .map_err(|e| io::Error::other(e.to_string()))?;
        wp.bytes_mut().copy_from_slice(packet);
        self.session.send_packet(wp);
        Ok(())
    }

    fn shutdown(&self) {
        if !self.closed.swap(true, std::sync::atomic::Ordering::AcqRel) {
            let v4 = std::mem::take(
                &mut *self
                    .installed_v4_routes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()),
            );
            for (cidr, idx) in v4 {
                let _ = std::process::Command::new("route")
                    .args(["delete", &cidr, "if", &idx.to_string()])
                    .status();
            }
            let v6 = std::mem::take(
                &mut *self
                    .installed_v6_routes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()),
            );
            for (cidr, idx) in v6 {
                let _ = std::process::Command::new("netsh")
                    .args([
                        "interface",
                        "ipv6",
                        "delete",
                        "route",
                        &cidr,
                        &format!("interface={idx}"),
                    ])
                    .status();
            }
            let _ = self.session.shutdown();
            let _ = &self.device_name;
        }
    }
}

#[cfg(windows)]
impl Drop for WintunPacketIo {
    fn drop(&mut self) {
        self.shutdown();
    }
}
