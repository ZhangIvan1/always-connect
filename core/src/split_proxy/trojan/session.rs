//! One TLS connection to a Trojan server, driven over memory so a single
//! thread can move both directions without blocking on either (§4.1).
//!
//! The TLS engine (Security.framework through `native-tls`; OpenSSL on
//! Linux) reads and writes a `MemIo`, never the socket: the pump moves
//! ciphertext between `MemIo` and the socket with `poll`, so a slow side
//! never stalls the other and nothing stays buffered inside the engine.

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use super::uri::TrojanSpec;
use super::wire::{self, Address};

/// Ciphertext waiting for the socket; above this, stop taking plaintext.
const HIGH_WATER: usize = 256 * 1024;
const CHUNK: usize = 64 * 1024;
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);

/// Why a server could not be used; the text is shown as is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// The road to the server: worth trying another road (§4.3).
    Unreachable(String),
    /// The server answered but cannot be trusted or used: another road
    /// reaches the same server, so do not retry.
    Refused(String),
}

impl OpenError {
    pub fn text(&self) -> &str {
        match self { OpenError::Unreachable(text) | OpenError::Refused(text) => text }
    }
}

#[derive(Default)]
pub(super) struct MemIo {
    inbound: Vec<u8>,
    read_at: usize,
    outbound: Vec<u8>,
}

impl Read for MemIo {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let pending = &self.inbound[self.read_at..];
        if pending.is_empty() { return Err(io::ErrorKind::WouldBlock.into()); }
        let n = pending.len().min(buf.len());
        buf[..n].copy_from_slice(&pending[..n]);
        self.read_at += n;
        if self.read_at == self.inbound.len() { self.inbound.clear(); self.read_at = 0; }
        Ok(n)
    }
}

impl Write for MemIo {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> { self.outbound.extend_from_slice(buf); Ok(buf.len()) }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}

/// Which road reaches the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Road {
    /// The routing table (the server's route goes out the local network, §69.21).
    Local,
    /// Bound to the VPN tunnel interface with this index (§4.3).
    Tunnel(u32),
}

pub struct Session {
    tls: native_tls::TlsStream<MemIo>,
    socket: TcpStream,
}

fn connect_socket(server: SocketAddr, road: Road) -> Result<TcpStream, OpenError> {
    let socket = crate::child_io::creation(|| socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, Some(socket2::Protocol::TCP)))
        .map_err(|e| OpenError::Unreachable(format!("连不上服务器（{e}）")))?;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    let _ = socket.set_nosigpipe(true);
    if let Road::Tunnel(index) = road {
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        let bound = socket.bind_device_by_index_v4(std::num::NonZeroU32::new(index));
        #[cfg(not(any(target_os = "macos", target_os = "ios")))]
        let bound: io::Result<()> = { let _ = index; Err(io::ErrorKind::Unsupported.into()) };
        bound.map_err(|e| OpenError::Unreachable(format!("经 Cisco 连不上服务器（{e}）")))?;
    }
    match socket.connect_timeout(&server.into(), CONNECT_TIMEOUT) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::TimedOut => return Err(OpenError::Unreachable("连不上服务器（超时）".into())),
        Err(e) => return Err(OpenError::Unreachable(format!("连不上服务器（{e}）"))),
    }
    let stream: TcpStream = socket.into();
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

fn wait(fd: &impl AsRawFd, events: libc::c_short, deadline: Instant) -> io::Result<bool> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() { return Ok(false); }
    let mut poll = libc::pollfd { fd: fd.as_raw_fd(), events, revents: 0 };
    let millis = left.as_millis().min(i32::MAX as u128) as i32;
    loop {
        let ready = unsafe { libc::poll(&mut poll, 1, millis.max(1)) };
        if ready >= 0 { return Ok(ready > 0); }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted { return Err(error); }
    }
}

/// Moves `outbound` to the socket and whatever arrived into `inbound`
/// until `done` or the deadline. Blocking only within the handshake.
fn exchange(socket: &mut TcpStream, io: &mut MemIo, deadline: Instant) -> Result<(), OpenError> {
    let timeout = || OpenError::Unreachable("服务器没有回应（超时）".into());
    let closed = || OpenError::Unreachable("服务器关闭了连接".into());
    while !io.outbound.is_empty() {
        if !wait(socket, libc::POLLOUT, deadline).map_err(|_| closed())? { return Err(timeout()); }
        match socket.write(&io.outbound) {
            Ok(0) => return Err(closed()),
            Ok(n) => { io.outbound.drain(..n); }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return Err(closed()),
        }
    }
    if !wait(socket, libc::POLLIN, deadline).map_err(|_| closed())? { return Err(timeout()); }
    let mut buf = [0u8; 16 * 1024];
    match socket.read(&mut buf) {
        Ok(0) => Err(closed()),
        Ok(n) => { io.inbound.extend_from_slice(&buf[..n]); Ok(()) }
        Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::Interrupted => Ok(()),
        Err(_) => Err(closed()),
    }
}

fn certificate_error(error: &native_tls::Error) -> OpenError {
    let text = error.to_string();
    let lower = text.to_ascii_lowercase();
    if lower.contains("cert") || lower.contains("trust") || lower.contains("verify") || lower.contains("hostname") {
        OpenError::Refused(format!("证书对不上（{text}）"))
    } else {
        OpenError::Unreachable(format!("TLS 握手失败（{text}）"))
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

impl Session {
    /// Connects, completes TLS, checks the pin, and queues the request
    /// header (sent with the first data, or by `flush_header`).
    pub fn open(spec: &TrojanSpec, server_ip: std::net::Ipv4Addr, road: Road, command: u8, address: &Address, port: u16)
        -> Result<Session, OpenError>
    {
        let mut session = Self::connect(spec, server_ip, road)?;
        session.request(spec, command, address, port)?;
        Ok(session)
    }

    /// Queues the request header on a connected session (a fresh one, or a
    /// spare made ahead of time, §117.2).
    pub fn request(&mut self, spec: &TrojanSpec, command: u8, address: &Address, port: u16) -> Result<(), OpenError> {
        let header = wire::request(&wire::password_hash(&spec.password), command, address, port)
            .map_err(|e| OpenError::Refused(e.to_owned()))?;
        self.tls.write_all(&header).map_err(|_| OpenError::Unreachable("TLS 写入失败".into()))
    }

    /// Whether a spare is still usable: the server has not closed it.
    pub fn alive(&self) -> bool {
        let mut probe = libc::pollfd { fd: self.socket.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        let ready = unsafe { libc::poll(&mut probe, 1, 0) };
        if ready == 0 { return true; }
        // Readable while idle: a ticket (fine) or the end (not).
        let mut peek = [0u8; 1];
        !matches!(self.socket.peek(&mut peek), Ok(0) | Err(_)) && probe.revents & (libc::POLLHUP | libc::POLLERR) == 0
    }

    /// TCP and TLS to the server, nothing sent inside yet.
    pub fn connect(spec: &TrojanSpec, server_ip: std::net::Ipv4Addr, road: Road) -> Result<Session, OpenError> {
        let mut socket = connect_socket(SocketAddr::from((server_ip, spec.port)), road)?;
        socket.set_nonblocking(true).map_err(|e| OpenError::Unreachable(format!("连不上服务器（{e}）")))?;
        let mut builder = native_tls::TlsConnector::builder();
        builder.min_protocol_version(Some(native_tls::Protocol::Tlsv12));
        if spec.pin_sha256.is_some() {
            builder.danger_accept_invalid_certs(true).danger_accept_invalid_hostnames(true);
        }
        let name = spec.server_name();
        builder.use_sni(name.is_some());
        let connector = builder.build().map_err(|e| OpenError::Unreachable(format!("TLS 初始化失败（{e}）")))?;
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        let mut attempt = connector.connect(name.unwrap_or("trojan.invalid"), MemIo::default());
        let tls = loop {
            match attempt {
                Ok(tls) => break tls,
                Err(native_tls::HandshakeError::Failure(error)) => return Err(certificate_error(&error)),
                Err(native_tls::HandshakeError::WouldBlock(mut mid)) => {
                    exchange(&mut socket, mid.get_mut(), deadline)?;
                    attempt = mid.handshake();
                }
            }
        };
        if let Some(pin) = &spec.pin_sha256 {
            let der = tls.peer_certificate().ok().flatten().and_then(|cert| cert.to_der().ok());
            if der.map(|der| sha256_hex(&der)).as_deref() != Some(pin.as_str()) {
                return Err(OpenError::Refused("证书对不上（指纹不符）".into()));
            }
        }
        Ok(Session { tls, socket })
    }

    /// Sends what is queued (the header) before waiting on the app.
    pub fn flush_header(&mut self, deadline: Instant) -> Result<(), OpenError> {
        let io = self.tls.get_mut();
        while !io.outbound.is_empty() {
            if !wait(&self.socket, libc::POLLOUT, deadline).unwrap_or(false) {
                return Err(OpenError::Unreachable("服务器没有回应（超时）".into()));
            }
            match self.socket.write(&io.outbound) {
                Ok(n) if n > 0 => { io.outbound.drain(..n); }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::Interrupted => {}
                _ => return Err(OpenError::Unreachable("服务器关闭了连接".into())),
            }
        }
        Ok(())
    }

    /// Reads whatever the server sent until `deadline` (probes only):
    /// the destination's first bytes, or None.
    pub fn first_reply(&mut self, deadline: Instant) -> Result<Vec<u8>, OpenError> {
        self.flush_header(deadline)?;
        let mut out = [0u8; 512];
        loop {
            match self.tls.read(&mut out) {
                Ok(0) => return Err(OpenError::Unreachable("服务器关闭了连接".into())),
                Ok(n) => return Ok(out[..n].to_vec()),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => return Err(OpenError::Unreachable("服务器关闭了连接".into())),
            }
            let io = self.tls.get_mut();
            exchange(&mut self.socket, io, deadline)?;
        }
    }

    pub fn socket(&self) -> &TcpStream { &self.socket }

    /// Pumps a TCP stream both ways until both directions end.
    pub fn pump_tcp(mut self, local: TcpStream) {
        let _ = local.set_nonblocking(true);
        let mut to_local: Vec<u8> = Vec::new();
        let (mut local_eof, mut remote_eof, mut remote_shut, mut local_shut) = (false, false, false, false);
        let mut clean = false;
        let mut buf = vec![0u8; CHUNK];
        loop {
            // Flush both ways first. Once the server finished, what the TLS
            // engine still writes (its own close_notify) has nowhere to go:
            // drop it instead of failing what the app is still reading.
            if remote_shut { self.tls.get_mut().outbound.clear(); }
            if !self.flush_socket() {
                if !remote_eof { break; }
                self.tls.get_mut().outbound.clear();
                remote_shut = true;
            }
            if !to_local.is_empty() {
                match (&local).write(&to_local) {
                    Ok(n) => { to_local.drain(..n); }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
            if local_eof && !remote_shut && self.tls.get_ref().outbound.is_empty() {
                let _ = self.socket.shutdown(Shutdown::Write);
                remote_shut = true;
            }
            if remote_eof && !local_shut && to_local.is_empty() {
                let _ = local.shutdown(Shutdown::Write);
                local_shut = true;
            }
            if remote_shut && local_shut { clean = true; break; }
            let pending_out = self.tls.get_ref().outbound.len();
            let mut fds = [
                libc::pollfd { fd: self.socket.as_raw_fd(), events: 0, revents: 0 },
                libc::pollfd { fd: local.as_raw_fd(), events: 0, revents: 0 },
            ];
            if !remote_eof && to_local.len() < HIGH_WATER { fds[0].events |= libc::POLLIN; }
            if pending_out > 0 { fds[0].events |= libc::POLLOUT; }
            if !local_eof && pending_out < HIGH_WATER { fds[1].events |= libc::POLLIN; }
            if !to_local.is_empty() { fds[1].events |= libc::POLLOUT; }
            let ready = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
            if ready < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted { continue; }
                break;
            }
            if fds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 && !remote_eof {
                match self.read_socket(&mut buf, &mut to_local) {
                    Ok(eof) => remote_eof = eof,
                    Err(()) => break,
                }
            }
            if fds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 && !local_eof {
                match (&local).read(&mut buf) {
                    Ok(0) => local_eof = true,
                    Ok(n) => { if self.tls.write_all(&buf[..n]).is_err() { break; } }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
            if fds[1].revents & libc::POLLERR != 0 && to_local.is_empty() && local_eof { break; }
        }
        // Both sides finished: an ordinary close keeps what the app has not
        // read yet. Anything else resets the app's connection (fail closed).
        if !clean { let _ = socket2::SockRef::from(&local).set_linger(Some(Duration::ZERO)); }
        let _ = self.socket.shutdown(Shutdown::Both);
    }

    /// Writes queued ciphertext; false when the socket is gone.
    fn flush_socket(&mut self) -> bool {
        let io = self.tls.get_mut();
        while !io.outbound.is_empty() {
            match self.socket.write(&io.outbound) {
                Ok(0) => return false,
                Ok(n) => { io.outbound.drain(..n); }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return true,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return false,
            }
        }
        true
    }

    /// Reads ciphertext and decrypts everything complete into `out`.
    /// Ok(true): the server finished.
    fn read_socket(&mut self, buf: &mut [u8], out: &mut Vec<u8>) -> Result<bool, ()> {
        let mut eof = false;
        loop {
            match self.socket.read(buf) {
                Ok(0) => { eof = true; break; }
                Ok(n) => { self.tls.get_mut().inbound.extend_from_slice(&buf[..n]); if n < buf.len() { break; } }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return Err(()),
            }
        }
        loop {
            match self.tls.read(buf) {
                Ok(0) => return Ok(true),
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => return if eof { Ok(true) } else { Err(()) },
            }
        }
        Ok(eof)
    }

    /// Carries a SOCKS5 UDP association: datagrams from `client` on `udp`
    /// become Trojan frames, frames become datagrams back. Ends when the
    /// association's TCP connection (`control`) closes or the server does.
    pub fn pump_udp(mut self, udp: UdpSocket, control: TcpStream) {
        let _ = udp.set_nonblocking(true);
        let _ = control.set_nonblocking(true);
        let mut client: Option<SocketAddr> = None;
        let mut frames: Vec<u8> = Vec::new();
        let mut buf = vec![0u8; CHUNK + 512];
        let mut datagram = vec![0u8; 65_535 + 300];
        loop {
            if !self.flush_socket() { break; }
            let pending_out = self.tls.get_ref().outbound.len();
            let mut fds = [
                libc::pollfd { fd: self.socket.as_raw_fd(), events: libc::POLLIN, revents: 0 },
                libc::pollfd { fd: udp.as_raw_fd(), events: if pending_out < HIGH_WATER { libc::POLLIN } else { 0 }, revents: 0 },
                libc::pollfd { fd: control.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            ];
            if pending_out > 0 { fds[0].events |= libc::POLLOUT; }
            let ready = unsafe { libc::poll(fds.as_mut_ptr(), 3, -1) };
            if ready < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted { continue; }
                break;
            }
            if fds[2].revents != 0 {
                let mut probe = [0u8; 64];
                match (&control).read(&mut probe) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
            if fds[1].revents & libc::POLLIN != 0 {
                loop {
                    let (n, from) = match udp.recv_from(&mut datagram) {
                        Ok(got) => got,
                        Err(_) => break,
                    };
                    // Only loopback peers; the first one owns the association.
                    if !from.ip().is_loopback() || client.is_some_and(|c| c != from) { continue; }
                    client = Some(from);
                    let packet = &datagram[..n];
                    // RSV RSV FRAG; fragments are not supported (dropped, RFC 1928 allows it).
                    if packet.len() < 4 || packet[2] != 0 { continue; }
                    let Some(Ok((address, port, used))) = Address::decode(&packet[3..]) else { continue };
                    let mut frame = Vec::with_capacity(n + 8);
                    if wire::udp_frame(&address, port, &packet[3 + used..], &mut frame).is_err() { continue; }
                    if self.tls.write_all(&frame).is_err() { return; }
                }
            }
            if fds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                match self.read_socket(&mut buf, &mut frames) {
                    Ok(eof) => {
                        while let Some(frame) = wire::take_udp_frame(&mut frames) {
                            let Ok((address, port, payload)) = frame else { return };
                            let Some(to) = client else { continue };
                            let mut reply = vec![0u8, 0, 0];
                            if address.encode(port, &mut reply).is_err() { continue; }
                            reply.extend_from_slice(&payload);
                            let _ = udp.send_to(&reply, to);
                        }
                        if eof { break; }
                    }
                    Err(()) => break,
                }
            }
        }
        let _ = self.socket.shutdown(Shutdown::Both);
    }
}
