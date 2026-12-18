//! The local SOCKS5 entrance of one Trojan proxy (§4.1): 127.0.0.1 on a
//! random port with a random user name and password, like the managed
//! Hysteria2 client's. The relay, exit protection, DNS through the proxy
//! and checks then reach Trojan the way they reach any SOCKS5 proxy.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::session::{OpenError, Road, Session};
use super::uri::TrojanSpec;
use super::wire::{self, Address};
use crate::split_proxy::{Kind, Server};

const NEGOTIATE_TIMEOUT: Duration = Duration::from_secs(10);
/// A road that failed is not tried first again for this long (§4.3).
const ROAD_MEMORY: Duration = Duration::from_secs(60);
/// The server's address is looked up again after this long.
const ADDRESS_MEMORY: Duration = Duration::from_secs(300);
/// Most connections at once; beyond, new ones are refused (fail closed).
const MAX_CONNECTIONS: usize = 256;
/// A connection made ahead of time is used within this, else closed
/// (§117.2; the maintainer's server kept idle ones over 60 s).
const SPARE_FOR: Duration = Duration::from_secs(30);

pub type Lookup = Arc<dyn Fn(&str) -> Vec<Ipv4Addr> + Send + Sync>;
pub type TunnelIndex = Arc<dyn Fn() -> Option<u32> + Send + Sync>;
/// Told the server's address when first or newly known.
pub type AddressSeen = Arc<dyn Fn(Ipv4Addr) + Send + Sync>;

#[derive(Default)]
struct State {
    address: Option<(Ipv4Addr, Instant)>,
    /// The local network failed; try the tunnel first until then.
    tunnel_until: Option<Instant>,
    /// The last failure and when, for the relay's message.
    failure: Option<(Instant, String)>,
    connections: usize,
    /// One TLS connection made after the last use, for the next request:
    /// it saves the TCP and TLS round trips (§117.2). Its road and birth.
    spare: Option<(Session, Road, Instant)>,
    /// A spare is being made.
    making_spare: bool,
    /// A thread waits to close a spare left unused.
    closing_spares: bool,
}

struct Shared {
    spec: TrojanSpec,
    user: String,
    password: String,
    lookup: Lookup,
    tunnel: TunnelIndex,
    seen: AddressSeen,
    stopped: AtomicBool,
    state: Mutex<State>,
}

pub struct Adapter {
    shared: Arc<Shared>,
    local: SocketAddr,
}

fn random_hex(bytes: usize) -> String {
    let mut raw = vec![0u8; bytes];
    if let Ok(mut file) = std::fs::File::open("/dev/urandom") { let _ = file.read_exact(&mut raw); }
    raw.iter().map(|b| format!("{b:02x}")).collect()
}

impl Adapter {
    pub fn start(spec: TrojanSpec, lookup: Lookup, tunnel: TunnelIndex, seen: AddressSeen) -> io::Result<Adapter> {
        let listener = crate::child_io::creation(|| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)))?;
        let local = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let shared = Arc::new(Shared {
            spec, user: random_hex(8), password: random_hex(16), lookup, tunnel, seen,
            stopped: AtomicBool::new(false), state: Mutex::new(State::default()),
        });
        let accepting = shared.clone();
        std::thread::Builder::new().name("trojan-accept".into()).spawn(move || {
            loop {
                // Wait outside the descriptor window; take the connection inside it.
                let mut ready = libc::pollfd { fd: listener.as_raw_fd(), events: libc::POLLIN, revents: 0 };
                if unsafe { libc::poll(&mut ready, 1, -1) } < 0
                    && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted { break; }
                if accepting.stopped.load(Ordering::Acquire) { break; }
                let Ok((stream, _)) = crate::child_io::accept(&listener) else { continue };
                let _ = stream.set_nonblocking(false);
                {
                    let mut state = accepting.state.lock().unwrap();
                    if state.connections >= MAX_CONNECTIONS { let _ = stream.shutdown(Shutdown::Both); continue; }
                    state.connections += 1;
                }
                let shared = accepting.clone();
                let spawned = std::thread::Builder::new().name("trojan-conn".into()).spawn(move || {
                    serve(&shared, stream);
                    shared.state.lock().unwrap().connections -= 1;
                });
                if spawned.is_err() { accepting.state.lock().unwrap().connections -= 1; }
            }
        })?;
        Ok(Adapter { shared, local })
    }

    /// The SOCKS5 server the relay is given for this proxy.
    pub fn server(&self) -> Server {
        Server {
            kind: Kind::Socks5, host: self.local.ip().to_string(), port: self.local.port(),
            auth: Some((self.shared.user.clone(), self.shared.password.clone())),
        }
    }

    pub fn spec(&self) -> &TrojanSpec { &self.shared.spec }

    /// The server's address if known.
    pub fn address(&self) -> Option<Ipv4Addr> { self.shared.state.lock().unwrap().address.map(|(ip, _)| ip) }

    /// The last failure within `within`, worded for the panel.
    pub fn recent_failure(&self, within: Duration) -> Option<String> {
        let state = self.shared.state.lock().unwrap();
        state.failure.as_ref().filter(|(at, _)| at.elapsed() <= within).map(|(_, text)| text.clone())
    }

    /// Whether connections currently go through the VPN tunnel (§4.3).
    pub fn through_tunnel(&self) -> bool {
        self.shared.state.lock().unwrap().tunnel_until.is_some_and(|until| Instant::now() < until)
    }

    /// The network changed: look the server up again and retry the local road.
    pub fn network_changed(&self) {
        let mut state = self.shared.state.lock().unwrap();
        state.address = None;
        state.tunnel_until = None;
        state.spare = None;
    }

    pub fn stop(&self) {
        if self.shared.stopped.swap(true, Ordering::AcqRel) { return; }
        self.shared.state.lock().unwrap().spare = None;
        // Wake the accept loop.
        let _ = crate::child_io::tcp_connect(&self.local, Duration::from_millis(200));
    }
}

impl Drop for Adapter {
    fn drop(&mut self) { self.stop(); }
}

fn reply(stream: &mut TcpStream, code: u8, bound: SocketAddr) {
    let mut out = vec![5, code, 0];
    let _ = Address::from(bound).encode(bound.port(), &mut out);
    let _ = stream.write_all(&out);
}

fn negotiate(shared: &Shared, stream: &mut TcpStream) -> io::Result<(u8, Address, u16)> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);
    let mut head = [0u8; 2];
    stream.read_exact(&mut head)?;
    if head[0] != 5 { return Err(invalid()); }
    let mut methods = vec![0u8; head[1] as usize];
    stream.read_exact(&mut methods)?;
    if !methods.contains(&2) { stream.write_all(&[5, 0xff])?; return Err(invalid()); }
    stream.write_all(&[5, 2])?;
    let mut version = [0u8; 2];
    stream.read_exact(&mut version)?;
    let mut user = vec![0u8; version[1] as usize];
    stream.read_exact(&mut user)?;
    let mut length = [0u8; 1];
    stream.read_exact(&mut length)?;
    let mut password = vec![0u8; length[0] as usize];
    stream.read_exact(&mut password)?;
    let matches = version[0] == 1 && user == shared.user.as_bytes() && password == shared.password.as_bytes();
    stream.write_all(&[1, if matches { 0 } else { 1 }])?;
    if !matches { return Err(invalid()); }
    let mut request = [0u8; 3];
    stream.read_exact(&mut request)?;
    if request[0] != 5 { return Err(invalid()); }
    // ATYP and address: read the fixed part, then the rest by type.
    let mut kind = [0u8; 1];
    stream.read_exact(&mut kind)?;
    let mut raw = vec![kind[0]];
    let rest = match kind[0] { 1 => 4 + 2, 4 => 16 + 2, 3 => {
        let mut length = [0u8; 1];
        stream.read_exact(&mut length)?;
        raw.push(length[0]);
        length[0] as usize + 2
    } _ => return Err(invalid()) };
    let start = raw.len();
    raw.resize(start + rest, 0);
    stream.read_exact(&mut raw[start..])?;
    match Address::decode(&raw) {
        Some(Ok((address, port, _))) => Ok((request[1], address, port)),
        _ => Err(invalid()),
    }
}

/// Makes one spare connection in the background after a use; it closes
/// itself unused after `SPARE_FOR`. Nothing runs while the proxy is idle.
fn refill(shared: &Arc<Shared>, ip: Ipv4Addr, road: Road) {
    {
        let mut state = shared.state.lock().unwrap();
        if state.making_spare || shared.stopped.load(Ordering::Acquire)
            || state.spare.as_ref().is_some_and(|(_, r, born)| *r == road && born.elapsed() < SPARE_FOR / 2) { return; }
        state.making_spare = true;
    }
    let worker = shared.clone();
    let spawned = std::thread::Builder::new().name("trojan-spare".into()).spawn(move || {
        let shared = worker;
        let made = Session::connect(&shared.spec, ip, road).ok();
        let mut state = shared.state.lock().unwrap();
        state.making_spare = false;
        let Some(session) = made.filter(|_| !shared.stopped.load(Ordering::Acquire)) else { return };
        state.spare = Some((session, road, Instant::now()));
        if state.closing_spares { return; }
        // One thread at most closes spares left unused, then leaves.
        state.closing_spares = true;
        drop(state);
        loop {
            std::thread::sleep(SPARE_FOR);
            let mut state = shared.state.lock().unwrap();
            let fresh = state.spare.as_ref().is_some_and(|(_, _, born)| born.elapsed() < SPARE_FOR);
            if !fresh {
                state.spare = None;
                state.closing_spares = false;
                break;
            }
        }
    });
    if spawned.is_err() { shared.state.lock().unwrap().making_spare = false; }
}

fn serve(shared: &Arc<Shared>, mut stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(NEGOTIATE_TIMEOUT));
    let _ = stream.set_nodelay(true);
    let Ok((command, address, port)) = negotiate(shared, &mut stream) else { return };
    let unbound = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
    match command {
        wire::CONNECT => match open(shared, wire::CONNECT, &address, port) {
            Ok(session) => {
                let _ = stream.set_read_timeout(None);
                reply(&mut stream, 0, unbound);
                session.pump_tcp(stream);
            }
            Err(error) => reply(&mut stream, socks_code(&error), unbound),
        },
        wire::UDP_ASSOCIATE => {
            let Ok(udp) = crate::child_io::creation(|| UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))) else { return reply(&mut stream, 1, unbound) };
            let Ok(bound) = udp.local_addr() else { return reply(&mut stream, 1, unbound) };
            match open(shared, wire::UDP_ASSOCIATE, &Address::V4(Ipv4Addr::UNSPECIFIED), 0) {
                Ok(session) => {
                    let _ = stream.set_read_timeout(None);
                    reply(&mut stream, 0, bound);
                    session.pump_udp(udp, stream);
                }
                Err(error) => reply(&mut stream, socks_code(&error), unbound),
            }
        }
        _ => reply(&mut stream, 7, unbound),
    }
}

/// SOCKS5 reply codes the relay words as "unreachable" or "refused".
fn socks_code(error: &OpenError) -> u8 {
    match error { OpenError::Unreachable(_) => 4, OpenError::Refused(_) => 2 }
}

fn server_address(shared: &Shared) -> Result<Ipv4Addr, OpenError> {
    if let Ok(ip) = shared.spec.host.parse::<Ipv4Addr>() { return Ok(ip); }
    if let Some((ip, at)) = shared.state.lock().unwrap().address {
        if at.elapsed() < ADDRESS_MEMORY { return Ok(ip); }
    }
    let found = (shared.lookup)(&shared.spec.host).into_iter()
        .find(|ip| crate::direct_routes::ordinary_unicast(*ip) && !crate::split_proxy::is_fake(*ip))
        .ok_or_else(|| OpenError::Unreachable("查不到服务器地址".into()))?;
    let changed = {
        let mut state = shared.state.lock().unwrap();
        let changed = state.address.map(|(ip, _)| ip) != Some(found);
        state.address = Some((found, Instant::now()));
        changed
    };
    if changed { (shared.seen)(found); }
    Ok(found)
}

/// Opens through the local network, or the VPN tunnel when allowed and
/// the local network failed (§4.3); remembers which road worked.
fn open(shared: &Arc<Shared>, command: u8, address: &Address, port: u16) -> Result<Session, OpenError> {
    let result = (|| {
        let ip = server_address(shared)?;
        let tunnel = shared.spec.via_cisco.then(|| (shared.tunnel)()).flatten();
        let prefer_tunnel = tunnel.is_some()
            && shared.state.lock().unwrap().tunnel_until.is_some_and(|until| Instant::now() < until);
        let roads: Vec<Road> = match (tunnel, prefer_tunnel) {
            (Some(index), true) => vec![Road::Tunnel(index), Road::Local],
            (Some(index), false) => vec![Road::Local, Road::Tunnel(index)],
            (None, _) => vec![Road::Local],
        };
        // A spare made for the road tried first saves two or three round trips.
        let spare = {
            let mut state = shared.state.lock().unwrap();
            state.spare.take().filter(|(session, road, born)| *road == roads[0] && born.elapsed() < SPARE_FOR && session.alive())
        };
        if let Some((mut session, road, _)) = spare {
            if session.request(&shared.spec, command, address, port).is_ok() {
                refill(shared, ip, road);
                return Ok(session);
            }
        }
        let mut last = None;
        for road in roads {
            match Session::open(&shared.spec, ip, road, command, address, port) {
                Ok(session) => {
                    {
                        let mut state = shared.state.lock().unwrap();
                        state.tunnel_until = match road {
                            Road::Tunnel(_) => Some(Instant::now() + ROAD_MEMORY),
                            Road::Local => None,
                        };
                    }
                    refill(shared, ip, road);
                    return Ok(session);
                }
                Err(OpenError::Refused(text)) => return Err(OpenError::Refused(text)),
                Err(error) => last = Some(error),
            }
        }
        Err(last.unwrap_or_else(|| OpenError::Unreachable("连不上服务器".into())))
    })();
    if let Err(error) = &result {
        if matches!(error, OpenError::Unreachable(_)) { shared.state.lock().unwrap().address = None; }
        shared.state.lock().unwrap().failure = Some((Instant::now(), error.text().to_owned()));
    }
    result
}
