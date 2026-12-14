//! One round of read-only measurements for the network health card: no
//! data is sent beyond an ICMP echo and TCP handshakes, nothing about the
//! system's network is changed.

use super::{Request, Round};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const ROUND_LIMIT: Duration = Duration::from_millis(2500);
const ICMP_LIMIT: Duration = Duration::from_millis(1500);
const TCP_LIMIT: Duration = Duration::from_millis(2000);
/// A host whose name lookup hangs keeps its thread; never more than this.
const MAX_IN_FLIGHT: usize = 24;
static IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Path { Tunnel, Direct, Proxy }

enum Msg {
    Router(Option<f64>),
    Gateway(Option<f64>),
    /// Round trip and the path, or None (the path unknown) when it failed.
    Host(Option<(f64, Path)>),
    /// The name answered with the split proxy's own addresses: not measured.
    Proxied,
}

fn spawn(tx: &mpsc::Sender<Msg>, job: impl FnOnce() -> Msg + Send + 'static) -> bool {
    if IN_FLIGHT.fetch_add(1, Ordering::SeqCst) >= MAX_IN_FLIGHT {
        IN_FLIGHT.fetch_sub(1, Ordering::SeqCst);
        return false;
    }
    let tx = tx.clone();
    let started = std::thread::Builder::new().name("net-quality".into()).spawn(move || {
        let _ = tx.send(job());
        IN_FLIGHT.fetch_sub(1, Ordering::SeqCst);
    });
    if started.is_err() { IN_FLIGHT.fetch_sub(1, Ordering::SeqCst); }
    started.is_ok()
}

pub(super) fn round(req: &Request, router: Option<Ipv4Addr>) -> Round {
    let (tx, rx) = mpsc::channel();
    let physical = req.physical.clone();
    let mut expected = 0;
    let mut router_asked = false;
    if let Some(router) = router {
        let interface = physical.clone();
        router_asked = spawn(&tx, move || Msg::Router(icmp_rtt(router, interface.as_deref(), ICMP_LIMIT)));
        expected += usize::from(router_asked);
    }
    let gateway: Option<SocketAddrV4> = req.gateway.as_deref().and_then(|g| g.parse().ok()).filter(|_| req.vpn);
    let mut gateway_asked = false;
    if let Some(gateway) = gateway {
        let interface = physical.clone();
        gateway_asked = spawn(&tx, move || Msg::Gateway(tcp_rtt(gateway, interface.as_deref(), TCP_LIMIT).map(|(ms, _)| ms)));
        expected += usize::from(gateway_asked);
    }
    // The physical interface's own addresses, read once a round.
    let own: std::sync::Arc<Vec<Ipv4Addr>> = std::sync::Arc::new(physical.as_deref().map(addresses_of).unwrap_or_default());
    for host in req.hosts.iter().cloned() {
        let own = own.clone();
        if spawn(&tx, move || host_rtt(&host, &own)) { expected += 1; }
    }
    drop(tx);
    let deadline = Instant::now() + ROUND_LIMIT;
    let (mut router_ms, mut gateway_ms) = (None, None);
    let (mut router_heard, mut gateway_heard) = (false, false);
    let (mut tunnel, mut direct): (Option<f64>, Option<f64>) = (None, None);
    let mut failed_hosts = 0;
    let mut received = 0;
    while received < expected {
        let Some(left) = deadline.checked_duration_since(Instant::now()) else { break };
        let Ok(msg) = rx.recv_timeout(left) else { break };
        received += 1;
        match msg {
            Msg::Router(v) => { router_ms = v; router_heard = true; }
            Msg::Gateway(v) => { gateway_ms = v; gateway_heard = true; }
            Msg::Host(Some((ms, Path::Tunnel))) => tunnel = Some(tunnel.map_or(ms, |t: f64| t.min(ms))),
            Msg::Host(Some((ms, Path::Direct))) => direct = Some(direct.map_or(ms, |d: f64| d.min(ms))),
            Msg::Host(Some((_, Path::Proxy))) | Msg::Proxied => {}
            Msg::Host(None) => failed_hosts += 1,
        }
    }
    // Hosts that did not report in time count as failed.
    let hosts_asked = expected - usize::from(router_asked) - usize::from(gateway_asked);
    let hosts_heard = received - usize::from(router_heard) - usize::from(gateway_heard);
    let failed_hosts = failed_hosts + hosts_asked.saturating_sub(hosts_heard);
    let local = router_asked.then_some(router_ms);
    let exit = if req.vpn {
        gateway_asked.then_some(gateway_ms)
    } else if direct.is_some() {
        Some(direct)
    } else {
        (failed_hosts > 0).then_some(None)
    };
    let tunnel = if !req.vpn {
        None
    } else if tunnel.is_some() {
        Some(tunnel)
    } else {
        (failed_hosts > 0).then_some(None)
    };
    Round { local, exit, tunnel }
}

/// The split proxy answers its sites with addresses in 198.18/15 (§69).
fn proxied(ip: Ipv4Addr) -> bool { ip.octets()[0] == 198 && (ip.octets()[1] & 0xFE) == 18 }

fn host_rtt(host: &str, physical: &[Ipv4Addr]) -> Msg {
    let target = if host.contains(':') { host.to_string() } else { format!("{host}:443") };
    let Ok(addresses) = target.to_socket_addrs() else { return Msg::Host(None) };
    let Some(address) = addresses.filter_map(|a| match a { SocketAddr::V4(v4) => Some(v4), _ => None }).next() else {
        return Msg::Host(None);
    };
    if proxied(*address.ip()) { return Msg::Proxied; }
    Msg::Host(tcp_rtt(address, None, TCP_LIMIT).map(|(ms, local)| (ms, path_of(local, physical))))
}

/// The path the kernel chose: a source address of the physical interface
/// is direct, one in the split proxy's range is the proxy, any other (the
/// tunnel's) is the tunnel.
pub(crate) fn path_of(local: Option<Ipv4Addr>, physical: &[Ipv4Addr]) -> Path {
    match local {
        Some(ip) if physical.contains(&ip) => Path::Direct,
        Some(ip) if proxied(ip) => Path::Proxy,
        _ => Path::Tunnel,
    }
}

/// The IPv4 addresses of one interface.
pub(crate) fn addresses_of(interface: &str) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut list) } != 0 { return out; }
    let mut cursor = list;
    while !cursor.is_null() {
        let e = unsafe { &*cursor };
        cursor = e.ifa_next;
        if e.ifa_addr.is_null() || unsafe { (*e.ifa_addr).sa_family } as i32 != libc::AF_INET { continue; }
        if unsafe { std::ffi::CStr::from_ptr(e.ifa_name) }.to_bytes() != interface.as_bytes() { continue; }
        let a = u32::from_be(unsafe { (*(e.ifa_addr as *const libc::sockaddr_in)).sin_addr.s_addr });
        out.push(Ipv4Addr::from(a));
    }
    unsafe { libc::freeifaddrs(list) };
    out
}

fn bind_to(socket: &socket2::Socket, interface: Option<&str>) -> bool {
    let Some(interface) = interface else { return true };
    let Ok(name) = std::ffi::CString::new(interface) else { return false };
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    let Some(index) = std::num::NonZeroU32::new(index) else { return false };
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    { socket.bind_device_by_index_v4(Some(index)).is_ok() }
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    { let _ = (socket, index); true }
}

/// A TCP handshake: its round trip in ms and the source address the
/// kernel picked; the connection is closed at once, nothing is sent.
pub(crate) fn tcp_rtt(to: SocketAddrV4, interface: Option<&str>, limit: Duration) -> Option<(f64, Option<Ipv4Addr>)> {
    use socket2::{Domain, Socket, Type};
    // Created inside the child-process window, like every descriptor (child_io).
    let socket = crate::child_io::creation(|| Socket::new(Domain::IPV4, Type::STREAM, None)).ok()?;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    let _ = socket.set_nosigpipe(true);
    if !bind_to(&socket, interface) { return None; }
    let started = Instant::now();
    socket.connect_timeout(&SocketAddr::V4(to).into(), limit).ok()?;
    let ms = started.elapsed().as_secs_f64() * 1000.0;
    let local = socket.local_addr().ok().and_then(|a| a.as_socket_ipv4()).map(|a| *a.ip());
    Some((ms, local))
}

fn checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in bytes.chunks(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], *chunk.get(1).unwrap_or(&0)]));
    }
    while sum >> 16 != 0 { sum = (sum & 0xFFFF) + (sum >> 16); }
    !(sum as u16)
}

/// An ICMP echo over the unprivileged datagram socket macOS offers.
pub(crate) fn icmp_rtt(to: Ipv4Addr, interface: Option<&str>, limit: Duration) -> Option<f64> {
    use socket2::{Domain, Protocol, Socket, Type};
    use std::io::Read;
    static SEQ: AtomicUsize = AtomicUsize::new(1);
    let socket = crate::child_io::creation(|| Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4))).ok()?;
    if !bind_to(&socket, interface) { return None; }
    let seq = (SEQ.fetch_add(1, Ordering::Relaxed) & 0xFFFF) as u16;
    let id = (std::process::id() & 0xFFFF) as u16;
    let mut packet = vec![8u8, 0, 0, 0];
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&seq.to_be_bytes());
    packet.extend_from_slice(b"AlwaysConnectNQ!");
    let sum = checksum(&packet);
    packet[2..4].copy_from_slice(&sum.to_be_bytes());
    let started = Instant::now();
    socket.send_to(&packet, &SocketAddr::V4(SocketAddrV4::new(to, 0)).into()).ok()?;
    let mut buf = [0u8; 512];
    loop {
        let left = limit.checked_sub(started.elapsed())?;
        if left.is_zero() { return None; }
        socket.set_read_timeout(Some(left)).ok()?;
        let n = (&socket).read(&mut buf).ok()?;
        // macOS hands datagram ICMP replies over with their IP header.
        let offset = if n > 0 && buf[0] >> 4 == 4 { usize::from(buf[0] & 0x0F) * 4 } else { 0 };
        let reply = buf.get(offset..n)?;
        if reply.len() >= 8 && reply[0] == 0 && reply[6..8] == seq.to_be_bytes() && reply[8..].starts_with(b"AlwaysConnectNQ!") {
            return Some(started.elapsed().as_secs_f64() * 1000.0);
        }
    }
}

/// The router of `interface`: the gateway of its scoped default route
/// (`route -n get -ifscope en0 default`), by one RTM_GET.
#[cfg(target_os = "macos")]
pub(crate) fn router_of(interface: &str) -> Option<Ipv4Addr> {
    use std::mem::size_of;
    use std::os::fd::AsRawFd;
    fn pad(n: usize) -> usize { if n > 0 { 1 + ((n - 1) | (size_of::<u32>() - 1)) } else { size_of::<u32>() } }
    let name = std::ffi::CString::new(interface).ok()?;
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 { return None; }
    let socket = crate::child_io::raw_socket(libc::PF_ROUTE, libc::SOCK_RAW, libc::AF_INET).ok()?;
    let fd = socket.as_raw_fd();
    let tv = libc::timeval { tv_sec: 1, tv_usec: 0 };
    unsafe {
        libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVTIMEO, (&tv as *const libc::timeval).cast(),
                         size_of::<libc::timeval>() as libc::socklen_t)
    };
    let header = size_of::<libc::rt_msghdr>();
    let mut any: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    any.sin_len = size_of::<libc::sockaddr_in>() as u8;
    any.sin_family = libc::AF_INET as u8;
    let total = header + 2 * pad(any.sin_len as usize);
    let mut buf = [0u8; 1024];
    let seq: i32 = 0x4E51_0000 | (std::process::id() as i32 & 0xFFFF);
    let pid = unsafe { libc::getpid() };
    unsafe {
        let h = buf.as_mut_ptr() as *mut libc::rt_msghdr;
        (*h).rtm_msglen = total as u16;
        (*h).rtm_version = libc::RTM_VERSION as u8;
        (*h).rtm_type = libc::RTM_GET as u8;
        (*h).rtm_flags = libc::RTF_IFSCOPE;
        (*h).rtm_index = index as u16;
        (*h).rtm_addrs = libc::RTA_DST | libc::RTA_NETMASK;
        (*h).rtm_seq = seq;
        (*h).rtm_pid = pid;
        let at = buf.as_mut_ptr().add(header);
        std::ptr::copy_nonoverlapping((&any as *const libc::sockaddr_in).cast::<u8>(), at, any.sin_len as usize);
        std::ptr::copy_nonoverlapping((&any as *const libc::sockaddr_in).cast::<u8>(), at.add(pad(any.sin_len as usize)), any.sin_len as usize);
    }
    if unsafe { libc::write(fd, buf.as_ptr().cast(), total) } != total as isize { return None; }
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n <= header as isize { return None; }
        let n = n as usize;
        let h = unsafe { &*(buf.as_ptr() as *const libc::rt_msghdr) };
        if h.rtm_seq != seq || h.rtm_pid != pid { continue; }
        if h.rtm_errno != 0 || h.rtm_flags & libc::RTF_GATEWAY == 0 { return None; }
        let mut off = header;
        for bit in 0..libc::RTAX_MAX {
            if h.rtm_addrs & (1 << bit) == 0 { continue; }
            if off + 2 > n { break; }
            let sa = unsafe { &*(buf.as_ptr().add(off) as *const libc::sockaddr) };
            if 1 << bit == libc::RTA_GATEWAY {
                if sa.sa_family as i32 != libc::AF_INET || off + size_of::<libc::sockaddr_in>() > n { return None; }
                let sin = unsafe { &*(buf.as_ptr().add(off) as *const libc::sockaddr_in) };
                let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                return (!ip.is_unspecified()).then_some(ip);
            }
            off += pad(sa.sa_len as usize);
        }
        return None;
    }
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn router_of(_interface: &str) -> Option<Ipv4Addr> { None }
