//! Trojan proxies (spec/trojan-proxy.md): TLS over TCP, written in Rust.
//!
//! Each enabled Trojan proxy gets a local SOCKS5 entrance in this process
//! (`adapter`) registered as a managed backend, so the relay, exit
//! protection, DNS through the proxy and checks treat it like the managed
//! Hysteria2 client's SOCKS5. Unlike Hysteria2 there is no child process
//! and no standing session: every connection opens its own TLS stream.

pub mod adapter;
mod session;
pub mod uri;
pub mod wire;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

pub use adapter::Adapter;
pub use session::{OpenError, Road, Session};
pub use uri::{parse_uri, summary, ParsedTrojan, TrojanSpec};

use super::{Resolver, Routing};

#[derive(Default)]
struct Inner {
    running: BTreeMap<usize, Arc<Adapter>>,
    routing: Weak<Routing>,
    resolver: Option<Resolver>,
}

#[derive(Default)]
pub struct TrojanManager {
    inner: Arc<Mutex<Inner>>,
}

static MANAGER: OnceLock<TrojanManager> = OnceLock::new();

pub fn shared() -> &'static TrojanManager {
    MANAGER.get_or_init(TrojanManager::default)
}

/// The VPN tunnel of the own connection, for proxies allowed to use it (§4.3).
fn vpn_tunnel_index() -> Option<u32> {
    let held = crate::network_guard::shared().and_then(|guard| guard.held())
        .map(|(_, inputs)| inputs.tunnel_if).filter(|name| !name.is_empty());
    // Without the network gate (drop protection off): the default route.
    let name = held.or_else(|| crate::connections::route_interface("192.0.2.1"))
        .filter(|name| name.starts_with("utun") && !super::tunnel::is_proxy_interface(name))?;
    let name = std::ffi::CString::new(name).ok()?;
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    (index != 0).then_some(index)
}

fn register(routing: &Routing, n: usize, adapter: &Adapter) {
    let spec = adapter.spec();
    let address = spec.host.parse::<Ipv4Addr>().ok().or_else(|| adapter.address()).unwrap_or(Ipv4Addr::UNSPECIFIED);
    routing.set_managed_ready(n, adapter.server(), address, spec.port.to_string());
}

impl TrojanManager {
    /// Starts, keeps or stops the entrances so exactly `specs` run, and
    /// registers them with `routing`. Never waits for DNS.
    pub fn sync(&self, specs: BTreeMap<usize, TrojanSpec>, routing: &Arc<Routing>, resolver: Option<Resolver>) {
        let mut inner = self.inner.lock().unwrap();
        inner.routing = Arc::downgrade(routing);
        inner.resolver = resolver;
        inner.running.retain(|n, adapter| {
            let keep = specs.get(n) == Some(adapter.spec());
            if !keep { adapter.stop(); }
            keep
        });
        for (n, spec) in specs {
            if !inner.running.contains_key(&n) {
                let shared = Arc::downgrade(&self.inner);
                let lookup: adapter::Lookup = {
                    let shared = shared.clone();
                    Arc::new(move |host: &str| {
                        let resolver = shared.upgrade().and_then(|inner| inner.lock().unwrap().resolver.clone());
                        resolver.map(|resolve| resolve(host)).unwrap_or_default()
                    })
                };
                let seen: adapter::AddressSeen = Arc::new(move |_ip: Ipv4Addr| {
                    let Some(inner) = shared.upgrade() else { return };
                    let (routing, adapter) = {
                        let inner = inner.lock().unwrap();
                        (inner.routing.upgrade(), inner.running.get(&n).cloned())
                    };
                    if let (Some(routing), Some(adapter)) = (routing, adapter) { register(&routing, n, &adapter); }
                });
                match Adapter::start(spec, lookup, Arc::new(vpn_tunnel_index), seen) {
                    Ok(adapter) => { inner.running.insert(n, Arc::new(adapter)); }
                    Err(error) => {
                        routing.set_managed_unavailable(n, format!("Trojan 入口没能启动（{error}）"));
                        continue;
                    }
                }
            }
            if let Some(adapter) = inner.running.get(&n) { register(routing, n, adapter); }
        }
    }

    pub fn stop_all(&self) {
        let mut inner = self.inner.lock().unwrap();
        for adapter in inner.running.values() { adapter.stop(); }
        inner.running.clear();
    }

    /// The network changed: look servers up again, local road first.
    pub fn network_changed(&self) {
        for adapter in self.inner.lock().unwrap().running.values() { adapter.network_changed(); }
    }

    fn adapter(&self, n: usize) -> Option<Arc<Adapter>> {
        self.inner.lock().unwrap().running.get(&n).cloned()
    }

    /// The detailed reason behind a refused SOCKS5 request just now.
    pub fn recent_failure(&self, n: usize) -> Option<String> {
        self.adapter(n)?.recent_failure(Duration::from_secs(10))
    }

    /// Whether proxy `n` currently reaches its server through the VPN tunnel.
    pub fn through_tunnel(&self, n: usize) -> bool {
        self.adapter(n).is_some_and(|adapter| adapter.through_tunnel())
    }

    pub fn is_running(&self, n: usize) -> bool { self.adapter(n).is_some() }
}

/// The system resolver, for checks made outside the background service.
pub(crate) fn system_lookup() -> adapter::Lookup {
    Arc::new(|host: &str| {
        use std::net::ToSocketAddrs;
        (host, 443).to_socket_addrs().map(|found| found.filter_map(|addr| match addr {
            std::net::SocketAddr::V4(v4) => Some(*v4.ip()),
            std::net::SocketAddr::V6(_) => None,
        }).collect()).unwrap_or_default()
    })
}

/// A check of one Trojan proxy (§69.8, §70.7): through a temporary local
/// entrance, the same steps and wording as a SOCKS5 check. Without a site
/// only the server's TLS is checked (the password goes with a request).
pub fn probe(spec: &TrojanSpec, site: Option<&str>, dns: Option<&crate::rule_dns::Config>) -> super::Probe {
    use super::{Level, Probe};
    let site = site.map(str::trim).filter(|site| !site.is_empty());
    let lookup = system_lookup();
    let Some(site) = site else {
        let ip = match spec.host.parse::<Ipv4Addr>().ok().or_else(|| lookup(&spec.host).into_iter().next()) {
            Some(ip) => ip,
            None => return Probe { level: Level::Fail, text: "查不到服务器地址".into(), millis: None },
        };
        return match Session::open(spec, ip, Road::Local, wire::CONNECT, &wire::Address::Name("example.com".into()), 443) {
            Ok(_) => Probe { level: Level::Ok, text: "服务器 TLS 握手通过，未检测网站，密码要等用时才核对".into(), millis: None },
            Err(error) => Probe { level: Level::Fail, text: error.text().to_owned(), millis: None },
        };
    };
    let adapter = match Adapter::start(spec.clone(), lookup, Arc::new(|| None), Arc::new(|_| {})) {
        Ok(adapter) => adapter,
        Err(error) => return Probe { level: Level::Fail, text: format!("Trojan 入口没能启动（{error}）"), millis: None },
    };
    let mut result = super::probe(&adapter.server(), Some(site), dns);
    if result.level != Level::Ok {
        if let Some(reason) = adapter.recent_failure(Duration::from_secs(60)) {
            result = Probe { level: Level::Fail, text: reason, millis: None };
        } else if result.text.contains("收到非预期的网站回应") {
            // A Trojan server answers a wrong password like a web page.
            result = Probe { level: Level::Fail, text: "服务器没认这个密码（它把请求当成了网页访问）".into(), millis: None };
        }
    }
    adapter.stop();
    result
}
