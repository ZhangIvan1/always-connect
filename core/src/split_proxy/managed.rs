//! Shared minimal sing-box engine supervisor for all seven managed proxy
//! protocols: Trojan, Hysteria2, VLESS-Reality, AnyTLS, Shadowsocks 2022,
//! TUIC v5, and VMess-WS (spec/sing-box-proxy.md §2–§5).
//!
//! One steady-state unprivileged child process serves all active managed nodes
//! over unique loopback SOCKS5 entrances with per-run random credentials.
//! Unchanged node sets never restart; generations swap atomically and old
//! generations stay alive only until their remaining in-flight streams close.

pub mod config;
pub mod probe;
pub mod process;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::network_guard;
use crate::split_proxy::{Kind, Routing, Server};

pub use config::{build_engine_config, BuiltEntrance, ManagedKind, ManagedSpec};
pub use probe::{probe_saved, probe_spec};
pub use process::{
    clean_legacy_runtime_dir, configure_binary, GenerationLease, Verifier, BUNDLED_BIN,
    LEGACY_HYSTERIA_RUNTIME_DIR,
};

const BACKOFF_SECS: &[u64] = &[1, 2, 5, 10, 20, 30];
const HANDOVER_GRACE: Duration = Duration::from_secs(15);
/// After a Trojan connection succeeds via the own-connection tunnel, prefer
/// the tunnel road for this long (§117 / spec §5).
const TUNNEL_PREFER_FOR: Duration = Duration::from_secs(60);

pub type HostResolver = Arc<dyn Fn(&str) -> Vec<Ipv4Addr> + Send + Sync>;

/// Resolved active entrances for one proxy index inside a live generation.
#[derive(Clone)]
pub struct NodeEntrance {
    pub local: Server,
    pub tunnel: Option<Server>,
    pub server_ip: Ipv4Addr,
    pub ports: String,
    pub lease: Arc<GenerationLease>,
}

/// Canonical desired snapshot of one node used to detect whether the shared
/// engine process actually needs a new generation.
#[derive(Clone, Debug, PartialEq, Eq)]
struct NodeFingerprint {
    spec: ManagedSpec,
    resolved_ip: Ipv4Addr,
    tunnel_if: Option<String>,
}

#[derive(Default)]
struct LiveGeneration {
    generation: u64,
    fingerprints: BTreeMap<usize, NodeFingerprint>,
    entrances: HashMap<usize, NodeEntrance>,
    lease: Option<Arc<GenerationLease>>,
    stop_monitor: Arc<AtomicBool>,
}

#[derive(Default)]
struct ManagerInner {
    routing: Option<Arc<Routing>>,
    resolver: Option<HostResolver>,
    specs: BTreeMap<usize, ManagedSpec>,
    /// Monotonic revision incremented on every desired change or stop.
    desired_rev: u64,
    handover_token: u64,
    last_path: Option<(String, String)>,
    path_ready: bool,
    current: Option<LiveGeneration>,
    /// Nodes that failed validation or DNS resolution in the latest sync.
    unavailable: HashMap<usize, String>,
    /// Trojan per-node tunnel preference deadline (60s after a tunnel success).
    tunnel_until: HashMap<usize, Instant>,
    backoff_step: usize,
    /// Optional override for tests (replaces live VPN utun lookup).
    #[cfg(test)]
    test_tunnel_if: Option<String>,
}

pub struct ManagedManager {
    inner: Arc<Mutex<ManagerInner>>,
    next_gen: AtomicU64,
}

static MANAGER: OnceLock<ManagedManager> = OnceLock::new();

pub fn shared() -> &'static ManagedManager {
    MANAGER.get_or_init(|| ManagedManager {
        inner: Arc::new(Mutex::new(ManagerInner::default())),
        next_gen: AtomicU64::new(1),
    })
}

pub(crate) fn resolve_host_ipv4(host: &str, resolver: Option<&HostResolver>) -> Option<Ipv4Addr> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return (!crate::split_proxy::is_fake(ip)).then_some(ip);
    }
    if let Some(res) = resolver {
        return res(host)
            .into_iter()
            .find(|ip| crate::direct_routes::ordinary_unicast(*ip) && !crate::split_proxy::is_fake(*ip));
    }
    (host, 443)
        .to_socket_addrs()
        .ok()?
        .find_map(|addr| match addr.ip() {
            IpAddr::V4(ip)
                if crate::direct_routes::ordinary_unicast(ip) && !crate::split_proxy::is_fake(ip) =>
            {
                Some(ip)
            }
            _ => None,
        })
}

/// Returns the active own-connection VPN tunnel interface name (never the proxy
/// utun, never official Cisco, never in proxy-only mode).
fn active_vpn_tunnel_if(inner: &ManagerInner) -> Option<String> {
    #[cfg(test)]
    if let Some(iface) = &inner.test_tunnel_if {
        return (!iface.is_empty()).then(|| iface.clone());
    }
    let _ = inner;
    let held = crate::network_guard::shared()
        .and_then(|guard| guard.held())
        .map(|(_, inputs)| inputs.tunnel_if)
        .filter(|name| !name.is_empty());
    let name = held.or_else(|| crate::connections::route_interface("192.0.2.1"))?;
    if name.starts_with("utun") && !crate::split_proxy::tunnel::is_proxy_interface(&name) {
        Some(name)
    } else {
        None
    }
}

fn log_folded(proxy: usize, reason: &str) {
    if let Some(folded) = process::REPEATS.admit(proxy, reason, Instant::now()) {
        if folded > 0 {
            network_guard::log(&format!(
                "managed proxy[{proxy}]: {reason}（此前 10 分钟内合并了 {folded} 次相同失败）"
            ));
        } else {
            network_guard::log(&format!("managed proxy[{proxy}]: {reason}"));
        }
    }
}

impl ManagedManager {
    pub fn sync_on_path(
        &self,
        specs: BTreeMap<usize, ManagedSpec>,
        routing: Arc<Routing>,
        resolver: Option<HostResolver>,
        physical_path: Option<(&str, &str)>,
        allow_vpn_tunnel: bool,
    ) {
        let mut state = self.inner.lock().unwrap();
        state.handover_token = state.handover_token.wrapping_add(1);
        state.routing = Some(routing.clone());
        state.resolver = resolver.clone();

        let next_path = physical_path.map(|(iface, gw)| (iface.to_owned(), gw.to_owned()));
        let path_changed = state.last_path.is_some() && next_path.is_some() && state.last_path != next_path;
        if next_path.is_some() {
            state.last_path = next_path.clone();
        }
        state.path_ready = next_path.is_some();

        if specs.is_empty() {
            state.specs.clear();
            state.desired_rev = state.desired_rev.wrapping_add(1);
            state.unavailable.clear();
            state.tunnel_until.clear();
            state.backoff_step = 0;
            if let Some(old) = state.current.take() {
                old.stop_monitor.store(true, Ordering::Release);
                if let Some(lease) = old.lease {
                    // Stop immediately when all managed proxies are disabled.
                    lease.terminate_now();
                }
            }
            return;
        }

        if !state.path_ready {
            state.specs = specs.clone();
            state.desired_rev = state.desired_rev.wrapping_add(1);
            state.tunnel_until.clear();
            for &idx in specs.keys() {
                let msg = "本地网络暂不可用，等待恢复…".to_owned();
                state.unavailable.insert(idx, msg.clone());
                routing.set_managed_unavailable(idx, msg);
            }
            // Keep the running process parked across a brief handover; if the
            // same network path returns within HANDOVER_GRACE it is reused
            // immediately without restarting, otherwise the grace timer stops it.
            let token = state.handover_token;
            if state.current.is_some() {
                let inner = self.inner.clone();
                std::thread::Builder::new()
                    .name("ac-proxy-handover".into())
                    .spawn(move || {
                        let deadline = Instant::now() + HANDOVER_GRACE;
                        while Instant::now() < deadline {
                            if inner.lock().unwrap().handover_token != token {
                                return;
                            }
                            std::thread::sleep(Duration::from_millis(100));
                        }
                        let mut st = inner.lock().unwrap();
                        if st.handover_token == token && !st.path_ready {
                            if let Some(old) = st.current.take() {
                                old.stop_monitor.store(true, Ordering::Release);
                                if let Some(lease) = old.lease {
                                    lease.terminate_now();
                                }
                            }
                        }
                    })
                    .ok();
            }
            return;
        }

        if path_changed {
            state.tunnel_until.clear();
            state.backoff_step = 0;
        }

        // Immediately revoke any node whose config/secret/host changed or was removed
        // so a failed startup can never keep serving revoked credentials (spec §3).
        let tunnel_if = allow_vpn_tunnel.then(|| active_vpn_tunnel_if(&state)).flatten();
        if let Some(cur) = &mut state.current {
            let mut revoked = Vec::new();
            for (&idx, fp) in &cur.fingerprints {
                let want_if = specs
                    .get(&idx)
                    .filter(|s| s.allows_via_cisco())
                    .and_then(|_| tunnel_if.clone());
                if path_changed || specs.get(&idx) != Some(&fp.spec) || fp.tunnel_if != want_if {
                    revoked.push(idx);
                }
            }
            for idx in revoked {
                cur.entrances.remove(&idx);
                if specs.contains_key(&idx) {
                    routing.set_managed_unavailable(idx, "正在应用新的代理配置…".into());
                }
            }
            // Fast path: if every desired node is already live with the exact same
            // spec, path, and tunnel binding, re-publish existing entrances without
            // restarting the shared process (handles rule edits, reorders, handovers).
            if !path_changed && cur.fingerprints.len() == specs.len() && cur.entrances.len() == specs.len() {
                let unchanged = specs.iter().all(|(idx, spec)| {
                    let want_if = spec.allows_via_cisco().then(|| tunnel_if.clone()).flatten();
                    cur.fingerprints.get(idx).is_some_and(|fp| {
                        fp.spec == *spec && fp.tunnel_if == want_if
                    })
                });
                if unchanged {
                    let entries: Vec<(usize, NodeEntrance)> =
                        cur.entrances.iter().map(|(&idx, ent)| (idx, ent.clone())).collect();
                    state.specs = specs;
                    state.unavailable.clear();
                    for (idx, ent) in entries {
                        routing.set_managed_ready_entrance(idx, ent);
                    }
                    return;
                }
            }
        }

        state.specs = specs.clone();
        state.desired_rev = state.desired_rev.wrapping_add(1);
        let rev = state.desired_rev;
        drop(state);

        self.spawn_reconcile(rev, specs, routing, resolver, tunnel_if);
    }

    pub fn physical_network_lost(&self, routing: &Arc<Routing>) {
        let mut state = self.inner.lock().unwrap();
        state.path_ready = false;
        state.desired_rev = state.desired_rev.wrapping_add(1);
        state.tunnel_until.clear();
        let keys: Vec<usize> = state.specs.keys().copied().collect();
        for idx in keys {
            let msg = "本地网络暂不可用，等待恢复…".to_owned();
            state.unavailable.insert(idx, msg.clone());
            routing.set_managed_unavailable(idx, msg);
        }
        if let Some(old) = state.current.take() {
            old.stop_monitor.store(true, Ordering::Release);
            if let Some(lease) = old.lease {
                lease.terminate_now();
            }
        }
    }

    pub fn network_changed(&self) {
        let mut state = self.inner.lock().unwrap();
        state.tunnel_until.clear();
    }

    pub fn begin_handover(&self) {
        let (token, inner) = {
            let mut state = self.inner.lock().unwrap();
            if state.current.is_none() {
                return;
            }
            state.handover_token = state.handover_token.wrapping_add(1);
            (state.handover_token, self.inner.clone())
        };
        std::thread::Builder::new()
            .name("ac-proxy-handover".into())
            .spawn(move || {
                std::thread::sleep(HANDOVER_GRACE);
                let mut state = inner.lock().unwrap();
                if state.handover_token != token {
                    return;
                }
                state.desired_rev = state.desired_rev.wrapping_add(1);
                state.specs.clear();
                state.unavailable.clear();
                state.tunnel_until.clear();
                if let Some(old) = state.current.take() {
                    old.stop_monitor.store(true, Ordering::Release);
                    if let Some(lease) = old.lease {
                        lease.terminate_now();
                    }
                }
            })
            .ok();
    }

    pub fn stop_all(&self) {
        let mut state = self.inner.lock().unwrap();
        state.handover_token = state.handover_token.wrapping_add(1);
        state.desired_rev = state.desired_rev.wrapping_add(1);
        state.specs.clear();
        state.unavailable.clear();
        state.tunnel_until.clear();
        state.backoff_step = 0;
        if let Some(old) = state.current.take() {
            old.stop_monitor.store(true, Ordering::Release);
            if let Some(lease) = old.lease {
                lease.terminate_now();
            }
        }
    }

    pub fn prefer_tunnel(&self, index: usize) -> bool {
        self.inner
            .lock()
            .unwrap()
            .tunnel_until
            .get(&index)
            .is_some_and(|until| Instant::now() < *until)
    }

    pub fn mark_tunnel_succeeded(&self, index: usize) {
        self.inner
            .lock()
            .unwrap()
            .tunnel_until
            .insert(index, Instant::now() + TUNNEL_PREFER_FOR);
    }

    pub fn clear_tunnel_preference(&self, index: usize) {
        self.inner.lock().unwrap().tunnel_until.remove(&index);
    }

    pub fn active_resolver(&self) -> Option<HostResolver> {
        self.inner.lock().unwrap().resolver.clone()
    }

    pub(super) fn running_entrances_for(&self, health_key: &str) -> Option<(Server, Option<Server>, bool)> {
        let wanted = health_key.replace('-', "").to_ascii_lowercase();
        let state = self.inner.lock().unwrap();
        let routing = state.routing.as_ref()?;
        let table = routing.table();
        let idx = table.index_for_health_key(&wanted)?;
        let cur = state.current.as_ref()?;
        let ent = cur.entrances.get(&idx)?;
        let prefer_tunnel = state
            .tunnel_until
            .get(&idx)
            .is_some_and(|until| Instant::now() < *until);
        Some((ent.local.clone(), ent.tunnel.clone(), prefer_tunnel))
    }

    pub(super) fn unavailable_reason_for(&self, health_key: &str) -> Option<String> {
        let wanted = health_key.replace('-', "").to_ascii_lowercase();
        let state = self.inner.lock().unwrap();
        let routing = state.routing.as_ref()?;
        let idx = routing.table().index_for_health_key(&wanted)?;
        state.unavailable.get(&idx).cloned()
    }

    fn spawn_reconcile(
        &self,
        rev: u64,
        specs: BTreeMap<usize, ManagedSpec>,
        routing: Arc<Routing>,
        resolver: Option<HostResolver>,
        tunnel_if: Option<String>,
    ) {
        let inner = self.inner.clone();
        let gen_id = self.next_gen.fetch_add(1, Ordering::AcqRel);
        std::thread::Builder::new()
            .name("ac-proxy-reconcile".into())
            .spawn(move || {
                reconcile_worker(inner, rev, gen_id, specs, routing, resolver, tunnel_if);
            })
            .ok();
    }

    pub fn running_socks_for(&self, spec: &ManagedSpec) -> Option<Server> {
        let state = self.inner.lock().unwrap();
        if !state.path_ready {
            return None;
        }
        let cur = state.current.as_ref()?;
        let (&idx, _) = cur.fingerprints.iter().find(|(_, fp)| fp.spec == *spec)?;
        cur.entrances.get(&idx).map(|ent| ent.local.clone())
    }

    pub fn running_process_count(&self) -> usize {
        let state = self.inner.lock().unwrap();
        state
            .current
            .as_ref()
            .and_then(|c| c.lease.as_ref())
            .filter(|l| l.is_alive())
            .map_or(0, |_| 1)
    }

    pub fn engine_status(&self) -> (bool, usize) {
        let state = self.inner.lock().unwrap();
        let running = state
            .current
            .as_ref()
            .and_then(|c| c.lease.as_ref())
            .is_some_and(|l| l.is_alive());
        let nodes = state.current.as_ref().map_or(0, |c| c.entrances.len());
        (running, nodes)
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn set_test_tunnel_if(&self, iface: Option<String>) {
        self.inner.lock().unwrap().test_tunnel_if = iface;
    }
}

fn reconcile_worker(
    inner: Arc<Mutex<ManagerInner>>,
    rev: u64,
    gen_id: u64,
    specs: BTreeMap<usize, ManagedSpec>,
    routing: Arc<Routing>,
    resolver: Option<HostResolver>,
    tunnel_if: Option<String>,
) {
    let is_stale = || {
        let state = inner.lock().unwrap();
        state.desired_rev != rev || !state.path_ready
    };
    if is_stale() {
        return;
    }

    let bin = match process::resolve_verified_binary() {
        Ok(b) => b,
        Err(reason) => {
            let mut state = inner.lock().unwrap();
            if state.desired_rev != rev {
                return;
            }
            for &idx in specs.keys() {
                state.unavailable.insert(idx, reason.to_owned());
                routing.set_managed_unavailable(idx, reason.to_owned());
            }
            log_folded(0, reason);
            return;
        }
    };

    // Resolve every node independently so a bad node never prevents healthy
    // nodes in the same process from starting (spec §3).
    let mut fingerprints: BTreeMap<usize, NodeFingerprint> = BTreeMap::new();
    let mut bad_nodes: HashMap<usize, String> = HashMap::new();
    for (idx, spec) in &specs {
        if is_stale() {
            return;
        }
        match resolve_host_ipv4(spec.host(), resolver.as_ref()) {
            Some(ip) => {
                let want_if = spec.allows_via_cisco().then(|| tunnel_if.clone()).flatten();
                fingerprints.insert(
                    *idx,
                    NodeFingerprint { spec: spec.clone(), resolved_ip: ip, tunnel_if: want_if },
                );
            }
            None => {
                let reason = "解析不了代理服务器地址".to_owned();
                bad_nodes.insert(*idx, reason.clone());
                log_folded(*idx, &reason);
            }
        }
    }

    if is_stale() {
        return;
    }

    // If all nodes resolved to the exact same fingerprints as the live
    // generation (e.g., DNS returned the same IP), keep the live generation!
    {
        let mut state = inner.lock().unwrap();
        if state.desired_rev != rev {
            return;
        }
        for (&idx, reason) in &bad_nodes {
            state.unavailable.insert(idx, reason.clone());
            routing.set_managed_unavailable(idx, reason.clone());
        }
        if fingerprints.is_empty() {
            if let Some(old) = state.current.take() {
                old.stop_monitor.store(true, Ordering::Release);
                if let Some(lease) = old.lease {
                    lease.terminate_now();
                }
            }
            return;
        }
        if let Some(cur) = &state.current {
            if cur.fingerprints == fingerprints {
                let entries: Vec<(usize, NodeEntrance)> =
                    cur.entrances.iter().map(|(&idx, ent)| (idx, ent.clone())).collect();
                for (idx, ent) in entries {
                    state.unavailable.remove(&idx);
                    routing.set_managed_ready_entrance(idx, ent);
                }
                return;
            }
        }
    }

    // Start the new shared process with up to 3 attempts on port conflict.
    let ids = process::nobody_ids();
    let mut last_fail: &'static str = "代理组件未能启动";
    let mut started: Option<(
        Arc<GenerationLease>,
        HashMap<usize, NodeEntrance>,
        Arc<Mutex<Option<&'static str>>>,
    )> = None;

    for _attempt in 0..3 {
        if is_stale() {
            return;
        }
        let entrance_count: usize = fingerprints
            .values()
            .map(|fp| if fp.tunnel_if.is_some() { 2 } else { 1 })
            .sum();
        let Ok(ports) = process::free_loopback_ports(entrance_count) else {
            last_fail = "无法分配本机回环端口";
            break;
        };
        let mut port_iter = ports.into_iter();
        let mut built = Vec::with_capacity(entrance_count);
        let mut verify_list = Vec::with_capacity(entrance_count);
        let mut index_layout: Vec<(usize, Server, Option<Server>, Ipv4Addr, String)> = Vec::new();
        let mut cred_ok = true;

        for (&idx, fp) in &fingerprints {
            let (Ok(u1), Ok(p1)) = (process::random_hex(8), process::random_hex(16)) else {
                cred_ok = false;
                break;
            };
            let local_port = port_iter.next().unwrap();
            built.push(BuiltEntrance {
                inbound_tag: format!("in-{idx}-local"),
                outbound_tag: format!("out-{idx}-local"),
                listen_port: local_port,
                username: u1.clone(),
                password: p1.clone(),
                resolved_ip: fp.resolved_ip,
                bind_interface: None,
                spec: fp.spec.clone(),
            });
            verify_list.push((local_port, u1.clone(), p1.clone()));
            let local_server = Server {
                kind: Kind::Socks5,
                host: Ipv4Addr::LOCALHOST.to_string(),
                port: local_port,
                auth: Some((u1, p1)),
            };

            let tunnel_server = if let Some(iface) = &fp.tunnel_if {
                let (Ok(u2), Ok(p2)) = (process::random_hex(8), process::random_hex(16)) else {
                    cred_ok = false;
                    break;
                };
                let tun_port = port_iter.next().unwrap();
                built.push(BuiltEntrance {
                    inbound_tag: format!("in-{idx}-tunnel"),
                    outbound_tag: format!("out-{idx}-tunnel"),
                    listen_port: tun_port,
                    username: u2.clone(),
                    password: p2.clone(),
                    resolved_ip: fp.resolved_ip,
                    bind_interface: Some(iface.clone()),
                    spec: fp.spec.clone(),
                });
                verify_list.push((tun_port, u2.clone(), p2.clone()));
                Some(Server {
                    kind: Kind::Socks5,
                    host: Ipv4Addr::LOCALHOST.to_string(),
                    port: tun_port,
                    auth: Some((u2, p2)),
                })
            } else {
                None
            };
            index_layout.push((idx, local_server, tunnel_server, fp.resolved_ip, fp.spec.port_spec()));
        }

        if !cred_ok {
            last_fail = "无法生成随机凭据";
            break;
        }

        let config_json = build_engine_config(&built);
        let mut child = match process::spawn_engine(&bin, &config_json, ids) {
            Ok(c) => c,
            Err(_) => {
                last_fail = "无法启动代理组件";
                break;
            }
        };
        let last_err = Arc::new(Mutex::new(None));
        if let Some(stderr) = child.stderr.take() {
            process::drain_stderr(stderr, last_err.clone());
        }
        let lease = GenerationLease::new(gen_id, child);
        match process::verify_entrances_ready(&lease, &verify_list, &last_err, Duration::from_secs(5)) {
            Ok(()) => {
                let mut entrances = HashMap::new();
                for (idx, local, tunnel, ip, ports) in index_layout {
                    entrances.insert(
                        idx,
                        NodeEntrance { local, tunnel, server_ip: ip, ports, lease: lease.clone() },
                    );
                }
                started = Some((lease, entrances, last_err));
                break;
            }
            Err("port-conflict") => {
                lease.terminate_now();
                last_fail = "代理组件端口冲突";
                continue;
            }
            Err(reason) => {
                lease.terminate_now();
                last_fail = reason;
                break;
            }
        }
    }

    let Some((lease, entrances, last_err)) = started else {
        let retry_delay = {
            let mut state = inner.lock().unwrap();
            if state.desired_rev != rev {
                return;
            }
            for &idx in fingerprints.keys() {
                state.unavailable.insert(idx, last_fail.to_owned());
                routing.set_managed_unavailable(idx, last_fail.to_owned());
            }
            log_folded(0, last_fail);
            let secs = BACKOFF_SECS[state.backoff_step.min(BACKOFF_SECS.len() - 1)];
            state.backoff_step = (state.backoff_step + 1).min(BACKOFF_SECS.len() - 1);
            Duration::from_secs(secs)
        };
        schedule_retry(inner, rev, retry_delay, specs, routing, resolver, tunnel_if);
        return;
    };

    // Atomically install the new generation. Old generation's lease is dropped
    // from ManagerInner; if no in-flight streams hold a clone of its Arc, the
    // old process terminates immediately; otherwise it retires when its last
    // unchanged stream finishes (spec §3).
    let stop_monitor = Arc::new(AtomicBool::new(false));
    {
        let mut state = inner.lock().unwrap();
        if state.desired_rev != rev || !state.path_ready {
            lease.terminate_now();
            return;
        }
        state.backoff_step = 0;
        let old = state.current.replace(LiveGeneration {
            generation: gen_id,
            fingerprints: fingerprints.clone(),
            entrances: entrances.clone(),
            lease: Some(lease.clone()),
            stop_monitor: stop_monitor.clone(),
        });
        if let Some(old) = old {
            old.stop_monitor.store(true, Ordering::Release);
            // Only keep old lease alive via in-flight stream Arc clones if at least
            // one unchanged node existed; otherwise force immediate shutdown.
            let any_unchanged = old.fingerprints.iter().any(|(idx, old_fp)| {
                fingerprints.get(idx) == Some(old_fp)
            });
            if !any_unchanged {
                if let Some(old_lease) = old.lease {
                    old_lease.terminate_now();
                }
            }
        }
        for (&idx, ent) in &entrances {
            state.unavailable.remove(&idx);
            routing.set_managed_ready_entrance(idx, ent.clone());
        }
    }

    // Monitor the shared process for unexpected exit; on crash, immediately
    // revoke all nodes in this generation and schedule backoff restart.
    let mon_inner = inner.clone();
    std::thread::Builder::new()
        .name("ac-proxy-watch".into())
        .spawn(move || {
            loop {
                if stop_monitor.load(Ordering::Acquire) {
                    return;
                }
                if lease.try_exited().is_some() {
                    let retry = {
                        let mut state = mon_inner.lock().unwrap();
                        let still_current = state
                            .current
                            .as_ref()
                            .is_some_and(|c| c.generation == gen_id);
                        if !still_current || state.desired_rev != rev || !state.path_ready {
                            return;
                        }
                        state.current = None;
                        state.tunnel_until.clear();
                        let reason = last_err
                            .lock()
                            .unwrap()
                            .unwrap_or("代理组件意外退出，正在重启");
                        let keys: Vec<usize> = state.specs.keys().copied().collect();
                        for idx in keys {
                            state.unavailable.insert(idx, reason.to_owned());
                            routing.set_managed_unavailable(idx, reason.to_owned());
                        }
                        log_folded(0, reason);
                        let secs = BACKOFF_SECS[state.backoff_step.min(BACKOFF_SECS.len() - 1)];
                        state.backoff_step = (state.backoff_step + 1).min(BACKOFF_SECS.len() - 1);
                        (Duration::from_secs(secs), state.specs.clone(), state.resolver.clone())
                    };
                    schedule_retry(
                        mon_inner,
                        rev,
                        retry.0,
                        retry.1,
                        routing,
                        retry.2,
                        tunnel_if,
                    );
                    return;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        })
        .ok();
}

fn schedule_retry(
    inner: Arc<Mutex<ManagerInner>>,
    rev: u64,
    delay: Duration,
    specs: BTreeMap<usize, ManagedSpec>,
    routing: Arc<Routing>,
    resolver: Option<HostResolver>,
    tunnel_if: Option<String>,
) {
    std::thread::Builder::new()
        .name("ac-proxy-retry".into())
        .spawn(move || {
            let deadline = Instant::now() + delay;
            while Instant::now() < deadline {
                if inner.lock().unwrap().desired_rev != rev {
                    return;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            let gen_id = shared().next_gen.fetch_add(1, Ordering::AcqRel);
            reconcile_worker(inner, rev, gen_id, specs, routing, resolver, tunnel_if);
        })
        .ok();
}
