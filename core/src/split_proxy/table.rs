//! Parsed proxy list and rule-matching table (`Table`), including ordered
//! failover chains (DESIGN §六十九, §一百一十七, §一百二十二).

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::Arc;

use crate::dns_forwarder::{cidr_range, SplitRules};

use super::{ManagedSpec, Server, MAX_PROXIES};

fn proxy_index(text: &str) -> Option<usize> {
    text.parse::<usize>().ok().filter(|n| *n < MAX_PROXIES)
}

pub(super) fn parse_health_key(text: &str) -> Option<u128> {
    if text.len() != 36 { return None; }
    u128::from_str_radix(&text.replace('-', ""), 16).ok()
}

/// The proxies and their rules, in the App's order: the first proxy whose
/// rules match takes the site.
#[derive(Default, Debug)]
pub struct Table {
    /// None: declared badly, not at all, or managed by the shared proxy engine.
    /// Its sites are refused unless a managed local backend is registered.
    pub(super) servers: Vec<Option<Server>>,
    /// Managed sing-box proxies (Trojan, Hysteria2, VLESS-Reality, AnyTLS,
    /// SS2022, TUIC, VMess-WS), keyed by the App's proxy index.
    pub(super) managed: BTreeMap<usize, Arc<ManagedSpec>>,
    /// Proxy n's backup when n cannot be reached (spec/trojan-proxy.md §4.2).
    pub(super) fallbacks: BTreeMap<usize, usize>,
    pub(super) health_keys: BTreeMap<usize, u128>,
    pub(super) dns: BTreeMap<usize, Arc<crate::rule_dns::Policy>>,
    pub(super) groups: Vec<(usize, SplitRules)>,
    /// Networks the user wrote, routed here for connections by address.
    pub(super) networks: Vec<(usize, String, (u32, u32))>,
}

impl Table {
    pub fn parse<S: AsRef<str>>(list: &[S]) -> Table {
        let mut servers: BTreeMap<usize, Option<Server>> = BTreeMap::new();
        let mut managed: BTreeMap<usize, Arc<ManagedSpec>> = BTreeMap::new();
        let mut fallbacks: BTreeMap<usize, usize> = BTreeMap::new();
        let mut rules: BTreeMap<usize, Vec<String>> = BTreeMap::new();
        let mut networks = Vec::new();
        let mut health_keys = BTreeMap::new();
        let mut dns = BTreeMap::new();
        for raw in list {
            let line = raw.as_ref().trim();
            if let Some(rest) = line.strip_prefix("proxy:") {
                let (index, server) = rest.split_once(' ').unwrap_or((rest, ""));
                if let Some(n) = proxy_index(index) {
                    managed.remove(&n);
                    if let Some(spec) = ManagedSpec::parse_rule_line(server) {
                        servers.insert(n, None);
                        managed.insert(n, Arc::new(spec));
                    } else {
                        servers.insert(n, Server::parse(server));
                    }
                }
            } else if let Some(rest) = line.strip_prefix("fallback:") {
                if let Some((n, m)) = rest.split_once(':').and_then(|(n, m)| Some((proxy_index(n)?, proxy_index(m.trim())?))) {
                    if n != m { fallbacks.insert(n, m); }
                }
            } else if let Some(rest) = line.strip_prefix("proxyhealth:") {
                if let Some((index, key)) = rest.split_once(' ') {
                    if let (Some(n), Some(key)) = (proxy_index(index), parse_health_key(key)) {
                        health_keys.insert(n, key);
                    }
                }
            } else if let Some(rest) = line.strip_prefix("proxydns:") {
                if let Some((index, config)) = rest.split_once(' ') {
                    if let (Some(index), Ok(config)) = (proxy_index(index), serde_json::from_str::<crate::rule_dns::Config>(config)) {
                        if let Some(policy) = config.compile() { dns.insert(index, Arc::new(policy)); }
                    }
                }
            } else if let Some(rest) = line.strip_prefix("vianet:") {
                if let Some((n, cidr)) = rest.split_once(':').and_then(|(i, c)| Some((proxy_index(i)?, c))) {
                    if crate::direct_routes::is_network(cidr) && cidr_range(cidr).is_some() {
                        networks.push((n, cidr.to_owned()));
                        rules.entry(n).or_default().push(format!("ipcidr:{cidr}"));
                    }
                }
            } else if let Some(rest) = line.strip_prefix("via:") {
                if let Some((n, rule)) = rest.split_once(':').and_then(|(i, r)| Some((proxy_index(i)?, r))) {
                    rules.entry(n).or_default().push(rule.to_owned());
                }
            }
        }
        let size = servers.keys().chain(rules.keys()).max().map_or(0, |n| n + 1);
        let groups: Vec<_> = rules.into_iter().map(|(n, list)| (n, SplitRules::new(&list))).collect();
        let mut routed = Vec::new();
        for (index, matcher) in &groups {
            let written = networks.iter().filter(|(n, _)| n == index).map(|(_, cidr)| cidr.as_str());
            routed.extend(matcher.effective_networks(written).into_iter()
                .filter_map(|cidr| {
                    let range = cidr_range(&cidr)?;
                    Some((*index, cidr, range))
                }));
        }
        // One step only: a backup that has a backup itself is used as is,
        // and a pair pointing at each other keeps neither (no loops).
        let pairs = fallbacks.clone();
        fallbacks.retain(|n, m| pairs.get(m) != Some(n));
        let mut table = Table { servers: vec![None; size], managed, fallbacks, health_keys, dns, groups, networks: routed };
        for (n, server) in servers { table.servers[n] = server; }
        table
    }

    pub fn managed_specs(&self) -> BTreeMap<usize, ManagedSpec> {
        self.managed.iter().map(|(&idx, spec)| (idx, (**spec).clone())).collect()
    }

    /// Managed proxies actually referenced by at least one rule group or by an
    /// active proxy's one-hop fallback (unreferenced declarations never spawn).
    pub fn active_managed_specs(&self) -> BTreeMap<usize, ManagedSpec> {
        let mut active = std::collections::HashSet::new();
        for (idx, _) in &self.groups {
            active.insert(*idx);
            if let Some(backup) = self.fallback(*idx) {
                active.insert(backup);
            }
        }
        self.managed
            .iter()
            .filter(|(idx, _)| active.contains(idx))
            .map(|(&idx, spec)| (idx, (**spec).clone()))
            .collect()
    }

    pub(crate) fn index_for_health_key(&self, hex_lower: &str) -> Option<usize> {
        let key = u128::from_str_radix(hex_lower, 16).ok()?;
        self.health_keys.iter().find_map(|(&idx, &v)| (v == key).then_some(idx))
    }

    /// Proxy n's backup (§4.2), if it names a proxy that exists.
    pub(crate) fn fallback(&self, n: usize) -> Option<usize> {
        self.fallbacks.get(&n).copied().filter(|m| self.declared(*m))
    }

    /// The proxies to try for a site, best first (DESIGN §一百二十二): the
    /// one whose rules take it, its own backup, then every later proxy whose
    /// rules also match the site, in the App's order, each with its backup.
    pub(super) fn chain(&self, first: usize, also: impl IntoIterator<Item = usize>) -> Vec<usize> {
        let mut chain = Vec::new();
        for n in std::iter::once(first).chain(also) {
            for m in std::iter::once(Some(n)).chain(std::iter::once(self.fallback(n))).flatten() {
                if !chain.contains(&m) { chain.push(m); }
            }
        }
        chain
    }

    /// Every proxy whose rules take this name (and these addresses), in order.
    pub(super) fn matching(&self, name: &str, addresses: &[Ipv4Addr], include_address_rules: bool) -> Vec<usize> {
        self.groups.iter().filter(|(_, rules)| {
            let by_name = rules.matches_name(name)
                && !addresses.iter().any(|ip| rules.excludes_ip(*ip))
                && (!rules.has_ip_exceptions() || !addresses.is_empty());
            let by_address = include_address_rules && rules.has_ranges() && !rules.excludes_name(name)
                && !addresses.iter().any(|ip| rules.excludes_ip(*ip))
                && addresses.iter().any(|ip| rules.contains(*ip));
            by_name || by_address
        }).map(|(n, _)| *n).collect()
    }

    /// The chain for a name: the proxy that takes it first, then the others.
    pub(super) fn name_chain(&self, name: &str, addresses: &[Ipv4Addr], include_address_rules: bool) -> Option<Vec<usize>> {
        let first = self.route_target(name, addresses, include_address_rules)?;
        Some(self.chain(first, self.matching(name, addresses, include_address_rules)))
    }

    /// The chain for a connection made straight to `ip`: the networks the
    /// user wrote, in the App's order.
    pub(super) fn ip_chain(&self, ip: Ipv4Addr) -> Option<Vec<usize>> {
        let v = u32::from(ip);
        let all: Vec<usize> = self.networks.iter().filter(|(_, _, (lo, hi))| *lo <= v && v <= *hi).map(|(n, _, _)| *n).collect();
        let first = *all.first()?;
        Some(self.chain(first, all))
    }

    /// Whether proxy n is declared (any kind), valid or not.
    fn declared(&self, n: usize) -> bool {
        self.server(n).is_some() || self.managed.contains_key(&n)
    }

    pub fn is_empty(&self) -> bool { self.groups.is_empty() }

    /// The proxy rules' whole names, each once, in rule order (§93.3).
    pub(crate) fn exact_names(&self) -> Vec<String> {
        let mut seen = std::collections::HashSet::new();
        self.groups.iter().flat_map(|(_, rules)| rules.exact_names())
            .filter(|name| seen.insert(*name)).map(str::to_owned).collect()
    }

    /// Which proxy takes `name` by its name rules (trimmed, lowercased).
    pub(super) fn named_route(&self, name: &str, addresses: &[Ipv4Addr]) -> Option<(usize, bool)> {
        self.groups.iter().find(|(_, rules)| rules.matches_name(name)
            && !addresses.iter().any(|ip| rules.excludes_ip(*ip)))
            .map(|(n, rules)| (*n, rules.has_ip_exceptions()))
    }

    pub(crate) fn check_proxies(&self) -> Vec<usize> {
        self.groups.iter().map(|(index, _)| *index).collect()
    }

    pub(crate) fn dns_policies(&self) -> impl Iterator<Item = (usize, Arc<crate::rule_dns::Policy>)> + '_ {
        self.groups.iter().filter_map(|(index, _)| self.dns.get(index).map(|policy| (*index, policy.clone())))
    }

    pub(super) fn dns_for_name(&self, name: &str) -> Option<(usize, &Arc<crate::rule_dns::Policy>)> {
        if self.dns.is_empty() { return None; }
        let (index, needs_addresses) = self.named_route(name, &[])?;
        if needs_addresses { return None; }
        Some((index, self.dns.get(&index)?))
    }

    pub(crate) fn needs_dns_to_route(&self, name: &str) -> bool {
        match self.named_route(name, &[]) {
            Some((_, needs_addresses)) => needs_addresses,
            None => self.groups.iter().any(|(_, rules)| rules.has_ranges() && !rules.excludes_name(name)),
        }
    }

    #[cfg(test)]
    pub(super) fn route_name(&self, name: &str) -> Option<usize> {
        self.named_route(name, &[]).map(|(n, _)| n)
    }

    /// Which proxy takes a name whose answer holds these addresses.
    pub(super) fn route_addresses(&self, name: &str, addresses: &[Ipv4Addr]) -> Option<usize> {
        self.groups.iter().find(|(_, rules)| rules.has_ranges() && !rules.excludes_name(name)
            && !addresses.iter().any(|ip| rules.excludes_ip(*ip))
            && addresses.iter().any(|ip| rules.contains(*ip))).map(|(n, _)| *n)
    }

    pub(super) fn route_target(&self, name: &str, addresses: &[Ipv4Addr], include_address_rules: bool) -> Option<usize> {
        self.named_route(name, addresses)
            .filter(|(_, needs_addresses)| !needs_addresses || !addresses.is_empty())
            .map(|(n, _)| n)
            .or_else(|| include_address_rules.then(|| self.route_addresses(name, addresses)).flatten())
    }

    /// Which proxy takes a connection made straight to `ip` (only the
    /// networks the user wrote are routed here).
    pub(crate) fn route_ip(&self, ip: Ipv4Addr) -> Option<usize> {
        let v = u32::from(ip);
        self.networks.iter().find(|(_, _, (lo, hi))| *lo <= v && v <= *hi).map(|(n, _, _)| *n)
    }

    pub(crate) fn server(&self, n: usize) -> Option<&Server> {
        self.servers.get(n).and_then(Option::as_ref)
    }

    /// The networks to route to this service, in order, without repeats.
    pub fn networks(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for (_, cidr, _) in &self.networks { if !out.contains(cidr) { out.push(cidr.clone()); } }
        out
    }

    /// The proxies' own servers written as IPv4 addresses (native and managed):
    /// never routed back here, even inside a written network.
    pub fn server_addresses(&self) -> Vec<Ipv4Addr> {
        let mut out: Vec<Ipv4Addr> = self.servers.iter().flatten().map(|s| s.host.as_str())
            .chain(self.managed.values().map(|s| s.host()))
            .filter_map(|host| host.parse().ok())
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Ports of proxies running on this Mac: their own connections come
    /// back here and must not be sent to them again.
    pub(super) fn local_ports(&self) -> Vec<u16> {
        let mut out: Vec<u16> = self.servers.iter().flatten()
            .filter(|s| s.host == "localhost" || s.host == "::1" || s.host.starts_with("127."))
            .map(|s| s.port).collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// UDP is redirected only when some proxy can carry it (SOCKS5 or managed protocols).
    pub fn carries_udp(&self) -> bool {
        self.servers.iter().flatten().any(|s| s.kind == super::Kind::Socks5) || !self.managed.is_empty()
    }
}
