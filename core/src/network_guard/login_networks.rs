//! What a login may reach besides the gateway (DESIGN.md §102.1).

use crate::direct_routes::{assigned_ipv4, attached_interfaces, attached_networks};
use crate::dns_forwarder::{cidr_range, SplitRules};
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

/// As last told by the App and the gateway.
#[derive(Default)]
pub(super) struct LoginNetworks {
    /// The static direct networks of the user's rules.
    pub(super) rules: Vec<String>,
    /// The private networks the gateway left out of the VPN (§28.5) in this
    /// connection. A drop keeps them open: a modem behind the home router is
    /// among them, and an outage is when its page is needed (§125.17).
    pub(super) gateway: Vec<String>,
    /// 本地局域网直连 is off, as far as the App's last list shows (§125.4).
    pub(super) lan_closed: bool,
}

impl LoginNetworks {
    /// The networks of the rules and, unless 本地局域网直连 is off, the
    /// network the Mac sits on and those the gateway left out.
    pub(super) fn on(&self, physical: &str) -> Vec<String> {
        if physical.is_empty() {
            return Vec::new();
        }
        let mut networks: BTreeSet<_> = self.rules.iter().cloned().collect();
        if !self.lan_closed {
            networks.extend(self.gateway.iter().cloned());
            networks.extend(own_networks(physical));
        }
        networks.into_iter().collect()
    }
}

fn own_networks(physical: &str) -> impl Iterator<Item = String> + '_ {
    attached_interfaces()
        .into_iter()
        .filter_map(move |(interface, (lo, hi))| {
            let (first, last) = (Ipv4Addr::from(lo), Ipv4Addr::from(hi));
            let prefix = (lo ^ hi).leading_zeros();
            (interface == physical && first.is_private() && last.is_private() && prefix >= 8)
                .then(|| format!("{first}/{prefix}"))
        })
}

/// Whether the App's list leaves the Mac's own network out: 本地局域网直连 is
/// off (§26.13). None without a network to tell by.
pub(super) fn lan_left_out(networks: &[String], own: &[u32]) -> Option<bool> {
    let ranges: Vec<_> = networks.iter().filter_map(|network| cidr_range(network)).collect();
    let covered = |ip: &u32| ranges.iter().any(|(lo, hi)| (lo..=hi).contains(&ip));
    (!own.is_empty()).then(|| !own.iter().any(covered))
}

/// The Mac's addresses on its wired and Wi-Fi networks.
pub(super) fn own_lan_addresses() -> Vec<u32> {
    let attached = attached_networks();
    let own = assigned_ipv4().unwrap_or_default().into_iter().map(u32::from);
    own.filter(|ip| attached.iter().any(|(lo, hi)| (lo..=hi).contains(&ip)))
        .collect()
}

pub(super) fn of_rules(text: &str) -> Vec<String> {
    // GeoIP entries in the DNS matcher do not denote static direct routes.
    let entries = text.lines().map(str::trim);
    let excepted = entries.clone().filter(|line| line.starts_with("except:ipcidr:"));
    let matcher = SplitRules::new(&excepted.collect::<Vec<_>>());
    let written = entries
        .filter_map(|line| line.strip_prefix("directnet:"))
        .filter(|cidr| cidr_range(cidr).is_some());
    let networks = matcher.effective_networks(written).into_iter().filter_map(|network| {
        let (lo, hi) = cidr_range(&network)?;
        Some(format!("{}/{}", Ipv4Addr::from(lo), (lo ^ hi).leading_zeros()))
    });
    networks.collect::<BTreeSet<_>>().into_iter().collect()
}
