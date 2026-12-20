//! Proxies are tried in the App's order when one cannot be reached
//! (DESIGN §一百二十二): a site goes to the first proxy whose rules take it,
//! then that proxy's backup, then each later proxy whose rules also match.
use super::*;

fn closed_port() -> u16 {
    let unused = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = unused.local_addr().unwrap().port();
    drop(unused);
    port
}

fn resolved(routing: &Routing, name: &str) -> ResolvedTarget {
    let table = routing.table();
    let chain = table.name_chain(name, &[], true).expect("a proxied name");
    let via = routing.resolve_chain_via(&table, &chain).unwrap();
    ResolvedTarget {
        target: Target::Name(name.into()),
        via,
        pin: None, resolved_ips: Vec::new(), chain,
    }
}

fn index(target: &ResolvedTarget) -> usize {
    match target.via {
        RouteVia::Proxy { index, .. } | RouteVia::ManagedStandby { index, .. } => index,
        RouteVia::Local => panic!("not a proxy"),
    }
}

#[test]
fn the_chain_is_every_matching_proxy_in_order_with_backups_after_their_proxy() {
    let table = Table::parse(&[
        "proxy:0 socks5 127.0.0.1 1", "via:0:domain:example.test",
        "proxy:1 socks5 127.0.0.1 2", "via:1:full:www.example.test", "fallback:1:3",
        "proxy:2 socks5 127.0.0.1 3", "via:2:domain:other.test",
        // Only a backup: no rules of its own.
        "proxy:3 socks5 127.0.0.1 4",
        // A later proxy whose exception leaves the site out is not tried.
        "proxy:4 socks5 127.0.0.1 5", "via:4:domain:example.test", "via:4:except:full:www.example.test",
    ]);
    assert_eq!(table.name_chain("www.example.test", &[], true), Some(vec![0, 1, 3]));
    assert_eq!(table.name_chain("api.example.test", &[], true), Some(vec![0, 4]));
    assert_eq!(table.name_chain("other.test", &[], true), Some(vec![2]));
    assert_eq!(table.name_chain("nothing.test", &[], true), None);
}

#[test]
fn networks_written_by_several_proxies_chain_in_order() {
    let table = Table::parse(&[
        "proxy:0 socks5 127.0.0.1 1", "vianet:0:198.51.100.0/24",
        "proxy:1 socks5 127.0.0.1 2", "vianet:1:198.51.100.0/25",
        "proxy:2 socks5 127.0.0.1 3", "vianet:2:203.0.113.0/24",
    ]);
    assert_eq!(table.ip_chain("198.51.100.9".parse().unwrap()), Some(vec![0, 1]));
    assert_eq!(table.ip_chain("198.51.100.200".parse().unwrap()), Some(vec![0]));
    assert_eq!(table.ip_chain("192.0.2.1".parse().unwrap()), None);
}

#[test]
fn a_failed_proxy_hands_the_site_to_the_next_one_and_is_skipped_for_a_minute() {
    let routing = Routing::new(Table::parse(&[
        "proxy:0 socks5 127.0.0.1 1", "via:0:domain:example.test",
        "proxy:1 socks5 127.0.0.1 2", "via:1:domain:example.test",
        "proxy:2 socks5 127.0.0.1 3", "via:2:domain:example.test",
    ]));
    let first = resolved(&routing, "www.example.test");
    assert_eq!(index(&first), 0);
    let second = routing.fail_over(&first).unwrap();
    assert_eq!(index(&second), 1);
    // New connections skip the failed proxy; the panel says so.
    assert_eq!(index(&resolved(&routing, "www.example.test")), 1);
    assert!(routing.skipped(0) && !routing.skipped(1));
    let third = routing.fail_over(&second).unwrap();
    assert_eq!(index(&third), 2);
    // The last one has nothing after it: refused, never direct or the VPN.
    assert!(routing.fail_over(&third).is_none());
    assert_eq!(index(&resolved(&routing, "www.example.test")), 2);
}

#[test]
fn with_every_proxy_down_the_first_is_tried_again() {
    let routing = Routing::new(Table::parse(&[
        "proxy:0 socks5 127.0.0.1 1", "via:0:domain:example.test",
        "proxy:1 socks5 127.0.0.1 2", "via:1:domain:example.test",
    ]));
    let first = resolved(&routing, "a.example.test");
    let second = routing.fail_over(&first).unwrap();
    assert!(routing.fail_over(&second).is_none());
    // 0 is marked down, 1 was the last: 1 is still usable and goes first.
    assert_eq!(index(&resolved(&routing, "a.example.test")), 1);
    routing.down.lock().unwrap().insert(1, Instant::now() + Duration::from_secs(60));
    assert_eq!(index(&resolved(&routing, "a.example.test")), 0);
}

#[test]
fn a_managed_proxy_that_is_not_ready_is_passed_over() {
    let routing = Routing::new(Table::parse(&[
        "proxy:0 socks5 127.0.0.1 1", "via:0:domain:example.test",
        "proxy:1 socks5 127.0.0.1 2", "via:1:domain:example.test",
    ]));
    routing.set_managed_unavailable(0, "UDP 出不去".into());
    assert_eq!(index(&resolved(&routing, "a.example.test")), 1);
    assert!(routing.skipped(0));
}

#[test]
fn a_connection_whose_first_two_proxies_do_not_answer_opens_through_the_third() {
    let site = origin();
    let third = socks_proxy(site.address, Behaviour::default());
    let (dead_a, dead_b) = (closed_port(), closed_port());
    let r = rig(&list(&[
        &format!("proxy:0 socks5 127.0.0.1 {dead_a}"), "via:0:domain:site.example",
        &format!("proxy:1 socks5 127.0.0.1 {dead_b}"), "via:1:domain:site.example",
        &format!("proxy:2 socks5 127.0.0.1 {}", third.port), "via:2:domain:site.example",
    ]));
    round_trip(&mut r.open("www.site.example", 443), "");
    assert_eq!(third.asked.recv_timeout(Duration::from_secs(5)).unwrap(), "www.site.example:443");
    // The next connection goes straight to the third for the next minute.
    round_trip(&mut r.open("api.site.example", 443), "");
    assert_eq!(third.asked.recv_timeout(Duration::from_secs(5)).unwrap(), "api.site.example:443");
    assert!(r.routing.skipped(0) && r.routing.skipped(1));
}

#[test]
fn a_site_only_one_proxy_takes_is_still_refused_when_it_is_down() {
    let site = origin();
    let other = socks_proxy(site.address, Behaviour::default());
    let r = rig(&list(&[
        &format!("proxy:0 socks5 127.0.0.1 {}", closed_port()), "via:0:domain:only.example",
        &format!("proxy:1 socks5 127.0.0.1 {}", other.port), "via:1:domain:else.example",
    ]));
    refused(r.open("www.only.example", 443));
    assert!(other.asked.try_recv().is_err(), "a proxy whose rules do not take the site is never used");
    assert_eq!(site.accepted.load(Ordering::SeqCst), 0);
}

#[test]
fn advancing_past_an_egress_refusal_does_not_mark_that_proxy_down() {
    let routing = Routing::new(Table::parse(&[
        "proxy:0 socks5 127.0.0.1 1", "via:0:domain:example.test",
        "proxy:1 socks5 127.0.0.1 2", "via:1:domain:example.test",
        "proxy:2 socks5 127.0.0.1 3", "via:2:domain:example.test",
    ]));
    let first = resolved(&routing, "a.example.test");
    let second = routing.advance_chain(&first, true).unwrap();
    assert_eq!(index(&second), 1);
    assert!(routing.skipped(0));
    let third = routing.advance_chain(&second, false).unwrap();
    assert_eq!(index(&third), 2);
    assert!(!routing.skipped(1), "a proxy skipped only for one site's egress stays usable for others");
}

#[test]
fn a_standby_managed_proxy_is_still_selected_in_order() {
    let routing = Routing::new(Table::parse(&[
        "proxy:0 socks5 127.0.0.1 1", "via:0:domain:example.test",
        "proxy:1 socks5 127.0.0.1 2", "via:1:domain:example.test",
    ]));
    routing.set_managed_unavailable(0, "UDP 出不去".into());
    routing.set_managed_standby(1);
    let picked = resolved(&routing, "a.example.test");
    assert_eq!(index(&picked), 1);
    assert!(matches!(picked.via, RouteVia::ManagedStandby { index: 1, .. }));
}
