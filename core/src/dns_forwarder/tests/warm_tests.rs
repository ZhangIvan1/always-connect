use super::*;

fn warm_forwarder(answer_ip: [u8; 4], via: &[String]) -> (Forwarder, Arc<AtomicUsize>) {
    let (local, seen) = fake_udp(answer_ip, false);
    let server = format!("127.0.0.1:{local}");
    let forwarder = Forwarder::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), 53, Duration::from_secs(1), vec![],
        // As proxy-only mode: the local network answers every unproxied name.
        Upstreams { tunnel: vec![server.clone()], local: vec![server], physical_if: Some(loopback_interface().into()),
            tunnel_if: Some(loopback_interface().into()) }, None);
    let sites = crate::egress_gate::ProtectedSites::new(&[crate::egress_gate::SiteGroup { id: 1, sites: vec!["guarded.example".into()] }]);
    forwarder.set_parsed_rules(SplitRules::new(&Vec::<String>::new()).with_protection(Some(Arc::new(sites))));
    let mut lines = vec!["proxy:0 socks5 127.0.0.1 1080".to_owned()];
    lines.extend(via.iter().map(|rule| format!("via:0:{rule}")));
    forwarder.set_proxy(Some(crate::split_proxy::Routing::new(crate::split_proxy::Table::parse(&lines))));
    (forwarder, seen)
}

fn wait_warm(forwarder: &Forwarder) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !forwarder.warm_idle() {
        assert!(Instant::now() < deadline, "warming did not finish");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn proxy_start_learns_whole_names_so_old_connections_can_be_recognised() {
    // §93.3: a connection opened while the proxy was off went by the
    // system's DNS; this fresh forwarder cannot name its address yet.
    let address = Ipv4Addr::new(192, 0, 2, 44);
    let rules = ["full:whole.example", "domain:suffix.example", "keyword:pattern", "regexp:^re\\.example$",
                 "guarded.example"].map(str::to_owned);
    let (forwarder, seen) = warm_forwarder(address.octets(), &rules);
    let inner = forwarder.inner();
    assert!(!inner.reroute_intent(address).relay, "unknown before warming");

    forwarder.warm_proxy_names();
    wait_warm(&forwarder);
    // The whole name and the suffix rule's apex; never patterns, and never
    // an exit-protected name, which keeps its own DNS.
    assert_eq!(seen.load(Ordering::SeqCst), 2);
    assert!(inner.reroute_intent(address).relay, "the old direct connection now belongs to a proxied site");
    let known = forwarder.name_for(address).unwrap();
    assert!(known == "whole.example" || known == "suffix.example", "{known}");

    // A rule change asks only for names not asked in this session.
    forwarder.warm_proxy_names();
    wait_warm(&forwarder);
    assert_eq!(seen.load(Ordering::SeqCst), 2);
}

#[test]
fn proxy_start_warms_at_most_the_limit_and_nothing_once_stopped() {
    let rules: Vec<String> = (0..warm::WARM_LIMIT + 6).map(|n| format!("full:site{n}.example")).collect();
    let (forwarder, seen) = warm_forwarder([192, 0, 2, 45], &rules);
    forwarder.warm_proxy_names();
    wait_warm(&forwarder);
    assert_eq!(seen.load(Ordering::SeqCst), warm::WARM_LIMIT);

    let (stopped, idle) = warm_forwarder([192, 0, 2, 46], &rules[..3]);
    stopped.stop();
    stopped.warm_proxy_names();
    wait_warm(&stopped);
    assert_eq!(idle.load(Ordering::SeqCst), 0, "a stopped forwarder asks nothing");
}

