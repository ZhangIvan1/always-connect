//! Real listener, rule matching, managed engine, reference server and origin.
//! Only delivery of the original destination by the virtual interface is mocked.
use super::*;

fn start(lines: &[String], expected: usize) -> Rig {
    let relay = rig(lines);
    let specs = relay.routing.table().active_managed_specs();
    assert_eq!(specs.len(), expected, "managed rules lost during parsing");
    let manager = managed::shared();
    manager.stop_all();
    manager.sync_on_path(specs, relay.routing.clone(), None, Some(("wifi", "router")), false);
    // Cold start with zero traffic must stay in zero-child Standby.
    assert_eq!(manager.running_process_count(), 0, "unused managed proxy must not eagerly spawn");
    relay
}

fn assert_closed(relay: &Rig, name: &str, origin: &Origin) {
    let before = origin.accepted.load(Ordering::SeqCst);
    let mut stream = relay.open(name, origin.address.port());
    let _ = stream.write_all(b"must not reach origin");
    match stream.read(&mut [0; 1]) {
        Ok(0) => {}
        Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {}
        _ => panic!("{name} must be rejected, not forwarded or left to time out"),
    }
    assert_eq!(origin.accepted.load(Ordering::SeqCst), before);
}

#[cfg(target_os = "macos")]
fn app_rules(manifest: &str, origin: &Origin) -> Vec<String> {
    let file = std::path::Path::new(manifest).with_file_name("app-rules.json");
    let mut sets: HashMap<String, Vec<String>> =
        serde_json::from_slice(&std::fs::read(file).expect("Swift fixture missing")).unwrap();
    let missing = sets.remove("missing").unwrap();
    let relay = start(&missing, 8);
    // The missing WSS path keeps its rule but has no dialable endpoint.
    assert_eq!(relay.routing.table().route_name("node8.interop.example"), Some(8));
    assert!(relay.routing.acquire_stream_endpoint(8).is_err());
    assert_closed(&relay, "node8.interop.example", origin);
    round_trip(&mut relay.open("node7.interop.example", origin.address.port()), "");
    assert_eq!(managed::shared().running_process_count(), 1);
    managed::shared().stop_all();
    eprintln!("PASS SGP-03 missing WSS credential refuses the node and leaves WS usable");
    let lines = sets.remove("saved").unwrap();
    let specs = Table::parse(&lines).managed_specs();
    let managed::ManagedSpec::Vless(vless) = &specs[&3] else { panic!("VLESS route missing") };
    assert_eq!(vless.short_id.as_deref(), Some("a1b2c3d4"), "VLESS shortID lost across Swift/Rust");
    let managed::ManagedSpec::Vmess(wss) = &specs[&8] else { panic!("WSS route missing") };
    assert!(wss.tls && wss.ws_path == "/interop-ws?ticket=fixture-only&sig=a%2Fb%3Dc");
    lines
}

pub(super) fn check_routes(_manifest: &str, _wire: Vec<String>, origin: &Origin) {
    // macOS sends the actual App output. Linux covers the same relay path
    // with the reference server's rules and has no dependency on Swift.
    #[cfg(target_os = "macos")]
    let lines = app_rules(_manifest, origin);
    #[cfg(not(target_os = "macos"))]
    let lines = {
        let mut lines = _wire;
        lines.extend(["fallback:0:2".to_string(), "via:0:full:switch.interop.example".to_string()]);
        lines
    };
    let manager = managed::shared();
    let port = origin.address.port();
    let relay = start(&lines, 9);
    let table = relay.routing.table();
    assert_eq!(table.fallback(0), Some(2));
    // First matching request starts the single shared process on demand.
    let first_t0 = Instant::now();
    let mut first_stream = relay.open("node0.interop.example", port);
    exchange(&mut first_stream, "").unwrap_or_else(|e| panic!("wrong or unavailable entrance 0: {e}"));
    let cold_ms = first_t0.elapsed().as_millis();
    assert!(cold_ms < 2500, "cold on-demand start took too long: {cold_ms}ms");
    drop(first_stream);
    assert_eq!(manager.running_process_count(), 1);
    let pid = manager.running_pid().expect("no engine");
    for n in 1..9 {
        let name = format!("node{n}.interop.example");
        assert_eq!(table.route_name(&name), Some(n));
        let mut stream = relay.open(&name, port);
        exchange(&mut stream, "").unwrap_or_else(|e| panic!("wrong or unavailable entrance {n}: {e}"));
        assert_eq!(manager.running_pid(), Some(pid));
    }
    eprintln!("PASS SGP-02 nine site rules reached their own reference inbounds through one process (cold_start={cold_ms}ms)");

    // SGP-06: Long-lived TCP + UDP streams MUST prevent idle retirement;
    // once all streams close, idle release retires the child back to 0 processes,
    // and the next TCP request transparently resumes with fast latency.
    manager.set_idle_release_for_test(Duration::from_millis(350));
    let mut long_lived = relay.open("node2.interop.example", port);
    round_trip(&mut long_lived, "");
    // Acquire an explicit active stream guard simulating an open UDP flow too.
    let (udp_socks, _, udp_guard) = relay.routing.acquire_stream_endpoint(0).expect("hy2 endpoint");
    let (_udp_ctrl, _udp_sock) = udp_associate(&udp_socks).expect("hy2 udp associate");
    let pid_before_idle = manager.running_pid().expect("running pid");
    std::thread::sleep(Duration::from_millis(700));
    assert_eq!(
        manager.running_pid(),
        Some(pid_before_idle),
        "idle reaper must never terminate while a long-lived TCP or UDP stream is active"
    );
    round_trip(&mut long_lived, "");
    // Release TCP first; UDP guard alone must still keep the engine alive.
    drop(long_lived);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(
        manager.running_pid(),
        Some(pid_before_idle),
        "idle reaper must never terminate while an active UDP flow holds a guard"
    );
    // Release the last active guard -> process must retire automatically.
    drop(_udp_sock);
    drop(_udp_ctrl);
    drop(udp_guard);
    let retire_deadline = Instant::now() + Duration::from_secs(4);
    while manager.running_process_count() != 0 {
        assert!(Instant::now() < retire_deadline, "idle engine did not retire to zero processes");
        std::thread::sleep(Duration::from_millis(25));
    }
    // Resume transparently after idle retirement and measure resume latency.
    let resume_t0 = Instant::now();
    let mut resumed = relay.open("node2.interop.example", port);
    round_trip(&mut resumed, "");
    let resume_ms = resume_t0.elapsed().as_millis();
    assert!(resume_ms < 2500, "post-idle resume took too long: {resume_ms}ms");
    let pid_after_resume = manager.running_pid().expect("resumed pid");
    assert_ne!(pid_after_resume, pid_before_idle);
    drop(resumed);
    manager.set_idle_release_for_test(Duration::from_secs(35));
    eprintln!("PASS SGP-06 long-lived TCP/UDP preserved across idle window, retired to 0 on idle, resumed in {resume_ms}ms");

    manager.stop_all();
    drop(relay);

    // Break only the primary's authentication. The reference server accepts
    // the switch name exclusively via Trojan, not via any other live node.
    let mut broken = lines.clone();
    let mut primary = table.managed_specs().remove(&0).unwrap();
    let managed::ManagedSpec::Hysteria2(hy) = &mut primary else { panic!("expected HY2") };
    hy.auth = "rejected-test-credential".into();
    let line = broken.iter_mut().find(|s| s.starts_with("proxy:0 ")).unwrap();
    *line = format!("proxy:0 {}", primary.to_rule_line());
    let relay = start(&broken, 9);
    let table = relay.routing.table();
    assert_eq!(relay.routing.using_fallback(&table, 0), None);
    let mut first = relay.open("switch.interop.example", port);
    round_trip(&mut first, "");
    assert_eq!(relay.routing.using_fallback(&table, 0), Some(2));
    let until = relay.routing.down.lock().unwrap()[&0];
    assert_eq!(FALLBACK_FOR, Duration::from_secs(60));
    round_trip(&mut relay.open("switch.interop.example", port), "");
    assert_eq!(relay.routing.down.lock().unwrap()[&0], until, "second request retried the failed primary");
    // A new request must fail when both are down, without killing other
    // nodes or an already established stream on the backup.
    relay.routing.set_managed_unavailable(0, "fixture offline".into());
    relay.routing.set_managed_unavailable(2, "fixture offline".into());
    assert_closed(&relay, "switch.interop.example", origin);
    round_trip(&mut first, "");
    round_trip(&mut relay.open("node4.interop.example", port), "");
    manager.stop_all();
    assert_eq!(manager.running_process_count(), 0);
    eprintln!("PASS TRJ-02 same-request HY2 to Trojan failover, stickiness and dual failure");
}
