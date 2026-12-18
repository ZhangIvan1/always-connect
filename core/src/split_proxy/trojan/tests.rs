use super::wire::{self, Address};
use super::*;
use crate::split_proxy::protocol::{socks5_connect, udp_associate, udp_unwrap, udp_wrap};
use crate::split_proxy::{Level, RouteVia, Routing, Table, Target};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

const PASSWORD: &str = "correct horse";

/// A self-signed server identity and the SHA-256 of its certificate.
fn identity() -> (native_tls::TlsAcceptor, String) {
    use std::process::Command;
    let work = tempfile::tempdir().unwrap();
    std::fs::write(work.path().join("test.cnf"), b"[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=extensions\n[dn]\nCN=trojan.example.com\n[extensions]\nsubjectAltName=DNS:trojan.example.com\nextendedKeyUsage=serverAuth\n").unwrap();
    let run = |args: &[&str]| {
        let result = crate::child_io::output(Command::new("openssl").args(args).current_dir(work.path())).unwrap();
        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    };
    run(&["req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
          "-keyout", "key.pem", "-out", "cert.pem", "-config", "test.cnf"]);
    run(&["pkcs12", "-export", "-inkey", "key.pem", "-in", "cert.pem", "-out", "identity.p12",
          "-passout", "pass:fixture", "-keypbe", "PBE-SHA1-3DES", "-certpbe", "PBE-SHA1-3DES", "-macalg", "sha1"]);
    let der = native_tls::Certificate::from_pem(&std::fs::read(work.path().join("cert.pem")).unwrap()).unwrap().to_der().unwrap();
    let pin = {
        use sha2::{Digest, Sha256};
        Sha256::digest(&der).iter().map(|b| format!("{b:02x}")).collect()
    };
    let identity = native_tls::Identity::from_pkcs12(&std::fs::read(work.path().join("identity.p12")).unwrap(), "fixture").unwrap();
    (native_tls::TlsAcceptor::new(identity).unwrap(), pin)
}

/// A stand-in Trojan server: checks the password like a real one (a
/// wrong one is answered as a web page), then echoes the stream (CONNECT)
/// or each UDP frame (UDP ASSOCIATE) back. Real sockets throughout.
fn server() -> (u16, String) {
    let (port, pin, _) = counted_server();
    (port, pin)
}

/// The stand-in server, and how many TCP connections it accepted.
fn counted_server() -> (u16, String, Arc<std::sync::atomic::AtomicUsize>) {
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = accepted.clone();
    let (acceptor, pin) = identity();
    let acceptor = Arc::new(acceptor);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let acceptor = acceptor.clone();
            std::thread::spawn(move || {
                let Ok(mut tls) = acceptor.accept(stream) else { return };
                let mut hash = [0u8; 58];
                if tls.read_exact(&mut hash).is_err() { return; }
                if hash[..56] != *wire::password_hash(PASSWORD).as_bytes() {
                    let _ = tls.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
                    return;
                }
                let mut head = [0u8; 2];
                if tls.read_exact(&mut head).is_err() { return; }
                let mut raw = vec![head[1]];
                let rest = match head[1] { 1 => 6, 4 => 18, 3 => {
                    let mut n = [0u8; 1];
                    tls.read_exact(&mut n).unwrap();
                    raw.push(n[0]);
                    n[0] as usize + 2
                } _ => return };
                let start = raw.len();
                raw.resize(start + rest + 2, 0);
                tls.read_exact(&mut raw[start..]).unwrap();
                let mut buf = vec![0u8; 64 * 1024];
                let mut frames = Vec::new();
                loop {
                    let n = match tls.read(&mut buf) { Ok(0) | Err(_) => break, Ok(n) => n };
                    if head[0] == wire::CONNECT {
                        if tls.write_all(&buf[..n]).is_err() { break; }
                    } else {
                        frames.extend_from_slice(&buf[..n]);
                        while let Some(Ok((address, port, payload))) = wire::take_udp_frame(&mut frames) {
                            let mut out = Vec::new();
                            wire::udp_frame(&address, port, &payload, &mut out).unwrap();
                            if tls.write_all(&out).is_err() { return; }
                        }
                    }
                }
                let _ = tls.shutdown();
            });
        }
    });
    (port, pin, accepted)
}

fn spec(port: u16, pin: &str, password: &str) -> TrojanSpec {
    TrojanSpec { host: "127.0.0.1".into(), port, password: password.into(), sni: None, pin_sha256: Some(pin.into()), via_cisco: false }
}

fn adapter(spec: TrojanSpec) -> Adapter {
    Adapter::start(spec, Arc::new(|_: &str| Vec::new()), Arc::new(|| None), Arc::new(|_| {})).unwrap()
}

fn connect(adapter: &Adapter) -> Result<TcpStream, String> {
    let server = adapter.server();
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, server.port)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    socks5_connect(&mut stream, server.auth.as_ref(), &Target::Name("site.example".into()), 443)?;
    Ok(stream)
}

#[test]
fn links_parse_with_defaults_and_refusals() {
    let link = parse_uri("trojan://p%40ss@proxy.example.com#家里").unwrap();
    assert_eq!((link.host.as_str(), link.port, link.password.as_deref()), ("proxy.example.com", 443, Some("p@ss")));
    assert_eq!(link.name.as_deref(), Some("家里"));
    let link = parse_uri("trojan://pw@203.0.113.7:8443?sni=proxy.example.com&type=tcp&security=tls&alpn=h2").unwrap();
    assert_eq!((link.port, link.sni.as_deref()), (8443, Some("proxy.example.com")));
    assert!(link.summary.contains("SNI proxy.example.com"));
    let pin = "AB".repeat(32);
    assert_eq!(parse_uri(&format!("trojan://pw@203.0.113.7?pinSHA256={pin}")).unwrap().pin_sha256, Some("ab".repeat(32)));
    for (bad, why) in [
        ("trojan://pw@203.0.113.7", "pinSHA256"),
        ("trojan://pw@proxy.example.com?allowInsecure=1", "跳过证书校验"),
        ("trojan://pw@proxy.example.com?type=ws", "type=ws"),
        ("trojan://pw@proxy.example.com?security=reality", "security=reality"),
        ("trojan://pw@proxy.example.com/path", "路径"),
        ("trojan://pw@[2001:db8::1]:443", "IPv6"),
        ("trojan://pw@proxy.example.com?mux=1", "mux"),
        ("trojan-go://pw@proxy.example.com", "trojan-go"),
        ("trojan://pw@proxy.example.com:0", "端口"),
    ] {
        let error = parse_uri(bad).unwrap_err();
        assert!(error.contains(why), "{bad}: {error}");
    }
    // The editor keeps a saved password when the link leaves it out.
    assert_eq!(parse_uri("trojan://proxy.example.com").unwrap().password, None);
}

#[test]
fn rule_lines_round_trip_and_are_strict() {
    let spec = TrojanSpec { host: "proxy.example.com".into(), port: 443, password: "p w=&%".into(),
        sni: Some("cdn.example.com".into()), pin_sha256: Some("ab".repeat(32)), via_cisco: true };
    let line = spec.to_rule_line();
    assert!(!line.contains("p w"), "{line}");
    assert_eq!(TrojanSpec::parse_rule_line(&line), Some(spec.clone()));
    assert!(!format!("{spec:?}").contains("p w"));
    for bad in ["trojan proxy.example.com 443", "trojan 203.0.113.7 443 auth=x", "trojan proxy.example.com 0 auth=x",
                "trojan proxy.example.com 443 auth=x cisco=0", "trojan proxy.example.com 443 auth=x what=1"] {
        assert!(TrojanSpec::parse_rule_line(bad).is_none(), "{bad}");
    }
    // An older service's parser refuses the line: the sites fail closed.
    assert!(crate::split_proxy::Server::parse(&line).is_none());
}

#[test]
fn requests_and_udp_frames_follow_the_protocol() {
    let hash = wire::password_hash("password");
    assert_eq!(hash, "d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01");
    let request = wire::request(&hash, wire::CONNECT, &Address::Name("example.com".into()), 443).unwrap();
    assert_eq!(&request[56..], b"\r\n\x01\x03\x0bexample.com\x01\xbb\r\n");
    let mut stream = Vec::new();
    wire::udp_frame(&Address::V4(Ipv4Addr::new(1, 2, 3, 4)), 53, b"hello", &mut stream).unwrap();
    wire::udp_frame(&Address::Name("a.example".into()), 443, b"", &mut stream).unwrap();
    let mut partial = stream[..7].to_vec();
    assert!(wire::take_udp_frame(&mut partial).is_none());
    assert_eq!(wire::take_udp_frame(&mut stream), Some(Ok((Address::V4(Ipv4Addr::new(1, 2, 3, 4)), 53, b"hello".to_vec()))));
    assert_eq!(wire::take_udp_frame(&mut stream), Some(Ok((Address::Name("a.example".into()), 443, Vec::new()))));
    assert!(stream.is_empty());
    let mut broken = vec![9, 0, 0];
    assert!(matches!(wire::take_udp_frame(&mut broken), Some(Err(_))));
}

#[test]
fn tcp_goes_through_both_ways_including_large_transfers() {
    let (port, pin) = server();
    let adapter = adapter(spec(port, &pin, PASSWORD));
    let mut stream = connect(&adapter).unwrap();
    stream.write_all(b"hello").unwrap();
    let mut reply = [0u8; 5];
    stream.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"hello");
    // 4 MiB each way at once: neither direction may stall the other.
    let payload: Vec<u8> = (0..4 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
    let mut writer = stream.try_clone().unwrap();
    let sent = payload.clone();
    let upload = std::thread::spawn(move || { writer.write_all(&sent).unwrap(); writer.shutdown(std::net::Shutdown::Write).unwrap(); });
    let mut echoed = Vec::new();
    stream.read_to_end(&mut echoed).unwrap();
    upload.join().unwrap();
    assert_eq!(echoed.len(), payload.len());
    assert!(echoed == payload);
}

#[test]
fn a_spare_connection_made_after_use_serves_the_next_request() {
    use std::sync::atomic::Ordering;
    let (port, pin, accepted) = counted_server();
    let adapter = adapter(spec(port, &pin, PASSWORD));
    let roundtrip = || {
        let mut stream = connect(&adapter).unwrap();
        stream.write_all(b"ping").unwrap();
        let mut reply = [0u8; 4];
        stream.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"ping");
    };
    roundtrip();
    let wait_for = |n: usize| {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while accepted.load(Ordering::SeqCst) < n && std::time::Instant::now() < deadline { std::thread::sleep(Duration::from_millis(20)); }
        std::thread::sleep(Duration::from_millis(100));
        accepted.load(Ordering::SeqCst)
    };
    // The first request, then one spare: two connections, not more.
    assert_eq!(wait_for(2), 2);
    roundtrip();
    // The second request took the spare; a new spare follows it.
    assert_eq!(wait_for(3), 3);
}

#[test]
fn udp_goes_through_the_association() {
    let (port, pin) = server();
    let adapter = adapter(spec(port, &pin, PASSWORD));
    let (_control, socket) = udp_associate(&adapter.server()).unwrap();
    socket.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    for payload in [&b"ping"[..], &[7u8; 1400][..]] {
        socket.send(&udp_wrap(&Target::Ip(Ipv4Addr::new(192, 0, 2, 53)), 53, payload).unwrap()).unwrap();
        let mut buf = [0u8; 2048];
        let n = socket.recv(&mut buf).unwrap();
        assert_eq!(udp_unwrap(&buf[..n]), Some(payload));
    }
}

#[test]
fn failures_are_worded_and_refused_fail_closed() {
    let (port, pin) = server();
    // Wrong pin: refused before any password is sent.
    let wrong_pin = adapter(spec(port, &"00".repeat(32), PASSWORD));
    assert!(connect(&wrong_pin).is_err());
    assert!(wrong_pin.recent_failure(Duration::from_secs(5)).unwrap().contains("证书对不上"));
    // A port with nothing behind it.
    let closed = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap().local_addr().unwrap().port();
    let unreachable = adapter(spec(closed, &pin, PASSWORD));
    assert!(connect(&unreachable).is_err());
    assert!(unreachable.recent_failure(Duration::from_secs(5)).unwrap().contains("连不上服务器"));
    // The checks say the same, and spot a wrong password.
    let checked = probe(&spec(port, &pin, PASSWORD), Some("site.example"), None);
    assert_eq!(checked.level, Level::Ok, "{checked:?}");
    assert!(checked.millis.is_some());
    let wrong = probe(&spec(port, &pin, "nope"), Some("site.example"), None);
    assert_eq!(wrong.level, Level::Fail, "{wrong:?}");
    assert!(wrong.text.contains("密码"), "{wrong:?}");
    let pinned = probe(&spec(port, &"00".repeat(32), PASSWORD), None, None);
    assert_eq!(pinned.level, Level::Fail);
    assert!(pinned.text.contains("证书对不上"));
    assert_eq!(probe(&spec(port, &pin, PASSWORD), None, None).level, Level::Ok);
}

#[test]
fn a_failed_proxy_hands_its_sites_to_its_backup_and_nothing_else() {
    let table = Table::parse(&[
        "proxy:0 socks5 127.0.0.1 1", "proxy:1 socks5 127.0.0.1 2", "proxy:2 socks5 127.0.0.1 3",
        "fallback:0:1", "via:0:full:a.example", "via:2:full:c.example",
        // A pair that points at each other keeps neither.
        "proxy:3 socks5 127.0.0.1 4", "fallback:2:3", "fallback:3:2",
    ]);
    assert_eq!((table.fallback(0), table.fallback(1), table.fallback(2), table.fallback(3)), (Some(1), None, None, None));
    let routing = Routing::new(table);
    let resolved = |n: usize| {
        let table = routing.table();
        crate::split_proxy::ResolvedTarget {
            target: Target::Name("a.example".into()),
            via: RouteVia::Proxy { server: table.server(n).unwrap().clone(), index: n, health_key: None },
            pin: None, resolved_ips: Vec::new(),
        }
    };
    let table = routing.table();
    assert_eq!(routing.resolve_route(&table, 0).unwrap().0, 0);
    let retry = routing.fail_over(&resolved(0)).unwrap();
    assert!(matches!(retry.via, RouteVia::Proxy { index: 1, .. }));
    // For the next minute the backup goes first; the panel says so.
    assert_eq!(routing.resolve_route(&table, 0).unwrap().0, 1);
    assert_eq!(routing.using_fallback(&table, 0), Some(1));
    // Without a backup a failure changes nothing: still refused, never elsewhere.
    assert!(routing.fail_over(&resolved(2)).is_none());
    assert_eq!(routing.resolve_route(&table, 2).unwrap().0, 2);
    // A managed proxy that is not ready, without a backup: refused.
    routing.set_managed_unavailable(2, "UDP 出不去".into());
    assert!(routing.resolve_route(&table, 2).is_err());
}

#[test]
fn repeated_failures_are_written_once_per_window() {
    let repeats = crate::split_proxy::hysteria::Repeats::default();
    let start = std::time::Instant::now();
    assert_eq!(repeats.admit(0, "UDP 出不去", start), Some(0));
    for i in 1..=5 { assert_eq!(repeats.admit(0, "UDP 出不去", start + Duration::from_secs(35 * i)), None); }
    // Another proxy and another reason are written at once.
    assert_eq!(repeats.admit(1, "UDP 出不去", start), Some(0));
    assert_eq!(repeats.admit(0, "密码不对", start + Duration::from_secs(200)), Some(0));
    assert_eq!(repeats.admit(0, "密码不对", start + Duration::from_secs(201)), None);
    // After the window the line is written again with the folded count.
    assert_eq!(repeats.admit(0, "密码不对", start + Duration::from_secs(900)), Some(1));
}

/// A real Trojan server (manual, DESIGN §117.8): ALWAYSCONNECT_TROJAN_LINK
/// is a trojan:// link; ALWAYSCONNECT_COMPARE lists other proxies' server
/// lines ("socks5 <host> <port> <user> <pass>"), one per line, checked the
/// same way for comparison. Never run in CI.
#[test]
#[ignore]
fn real_server_interop_from_env() {
    let Ok(link) = std::env::var("ALWAYSCONNECT_TROJAN_LINK") else { return };
    let site = std::env::var("ALWAYSCONNECT_SITE").unwrap_or_else(|_| "www.google.com".into());
    let parsed = parse_uri(&link).unwrap();
    let spec = TrojanSpec { host: parsed.host, port: parsed.port, password: parsed.password.unwrap(),
        sni: parsed.sni, pin_sha256: parsed.pin_sha256, via_cisco: false };
    let measure = |label: &str, check: &dyn Fn() -> crate::split_proxy::Probe| {
        let mut times = Vec::new();
        for _ in 0..7 {
            let result = check();
            assert_eq!(result.level, Level::Ok, "{label}: {result:?}");
            times.push(result.millis.unwrap());
        }
        times.sort_unstable();
        println!("{label}: median {} ms, min {} ms, max {} ms (open {site} through the proxy, TLS answer)",
            times[times.len() / 2], times[0], times[times.len() - 1]);
    };
    measure("trojan (new connection each time)", &|| probe(&spec, Some(&site), None));
    let warm = Adapter::start(spec.clone(), super::system_lookup(), Arc::new(|| None), Arc::new(|_| {})).unwrap();
    let _ = crate::split_proxy::probe(&warm.server(), Some(&site), None);
    measure("trojan (in use: a spare made after each request)", &|| {
        let result = crate::split_proxy::probe(&warm.server(), Some(&site), None);
        std::thread::sleep(Duration::from_millis(1500));
        result
    });
    for line in std::env::var("ALWAYSCONNECT_COMPARE").unwrap_or_default().lines().filter(|l| !l.trim().is_empty()) {
        let server = crate::split_proxy::Server::parse(line).unwrap();
        let label = if server.host.starts_with("127.") { "hysteria2 (official client, local SOCKS5)".to_owned() } else { server.label() };
        measure(&label, &|| crate::split_proxy::probe(&server, Some(&site), None));
    }
    // UDP: one DNS question through the association.
    let entrance = Adapter::start(spec.clone(), super::system_lookup(), Arc::new(|| None), Arc::new(|_| {})).unwrap();
    let (_control, socket) = udp_associate(&entrance.server()).unwrap();
    socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let query = crate::dns_forwarder::address_query("example.com").unwrap();
    let started = std::time::Instant::now();
    socket.send(&udp_wrap(&Target::Ip(Ipv4Addr::new(8, 8, 8, 8)), 53, &query).unwrap()).unwrap();
    let mut buf = [0u8; 2048];
    let n = socket.recv(&mut buf).unwrap();
    let answer = udp_unwrap(&buf[..n]).unwrap();
    assert_eq!(answer[..2], query[..2]);
    println!("trojan UDP: DNS answer {} bytes in {} ms", answer.len(), started.elapsed().as_millis());
    // A large download through the entrance.
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, entrance.server().port)).unwrap();
    socks5_connect(&mut stream, entrance.server().auth.as_ref(), &Target::Name("speed.cloudflare.com".into()), 80).unwrap();
    stream.write_all(b"GET /__down?bytes=20000000 HTTP/1.1\r\nHost: speed.cloudflare.com\r\nConnection: close\r\n\r\n").unwrap();
    let started = std::time::Instant::now();
    let mut total = 0usize;
    let mut chunk = vec![0u8; 64 * 1024];
    loop { match stream.read(&mut chunk) { Ok(0) | Err(_) => break, Ok(n) => total += n } }
    let secs = started.elapsed().as_secs_f64();
    println!("trojan TCP download: {} MB in {secs:.1} s = {:.1} Mbit/s", total / 1_000_000, total as f64 * 8.0 / secs / 1e6);
}

/// Overhead samples (manual, DESIGN §117.7): idle before any entrance,
/// idle with an entrance, 200 requests, idle after the spare closed.
/// Prints the phases; sample the process with `top -pid` meanwhile.
#[test]
#[ignore]
fn overhead_phases_for_sampling() {
    let say = |phase: &str| println!("PHASE {phase} pid={} t={:?}", std::process::id(), std::time::SystemTime::now());
    say("baseline"); std::thread::sleep(Duration::from_secs(20));
    let (port, pin) = server();
    let adapter = adapter(spec(port, &pin, PASSWORD));
    say("idle-entrance"); std::thread::sleep(Duration::from_secs(20));
    say("busy");
    for _ in 0..200 {
        let mut stream = connect(&adapter).unwrap();
        stream.write_all(&[7u8; 16 * 1024]).unwrap();
        let mut back = vec![0u8; 16 * 1024];
        stream.read_exact(&mut back).unwrap();
        std::thread::sleep(Duration::from_millis(50));
    }
    say("after-use"); std::thread::sleep(Duration::from_secs(45));
    say("done");
}
