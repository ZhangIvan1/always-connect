use super::probe::{self, Path};
use super::*;

fn window(local: &[Option<f64>], exit: &[Option<f64>], tunnel: &[Option<f64>]) -> Window {
    let mut w = Window::default();
    let n = local.len().max(exit.len()).max(tunnel.len());
    for i in 0..n {
        w.push(Round { local: local.get(i).copied(), exit: exit.get(i).copied(), tunnel: tunnel.get(i).copied() }, i as f64);
    }
    w
}

fn all(v: &[f64]) -> Vec<Option<f64>> { v.iter().map(|x| Some(*x)).collect() }

fn vpn_wifi() -> Request {
    Request {
        vpn: true,
        physical: Some("en0".into()),
        gateway: Some("192.0.2.1:443".into()),
        rssi: Some(-59),
        proxy: Some(ProxyIn { level: "ok".into(), millis: Some(109), text: String::new() }),
        ..Request::default()
    }
}

#[test]
fn office_wifi_of_2026_12_14_blames_the_wifi_only() {
    // The first hop as measured that afternoon; the gateway and the
    // tunnel only carry the Wi-Fi's delay.
    let w = window(
        &all(&[120.0, 95.0, 639.0, 13.0, 115.0]),
        &all(&[210.0, 150.0, 700.0, 60.0, 200.0]),
        &all(&[380.0, 170.0, 720.0, 80.0, 230.0]),
    );
    let v = evaluate(&w, &vpn_wifi(), true);
    assert_eq!(v.level, "slow");
    assert_eq!(v.root, Some("local"));
    assert_eq!(v.headline, "Wi-Fi 慢");
    assert_eq!(v.subtitle.as_deref(), Some("问题在本机网络，VPN 和代理本身正常"));
    assert_eq!(v.advice.as_deref(), Some("到路由器要 115 ms，正常应在 10 ms 内。信号不差，多半是这里人多、路由器忙；插网线或换个 Wi-Fi 会好。"));
    assert_eq!(v.action, Some(Action { kind: "wifi", title: "打开 Wi-Fi 设置".into() }));
    assert_eq!(v.local.level, "slow");
    assert_eq!((v.local.name.as_str(), v.local.text.as_str()), ("Wi-Fi", "115 ms"));
    assert_eq!(v.exit.level, "dragged");
    assert_eq!(v.tunnel.as_ref().unwrap().level, "dragged");
    assert_eq!(v.proxy.as_ref().unwrap().level, "dragged");
    assert!(v.tunnel.unwrap().help.contains("被 Wi-Fi 拖慢"));
}

#[test]
fn a_healthy_network_says_so() {
    let w = window(&all(&[4.0, 3.0, 5.0]), &all(&[38.0, 40.0, 36.0]), &all(&[72.0, 70.0, 75.0]));
    let v = evaluate(&w, &vpn_wifi(), true);
    assert_eq!((v.level, v.root, v.headline.as_str(), v.advice, v.action), ("ok", None, "网络良好", None, None));
    assert_eq!(v.subtitle, None);
    assert_eq!(v.local.text, "4 ms");
    assert_eq!(v.exit.name, "外网出口");
    assert_eq!(v.exit.text, "38 ms");
    assert_eq!(v.tunnel.unwrap().text, "72 ms");
    assert_eq!(v.proxy.unwrap().text, "109 ms");
}

#[test]
fn a_router_that_never_answers_pings_is_not_an_alarm() {
    let w = window(&[None, None, None, None], &all(&[38.0, 40.0, 36.0, 37.0]), &all(&[72.0, 70.0, 75.0, 71.0]));
    let v = evaluate(&w, &vpn_wifi(), true);
    assert_eq!(v.level, "ok");
    assert_eq!(v.local.level, "unknown");
    assert_eq!((v.local.name.as_str(), v.local.text.as_str()), ("Wi-Fi", "测不到"));
    assert!(v.local.help.contains("不回应 ping"));
}

#[test]
fn a_router_that_stops_answering_while_traffic_flows_is_not_down() {
    let w = window(&[Some(3.0), None, None, None], &all(&[38.0, 40.0, 36.0, 37.0]), &all(&[72.0, 70.0, 75.0, 71.0]));
    let v = evaluate(&w, &vpn_wifi(), true);
    assert_eq!(v.local.level, "unknown");
    assert_eq!(v.level, "ok");
}

#[test]
fn a_lost_wifi_drags_everything_behind_it() {
    let w = window(&[Some(3.0), None, None, None], &[Some(38.0), None, None, None], &[Some(70.0), None, None, None]);
    let mut req = vpn_wifi();
    req.proxy = Some(ProxyIn { level: "fail".into(), millis: None, text: "连接超时".into() });
    let v = evaluate(&w, &req, true);
    assert_eq!((v.level, v.root, v.headline.as_str()), ("down", Some("local"), "本机网络不通"));
    assert_eq!(v.action.map(|a| a.kind), Some("wifi"));
    assert_eq!(v.exit.level, "dragged");
    assert_eq!(v.tunnel.unwrap().level, "dragged");
    assert_eq!(v.proxy.unwrap().level, "dragged");
}

#[test]
fn a_slow_tunnel_is_blamed_on_the_tunnel() {
    let w = window(&all(&[4.0, 3.0, 5.0]), &all(&[40.0, 42.0, 38.0]), &all(&[900.0, 950.0, 880.0]));
    let v = evaluate(&w, &vpn_wifi(), true);
    assert_eq!((v.level, v.root, v.headline.as_str()), ("slow", Some("tunnel"), "Cisco 隧道慢"));
    assert_eq!(v.subtitle.as_deref(), Some("问题在 VPN，Wi-Fi 和外网正常"));
    assert_eq!(v.advice.as_deref(), Some("隧道比外网多花 860 ms，可能是 VPN 服务器忙。直连和代理的网站不受影响；一直这样可以断开重连 Cisco。"));
    assert_eq!(v.action, None);
    assert_eq!(v.exit.level, "ok");
    assert_eq!(v.local.level, "ok");
}

#[test]
fn a_dead_tunnel_with_a_reachable_gateway() {
    let w = window(&all(&[4.0, 3.0, 5.0]), &all(&[40.0, 42.0, 38.0]), &[Some(70.0), None, None]);
    let v = evaluate(&w, &vpn_wifi(), true);
    assert_eq!((v.level, v.root, v.headline.as_str()), ("down", Some("tunnel"), "Cisco 隧道不通"));
    assert_eq!(v.tunnel.unwrap().text, "不通");
}

#[test]
fn a_gateway_refusing_side_connections_is_unknown_while_the_tunnel_works() {
    // Cisco's own filter may drop connections outside its tunnel.
    let w = window(&all(&[4.0, 3.0, 5.0]), &[None, None, None], &all(&[72.0, 70.0, 75.0]));
    let v = evaluate(&w, &vpn_wifi(), true);
    assert_eq!(v.level, "ok");
    assert_eq!(v.exit.level, "unknown");
    assert_eq!(v.exit.text, "测不到");
}

#[test]
fn a_slow_exit_is_blamed_on_the_exit() {
    let w = window(&all(&[4.0, 3.0, 5.0]), &all(&[450.0, 470.0, 430.0]), &all(&[480.0, 500.0, 470.0]));
    let v = evaluate(&w, &vpn_wifi(), true);
    assert_eq!((v.level, v.root, v.headline.as_str()), ("slow", Some("exit"), "外网出口慢"));
    assert_eq!(v.subtitle.as_deref(), Some("问题在办公室出口或运营商，不是 VPN"));
    assert_eq!(v.advice.as_deref(), Some("Wi-Fi 正常，出了路由器到 VPN 网关要 450 ms，VPN、代理和直连的网站都会跟着慢；换个网络（比如手机热点）会好。"));
    assert_eq!(v.tunnel.unwrap().level, "dragged");
}

#[test]
fn a_dead_proxy_leaves_the_rest_alone() {
    let w = window(&all(&[4.0, 3.0, 5.0]), &all(&[38.0, 40.0, 36.0]), &all(&[72.0, 70.0, 75.0]));
    let mut req = vpn_wifi();
    req.proxy = Some(ProxyIn { level: "fail".into(), millis: None, text: "连接超时".into() });
    let v = evaluate(&w, &req, true);
    assert_eq!((v.level, v.root, v.headline.as_str()), ("down", Some("proxy"), "代理连不上"));
    assert_eq!(v.advice.as_deref(), Some("代理服务器没有回应。Cisco 和直连的网站正常；到 设置 → 分流代理 检查这个代理。"));
    assert_eq!(v.action, Some(Action { kind: "proxy", title: "代理设置".into() }));
    assert_eq!(v.proxy.unwrap().text, "连不上");
    assert_eq!(v.tunnel.unwrap().level, "ok");
}

#[test]
fn one_sites_failure_is_a_quiet_line_not_the_networks_state() {
    // 2026-12-14: one site's failure turned the whole card into "有网站打不开"
    // while every segment was fine (DESIGN §112.7).
    let w = window(&all(&[4.0, 3.0, 5.0]), &all(&[38.0, 40.0, 36.0]), &all(&[72.0, 70.0, 75.0]));
    let mut req = vpn_wifi();
    req.dns = Some("最近一分钟，example.com 查询失败：自定义 DNS 未返回有效应答".into());
    let v = evaluate(&w, &req, true);
    assert_eq!((v.level, v.root, v.headline.as_str()), ("ok", None, "网络良好"));
    assert_eq!(v.note.as_deref(), Some("刚才 example.com 查询失败：自定义 DNS 未返回有效应答；一直这样可以到 设置 → 分流代理 给这个代理换个 DNS"));
    req.dns = Some("最近一分钟，经代理打开 site.example 失败：代理拒绝了用户名或密码".into());
    assert_eq!(evaluate(&w, &req, true).note.as_deref(),
               Some("刚才经代理打开 site.example 失败：代理拒绝了用户名或密码；到 设置 → 分流代理 检查这个代理的用户名和密码"));
}

#[test]
fn wired_and_weak_signal_wording() {
    let w = window(&all(&[80.0, 90.0, 85.0]), &all(&[120.0, 130.0, 125.0]), &all(&[150.0, 160.0, 155.0]));
    let mut req = vpn_wifi();
    req.wired = true;
    req.rssi = None;
    let v = evaluate(&w, &req, true);
    assert_eq!(v.headline, "本机网络慢");
    assert_eq!((v.local.name.as_str(), v.local.text.as_str()), ("有线", "85 ms"));
    assert_eq!(v.advice.as_deref(), Some("到路由器要 85 ms，正常应在 10 ms 内。检查网线和交换机。"));
    assert_eq!(v.action, Some(Action { kind: "network", title: "打开网络设置".into() }));
    req.wired = false;
    req.rssi = Some(-75);
    let v = evaluate(&w, &req, true);
    assert_eq!(v.advice.as_deref(), Some("到路由器要 85 ms，正常应在 10 ms 内。Wi-Fi 信号弱（-75 dBm），靠近路由器或插网线会好。"));
}

/// 2026-12-23, a guest on a busy Mac: "到路由器要 4 ms，正常应在 10 ms 内。检查网线和交换机。"
#[test]
fn a_link_with_outliers_is_not_blamed_for_a_quick_answer() {
    let w = window(&[Some(4.0), Some(410.0), Some(3.0), None, Some(5.0)], &all(&[551.0, 540.0, 560.0]), &[]);
    let mut req = vpn_wifi();
    (req.vpn, req.wired, req.rssi) = (false, true, None);
    let v = evaluate(&w, &req, true);
    assert_eq!((v.root, v.headline.as_str(), v.local.text.as_str()), (Some("local"), "本机网络慢", "5 ms"));
    assert_eq!(v.advice.as_deref(), Some("到路由器时快时慢：最近 5 次里有 2 次超过 200 ms 或没回应。检查网线和交换机。"));
}

#[test]
fn proxy_only_uses_direct_sites_for_the_exit() {
    let w = window(&all(&[4.0, 3.0]), &all(&[38.0, 40.0]), &[]);
    let req = Request { physical: Some("en0".into()), proxy: Some(ProxyIn { level: "ok".into(), millis: Some(90), text: String::new() }), ..Request::default() };
    let v = evaluate(&w, &req, true);
    assert_eq!(v.level, "ok");
    assert!(v.tunnel.is_none());
    assert!(v.exit.help.starts_with("直连网站的往返"));
}

#[test]
fn nothing_measured_yet_is_pending() {
    let v = evaluate(&Window::default(), &vpn_wifi(), true);
    assert_eq!(v.headline, "网络良好"); // the proxy's own check already answered
    let mut req = vpn_wifi();
    req.proxy = None;
    let v = evaluate(&Window::default(), &req, true);
    assert_eq!((v.level, v.headline.as_str()), ("pending", "检测中…"));
    assert_eq!((v.local.name.as_str(), v.local.text.as_str()), ("Wi-Fi", "…"));
}

#[test]
fn the_window_keeps_five_rounds() {
    let w = window(&all(&[1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0]), &[], &[]);
    assert_eq!(w.local.len(), WINDOW);
    assert_eq!(w.local.front().copied(), Some(Some(3.0)));
}

#[test]
fn spikes_alone_make_the_wifi_slow() {
    let w = window(&[Some(4.0), Some(250.0), Some(5.0), None, Some(4.0)], &all(&[40.0; 5]), &all(&[70.0; 5]));
    let v = evaluate(&w, &vpn_wifi(), true);
    assert_eq!(v.root, Some("local"));
}

#[test]
fn handshake_round_trip_and_source_address() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let to = std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, port);
    let (ms, local) = probe::tcp_rtt(to, None, std::time::Duration::from_secs(2)).unwrap();
    assert!(ms >= 0.0 && ms < 2000.0);
    assert_eq!(local, Some(std::net::Ipv4Addr::LOCALHOST));
    drop(listener);
    // Refused at once: no round trip to report.
    assert!(probe::tcp_rtt(to, None, std::time::Duration::from_millis(500)).is_none());
}

#[cfg(target_os = "macos")]
#[test]
fn icmp_echo_to_loopback() {
    let ms = probe::icmp_rtt(std::net::Ipv4Addr::LOCALHOST, None, std::time::Duration::from_secs(1));
    assert!(ms.is_some_and(|ms| ms < 1000.0), "{ms:?}");
}

#[test]
fn paths_by_source_address() {
    let physical = [std::net::Ipv4Addr::new(192, 0, 2, 10)];
    assert_eq!(probe::path_of(None, &physical), Path::Tunnel);
    assert_eq!(probe::path_of(Some(physical[0]), &physical), Path::Direct);
    assert_eq!(probe::path_of(Some(std::net::Ipv4Addr::new(198, 19, 128, 3)), &physical), Path::Proxy);
    assert_eq!(probe::path_of(Some(std::net::Ipv4Addr::new(10, 8, 0, 2)), &physical), Path::Tunnel);
    // The loopback interface's own address.
    assert_eq!(probe::addresses_of("lo0").first().copied().filter(|_| cfg!(target_os = "macos")),
               cfg!(target_os = "macos").then_some(std::net::Ipv4Addr::LOCALHOST));
}

#[test]
fn ffi_round_trip_without_probing() {
    let request = CString::new(r#"{"probe":false,"vpn":true,"gateway":"192.0.2.1:443"}"#).unwrap();
    let raw = unsafe { ac_net_quality(request.as_ptr()) };
    assert!(!raw.is_null());
    let text = unsafe { CStr::from_ptr(raw) }.to_str().unwrap().to_string();
    crate::ffi::ac_string_free(raw);
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    // Nothing measured yet; the interface words depend on the machine.
    assert_eq!(value["level"], "pending");
    assert_eq!(value["headline"], "检测中…");
    assert!(value["local"]["text"].as_str().is_some_and(|t| !t.is_empty()));
    ac_net_quality_reset();
}

#[test]
fn checkup_row_wording() {
    let w = window(&all(&[120.0, 95.0, 115.0]), &all(&[210.0, 150.0, 200.0]), &all(&[380.0, 170.0, 230.0]));
    let row = checkup_row(&evaluate(&w, &vpn_wifi(), true));
    assert_eq!(row["passed"], false);
    assert_eq!(row["warning"], true);
    assert_eq!(row["detail"], "Wi-Fi 慢：Wi-Fi 115 ms · 外网出口 200 ms · Cisco 230 ms · 代理 109 ms。问题在本机网络，VPN 和代理本身正常。到路由器要 115 ms，正常应在 10 ms 内。信号不差，多半是这里人多、路由器忙；插网线或换个 Wi-Fi 会好。");
    let w = window(&all(&[4.0]), &all(&[38.0]), &all(&[72.0]));
    let row = checkup_row(&evaluate(&w, &vpn_wifi(), true));
    assert_eq!((row["passed"].as_bool(), row["warning"].as_bool()), (Some(true), Some(false)));
}

#[test]
fn a_proxy_interface_that_passes_nothing_is_the_proxys_fault() {
    let w = window(&all(&[4.0]), &all(&[38.0]), &all(&[72.0]));
    let mut req = vpn_wifi();
    req.dns = Some(crate::proxy_only::REDIRECT_FAILED.to_string());
    let v = evaluate(&w, &req, true);
    assert_eq!((v.level, v.root, v.headline.as_str()), ("down", Some("proxy"), "代理没接通"));
    assert_eq!(v.proxy.unwrap().level, "down");
    assert_eq!(v.note, None);
    // Without proxies on the card it stays a quiet line.
    req.proxy = None;
    let v = evaluate(&w, &req, true);
    assert_eq!(v.level, "ok");
    assert!(v.note.is_some());
}
