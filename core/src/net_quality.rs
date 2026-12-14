//! The panel speed card's network health (spec/panel-network-quality.md,
//! DESIGN §一百一十二). While the panel is open, one round every 2 s: an
//! ICMP echo to the physical interface's router, a TCP handshake to the
//! VPN gateway bound to that interface, and TCP handshakes to the probe
//! hosts, sorted by the interface the kernel picked. The last five rounds
//! decide which segment is at fault; a segment behind it that only carries
//! its delay is "dragged", not blamed.

mod probe;

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::ffi::{c_char, CStr, CString};
use std::sync::{Mutex, OnceLock};

const WINDOW: usize = 5;
/// A reopened panel shows the last answer for this long (§69.8).
const FRESH_SECS: f64 = 60.0;
const LOCAL_SLOW_MEDIAN: f64 = 30.0;
const LOCAL_SPIKE: f64 = 200.0;
const LOCAL_SPIKES: usize = 2;
const LOCAL_DOWN_RUN: usize = 3;
const EXIT_EXTRA: f64 = 300.0;
const TUNNEL_EXTRA: f64 = 300.0;
/// The tunnel alone, when the exit cannot be measured.
const TUNNEL_ALONE: f64 = 800.0;
const DOWN_RUN: usize = 2;
const WEAK_SIGNAL: i32 = -67;

#[derive(Deserialize, Default, Clone)]
#[serde(default)]
pub struct Request {
    /// Measure a round first; false only re-reads the window.
    pub probe: bool,
    /// The physical interface ("en0"); its scoped default route names the
    /// router. The interface that routes the gateway (or the default
    /// route without a VPN) wins when it is an en* one.
    pub physical: Option<String>,
    /// The Wi-Fi interface's name; any other physical interface is wired.
    pub wifi: Option<String>,
    #[serde(skip)]
    pub wired: bool,
    /// Wi-Fi signal in dBm, when the system gives it.
    pub rssi: Option<i32>,
    /// The VPN gateway "a.b.c.d:port", while a VPN is connected.
    pub gateway: Option<String>,
    /// A VPN (Cisco or the own connection) carries the default route.
    pub vpn: bool,
    pub hosts: Vec<String>,
    pub proxy: Option<ProxyIn>,
    /// The panel's DNS failure line, if any.
    pub dns: Option<String>,
}

/// The proxies' state as the panel already shows it (§69.22).
#[derive(Deserialize, Default, Clone)]
#[serde(default)]
pub struct ProxyIn {
    /// ok, warn, fail or pending.
    pub level: String,
    pub millis: Option<u32>,
    pub text: String,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Seg {
    /// pending, ok, slow, down, dragged or unknown.
    pub level: &'static str,
    pub text: String,
    pub help: String,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Verdict {
    /// pending, ok, slow or down.
    pub level: &'static str,
    /// local, exit, tunnel, proxy or dns.
    pub root: Option<&'static str>,
    pub headline: String,
    pub advice: Option<String>,
    pub local: Seg,
    pub exit: Seg,
    pub tunnel: Option<Seg>,
    pub proxy: Option<Seg>,
}

/// One segment's samples: Some(ms) answered, None lost.
type Samples = VecDeque<Option<f64>>;

#[derive(Default)]
struct Window {
    key: String,
    local: Samples,
    exit: Samples,
    tunnel: Samples,
    router_answered: bool,
    at: f64,
}

/// What one round measured; None for a segment not measured this round.
#[derive(Default, Clone, Copy, Debug, PartialEq)]
pub struct Round {
    pub local: Option<Option<f64>>,
    pub exit: Option<Option<f64>>,
    pub tunnel: Option<Option<f64>>,
}

impl Window {
    fn clear(&mut self, key: String) {
        *self = Window { key, ..Window::default() };
    }

    fn push(&mut self, round: Round, now: f64) {
        for (samples, value) in [(&mut self.local, round.local), (&mut self.exit, round.exit), (&mut self.tunnel, round.tunnel)] {
            if let Some(value) = value {
                samples.push_back(value);
                while samples.len() > WINDOW { samples.pop_front(); }
            }
        }
        self.router_answered |= matches!(round.local, Some(Some(_)));
        self.at = now;
    }
}

#[derive(Default, Debug)]
struct Stats {
    n: usize,
    median: Option<f64>,
    max: Option<f64>,
    lost: usize,
    trailing_lost: usize,
    spikes: usize,
}

fn stats(samples: &Samples) -> Stats {
    let mut answered: Vec<f64> = samples.iter().flatten().copied().collect();
    answered.sort_by(|a, b| a.total_cmp(b));
    let median = (!answered.is_empty()).then(|| {
        let mid = answered.len() / 2;
        if answered.len() % 2 == 1 { answered[mid] } else { (answered[mid - 1] + answered[mid]) / 2.0 }
    });
    Stats {
        n: samples.len(),
        median,
        max: answered.last().copied(),
        lost: samples.iter().filter(|s| s.is_none()).count(),
        trailing_lost: samples.iter().rev().take_while(|s| s.is_none()).count(),
        spikes: samples.iter().filter(|s| s.is_none_or(|ms| ms > LOCAL_SPIKE)).count(),
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Own { Pending, Unknown, Ok, Slow, Down }

impl Own {
    fn bad(self) -> bool { matches!(self, Own::Slow | Own::Down) }
}

fn ms(value: f64) -> u32 { value.round().max(0.0) as u32 }

/// A space where Chinese meets a Latin word or number: "被 Wi-Fi 拖慢".
fn spaced(text: &str) -> String {
    let han = |c: char| ('\u{4E00}'..='\u{9FFF}').contains(&c);
    let latin = |c: char| c.is_ascii_alphanumeric();
    let mut out = String::with_capacity(text.len() + 8);
    let mut last: Option<char> = None;
    for c in text.chars() {
        if let Some(p) = last {
            if (han(p) && latin(c)) || (latin(p) && han(c)) { out.push(' '); }
        }
        out.push(c);
        last = Some(c);
    }
    out
}

impl Seg {
    fn spaced(mut self) -> Seg { self.text = spaced(&self.text); self.help = spaced(&self.help); self }
}

fn local_own(s: &Stats, answered_before: bool, measurable: bool) -> Own {
    if !measurable { return Own::Unknown; }
    if s.n == 0 { return Own::Pending; }
    if !answered_before { return if s.lost == s.n { Own::Unknown } else { Own::Pending }; }
    if s.trailing_lost >= LOCAL_DOWN_RUN { return Own::Down; }
    if s.median.is_some_and(|m| m > LOCAL_SLOW_MEDIAN) || s.spikes >= LOCAL_SPIKES { return Own::Slow; }
    if s.median.is_none() { return Own::Pending; }
    Own::Ok
}

fn exit_own(s: &Stats, local: Option<f64>, measurable: bool) -> Own {
    if !measurable { return Own::Unknown; }
    if s.trailing_lost >= DOWN_RUN { return Own::Down; }
    let Some(median) = s.median else { return Own::Pending };
    if median - local.unwrap_or(0.0) > EXIT_EXTRA { Own::Slow } else { Own::Ok }
}

fn tunnel_own(s: &Stats, base: Option<f64>) -> Own {
    if s.trailing_lost >= DOWN_RUN { return Own::Down; }
    let Some(median) = s.median else { return Own::Pending };
    let slow = match base { Some(base) => median - base > TUNNEL_EXTRA, None => median > TUNNEL_ALONE };
    if slow { Own::Slow } else { Own::Ok }
}

fn proxy_own(p: &ProxyIn) -> Own {
    match p.level.as_str() {
        "ok" => Own::Ok,
        "warn" => Own::Slow,
        "fail" => Own::Down,
        _ => Own::Pending,
    }
}

fn level_name(own: Own, dragged: bool) -> &'static str {
    if dragged { return "dragged"; }
    match own {
        Own::Pending => "pending",
        Own::Unknown => "unknown",
        Own::Ok => "ok",
        Own::Slow => "slow",
        Own::Down => "down",
    }
}

/// Round-trip text and the hover line's numbers.
fn numbers(s: &Stats) -> String {
    let mut parts = Vec::new();
    if let Some(median) = s.median { parts.push(format!("中位数 {} ms", ms(median))); }
    if let Some(max) = s.max { parts.push(format!("最慢 {} ms", ms(max))); }
    if s.lost > 0 { parts.push(format!("{} 次里 {} 次没回应", s.n, s.lost)); }
    if parts.is_empty() { "还没有结果".into() } else { parts.join("，") }
}

fn seg_text(own: Own, s: &Stats) -> String {
    match own {
        Own::Pending => "…".into(),
        Own::Unknown => "测不到".into(),
        Own::Down => "不通".into(),
        _ => s.median.map(|m| format!("{} ms", ms(m))).unwrap_or_else(|| "…".into()),
    }
}

/// The card's verdict from the window and the panel's own knowledge.
fn evaluate(w: &Window, req: &Request, router_found: bool) -> Verdict {
    let kind = if req.wired { "有线" } else if req.physical.is_some() { "Wi-Fi" } else { "本机网络" };
    let (ls, es, ts) = (stats(&w.local), stats(&w.exit), stats(&w.tunnel));
    let exit_measurable = if req.vpn { req.gateway.is_some() } else { true };
    let mut local = local_own(&ls, w.router_answered, router_found);
    let mut exit = exit_own(&es, ls.median.filter(|_| local != Own::Unknown), exit_measurable);
    let tunnel = req.vpn.then(|| tunnel_own(&ts, es.median.filter(|_| exit == Own::Ok || exit == Own::Slow)));
    let proxy = req.proxy.as_ref().map(proxy_own);
    // Traffic that flows proves the hop under it: a router that stops
    // answering pings, or a gateway that refuses a side connection
    // (Cisco's own filter), is not down while the tunnel works.
    let tunnel_ok = tunnel == Some(Own::Ok) || tunnel == Some(Own::Slow);
    if exit == Own::Down && tunnel_ok { exit = Own::Unknown; }
    let carried = matches!(exit, Own::Ok | Own::Slow) || tunnel_ok || proxy == Some(Own::Ok);
    if local == Own::Down && carried { local = Own::Unknown; }

    let local_down = local == Own::Down;
    let exit_dragged = local.bad() && (exit == Own::Ok || (local_down && exit == Own::Down));
    let upstream_bad = local.bad() || exit.bad();
    let upstream_down = local_down || exit == Own::Down;
    let tunnel_dragged = upstream_bad && (tunnel == Some(Own::Ok) || (upstream_down && tunnel == Some(Own::Down)));
    let proxy_dragged = upstream_bad && (proxy == Some(Own::Ok) || (upstream_down && proxy == Some(Own::Down)));

    let local_label = match local {
        Own::Pending => format!("{kind} …"),
        Own::Unknown => kind.to_string(),
        Own::Down => format!("{kind} 不通"),
        _ => ls.median.map(|m| format!("{kind} {} ms", ms(m))).unwrap_or_else(|| format!("{kind} …")),
    };
    let signal = req.rssi.filter(|_| !req.wired).map(|r| format!("；Wi-Fi 信号 {r} dBm")).unwrap_or_default();
    let local_help = if local == Own::Unknown && router_found {
        format!("本机到路由器：路由器不回应 ping，测不到{signal}")
    } else if !router_found {
        "本机到路由器：没找到路由器".to_string()
    } else {
        format!("本机到路由器的往返（最近 10 秒）：{}{signal}", numbers(&ls))
    };
    let dragged_by = |by: &str| format!("（被{by}拖慢，不算它的问题）");
    let local_word = if req.wired || req.physical.is_none() { "本机网络" } else { "Wi-Fi" };
    let exit_what = if req.vpn { "绕开隧道到 VPN 网关的往返" } else { "直连网站的往返" };
    let exit_help = match exit {
        Own::Unknown if req.vpn && req.gateway.is_none() => "绕开隧道到 VPN 网关：不知道网关地址".to_string(),
        Own::Unknown => format!("{exit_what}：测不到（隧道里的流量正常，说明网关是通的）"),
        _ => format!("{exit_what}（最近 10 秒）：{}{}", numbers(&es), if exit_dragged { dragged_by(local_word) } else { String::new() }),
    };
    let upstream_word = if local.bad() { local_word } else { "外网出口" };
    let tunnel_seg = tunnel.map(|own| Seg {
        level: level_name(own, tunnel_dragged),
        text: seg_text(own, &ts),
        help: format!("经隧道到网站的往返（最近 10 秒）：{}{}", numbers(&ts),
                      if tunnel_dragged { dragged_by(upstream_word) } else { String::new() }),
    });
    let proxy_seg = req.proxy.as_ref().zip(proxy).map(|(p, own)| Seg {
        level: level_name(own, proxy_dragged),
        text: match own {
            Own::Ok => p.millis.map(|m| format!("{m} ms")).unwrap_or_else(|| "正常".into()),
            Own::Slow => "部分打不开".into(),
            Own::Down => "连不上".into(),
            _ => "…".into(),
        },
        help: format!("{}{}", if p.text.is_empty() { "经代理打开网站的耗时".to_string() } else { p.text.clone() },
                      if proxy_dragged { dragged_by(upstream_word) } else { String::new() }),
    });

    let (root, headline, advice): (Option<&'static str>, String, Option<String>) = if local.bad() {
        let m = ls.median.map(ms).unwrap_or(0);
        let advice = if local == Own::Down {
            "路由器没有回应，检查 Wi-Fi 或网线是否连着。".to_string()
        } else if req.wired {
            format!("到路由器 {m} ms（正常 10 ms 内），检查网线和交换机。")
        } else {
            match req.rssi {
                Some(r) if r >= WEAK_SIGNAL => format!("到路由器 {m} ms（正常 10 ms 内）。信号不弱，多半是人多拥挤，可接网线或换网络。"),
                Some(r) => format!("到路由器 {m} ms（正常 10 ms 内），Wi-Fi 信号弱（{r} dBm），靠近路由器或接网线。"),
                None => format!("到路由器 {m} ms（正常 10 ms 内），可接网线或换网络。"),
            }
        };
        let headline = if local == Own::Down { "本机网络不通".to_string() } else { format!("慢在本机{}", if local_word == "Wi-Fi" { "Wi-Fi" } else { "网络" }) };
        (Some("local"), headline, Some(advice))
    } else if exit.bad() {
        let lead = if local == Own::Ok { format!("{local_word}正常，") } else { String::new() };
        let advice = if exit == Own::Down {
            format!("{lead}但连不上外网。")
        } else {
            let to = if req.vpn { "到 VPN 网关" } else { "到外网" };
            format!("{lead}{to} {} ms，是办公室出口或运营商的问题。", es.median.map(ms).unwrap_or(0))
        };
        (Some("exit"), if exit == Own::Down { "外网出口不通".into() } else { "慢在外网出口".into() }, Some(advice))
    } else if tunnel.is_some_and(Own::bad) {
        let base = if exit == Own::Ok { format!("{local_word}和外网出口都正常") } else { format!("{local_word}正常") };
        let advice = if tunnel == Some(Own::Down) {
            format!("隧道里连不上网站，{base}；直连和代理的网站不受影响。")
        } else {
            let extra = ts.median.unwrap_or(0.0) - es.median.filter(|_| exit == Own::Ok).unwrap_or(0.0);
            format!("{base}，隧道多出 {} ms，可能是 VPN 服务器忙；直连和代理的网站不受影响。", ms(extra))
        };
        (Some("tunnel"), if tunnel == Some(Own::Down) { "Cisco 隧道不通".into() } else { "Cisco 隧道慢".into() }, Some(advice))
    } else if proxy.is_some_and(Own::bad) {
        let p = req.proxy.as_ref().unwrap();
        if proxy == Some(Own::Down) {
            (Some("proxy"), "代理连不上".into(), Some("代理服务器没有回应，经代理的网站打不开；其他网站不受影响。".into()))
        } else {
            (Some("proxy"), "代理部分网站打不开".into(), (!p.text.is_empty()).then(|| p.text.clone()))
        }
    } else if let Some(dns) = req.dns.as_ref().filter(|d| !d.is_empty()) {
        // The same line also carries the split proxy's recent failures.
        let headline = if dns.contains("查询失败") { "有网站查不到地址" } else { "有网站打不开" };
        (Some("dns"), headline.into(), Some(dns.clone()))
    } else {
        let any_ok = [Some(local), Some(exit), tunnel, proxy].iter().flatten().any(|o| *o == Own::Ok);
        (None, if any_ok { "网络正常".into() } else { "检测中…".into() }, None)
    };
    let level = match root {
        Some("local") => if local == Own::Down { "down" } else { "slow" },
        Some("exit") => if exit == Own::Down { "down" } else { "slow" },
        Some("tunnel") => if tunnel == Some(Own::Down) { "down" } else { "slow" },
        Some("proxy") => if proxy == Some(Own::Down) { "down" } else { "slow" },
        Some(_) => "slow",
        None => if headline == "网络正常" { "ok" } else { "pending" },
    };
    Verdict {
        level,
        root,
        headline: spaced(&headline),
        advice: advice.map(|a| spaced(&a)),
        local: Seg { level: level_name(local, false), text: local_label, help: local_help }.spaced(),
        exit: Seg { level: level_name(exit, exit_dragged), text: seg_text(exit, &es), help: exit_help }.spaced(),
        tunnel: tunnel_seg.map(Seg::spaced),
        proxy: proxy_seg.map(Seg::spaced),
    }
}

fn window() -> std::sync::MutexGuard<'static, Window> {
    static WINDOW_STATE: OnceLock<Mutex<Window>> = OnceLock::new();
    WINDOW_STATE.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner())
}

fn base_key(req: &Request) -> String {
    format!("{}|{}|{}", req.vpn, req.gateway.as_deref().unwrap_or(""), req.physical.as_deref().unwrap_or(""))
}

/// The request with the physical interface the routes actually use.
fn resolve(req: &Request) -> (Request, Option<std::net::Ipv4Addr>) {
    let mut req = req.clone();
    let routed = if req.vpn {
        req.gateway.as_deref().and_then(|g| g.rsplit_once(':')).and_then(|(ip, _)| crate::connections::route_interface(ip))
    } else {
        crate::connections::default_route_interface()
    };
    if let Some(name) = routed.filter(|n| n.starts_with("en")) { req.physical = Some(name); }
    req.wired = req.physical.is_some() && req.physical != req.wifi;
    if req.wired { req.rssi = None; }
    let router = req.physical.as_deref().and_then(probe::router_of);
    (req, router)
}

/// One call from the panel: measure (when asked) and judge.
pub fn run(req: &Request, now: f64) -> Verdict {
    let (req, router) = resolve(req);
    let key = format!("{}|{}", base_key(&req), router.map(|r| r.to_string()).unwrap_or_default());
    {
        let mut w = window();
        if w.key != key || (w.at > 0.0 && now - w.at > FRESH_SECS) { w.clear(key.clone()); }
    }
    if req.probe {
        // Measured without the lock: a round takes up to ~2.5 s.
        let round = probe::round(&req, router);
        let mut w = window();
        if w.key == key { w.push(round, now); }
    }
    let w = window();
    evaluate(&w, &req, router.is_some())
}

/// The 体检 row (one click, §92): three rounds of its own, the panel's
/// window untouched.
pub fn checkup(req: &Request) -> serde_json::Value {
    let (req, router) = resolve(req);
    let mut w = Window::default();
    for i in 0..3 {
        if i > 0 { std::thread::sleep(std::time::Duration::from_millis(400)); }
        w.push(probe::round(&req, router), f64::from(i));
    }
    checkup_row(&evaluate(&w, &req, router.is_some()))
}

fn checkup_row(v: &Verdict) -> serde_json::Value {
    let mut parts = vec![v.local.text.clone(), format!("外网出口 {}", v.exit.text)];
    if let Some(t) = &v.tunnel { parts.push(format!("Cisco {}", t.text)); }
    if let Some(p) = &v.proxy { parts.push(format!("代理 {}", p.text)); }
    let mut detail = format!("{}：{}", v.headline, parts.join(" · "));
    if let Some(advice) = &v.advice { detail.push_str("。"); detail.push_str(advice); }
    serde_json::json!({
        "passed": v.level == "ok",
        "warning": v.level == "slow",
        "informational": v.level == "pending",
        "detail": detail,
    })
}

#[no_mangle]
pub unsafe extern "C" fn ac_net_quality(request: *const c_char) -> *mut c_char {
    let text = if request.is_null() { "{}" } else { CStr::from_ptr(request).to_str().unwrap_or("{}") };
    let req: Request = serde_json::from_str(text).unwrap_or_default();
    let verdict = run(&req, crate::proxy_health::ac_proxy_health_now());
    let json = serde_json::to_string(&verdict).unwrap_or_else(|_| "{}".into());
    CString::new(json).map(CString::into_raw).unwrap_or(std::ptr::null_mut())
}

/// Blocks about 6 s: never on the main thread.
#[no_mangle]
pub unsafe extern "C" fn ac_net_quality_checkup(request: *const c_char) -> *mut c_char {
    let text = if request.is_null() { "{}" } else { CStr::from_ptr(request).to_str().unwrap_or("{}") };
    let req: Request = serde_json::from_str(text).unwrap_or_default();
    let json = serde_json::to_string(&checkup(&req)).unwrap_or_else(|_| "{}".into());
    CString::new(json).map(CString::into_raw).unwrap_or(std::ptr::null_mut())
}

/// The connection changed: earlier rounds measured another path.
#[no_mangle]
pub extern "C" fn ac_net_quality_reset() {
    window().clear(String::new());
}

#[cfg(test)]
mod tests;
