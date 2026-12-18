//! Trojan share links and the split list's rule line (spec/trojan-proxy.md §三).

use std::fmt;
use std::net::Ipv4Addr;

use crate::split_proxy::hysteria::{normalize_pin_sha256, percent_encode};
use crate::split_proxy::hysteria::uri::{is_valid_host, percent_decode};

const DEFAULT_PORT: u16 = 443;

/// One Trojan proxy as the service runs it.
#[derive(Clone, PartialEq, Eq)]
pub struct TrojanSpec {
    pub host: String,
    pub port: u16,
    pub password: String,
    /// TLS server name; None: the host (a name), or no SNI (an address with a pin).
    pub sni: Option<String>,
    pub pin_sha256: Option<String>,
    /// Reach the server through the VPN tunnel when the local network cannot (§4.3).
    pub via_cisco: bool,
}

/// Never print the password (logs, panics).
impl fmt::Debug for TrojanSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Trojan {}:{} (password=***)", self.host, self.port)
    }
}

/// A parsed link for the App's editor (`ac_proxy_link_parse`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedTrojan {
    pub host: String,
    pub port: u16,
    pub password: Option<String>,
    pub sni: Option<String>,
    pub pin_sha256: Option<String>,
    pub name: Option<String>,
    pub summary: String,
}

fn valid_password(text: &str) -> bool {
    !text.is_empty() && text.len() <= 1024 && !text.contains('\0')
}

fn valid_sni(text: &str) -> bool {
    is_valid_host(text) && text.parse::<Ipv4Addr>().is_err()
}

pub fn summary(host: &str, port: u16, sni: Option<&str>, pin: bool) -> String {
    let mut parts = vec!["Trojan".to_owned(), format!("{host}:{port}")];
    if let Some(sni) = sni.filter(|sni| !sni.eq_ignore_ascii_case(host)) {
        parts.push(format!("SNI {sni}"));
    }
    if pin { parts.push("证书指纹已固定".to_owned()); }
    parts.join(" · ")
}

/// Parses `trojan://<password>@<host>[:<port>][/][?query][#name]`. The
/// password may be left out so the editor can keep a saved one.
pub fn parse_uri(input: &str) -> Result<ParsedTrojan, String> {
    let text = input.trim();
    let Some((scheme, rest)) = text.split_once("://") else {
        return Err("不是有效的 Trojan 链接，应以 trojan:// 开头".into());
    };
    if !scheme.eq_ignore_ascii_case("trojan") {
        if scheme.to_ascii_lowercase().starts_with("trojan") {
            return Err(format!("不支持：{scheme}://"));
        }
        return Err("不是有效的 Trojan 链接，应以 trojan:// 开头".into());
    }
    let (rest, name) = match rest.split_once('#') {
        Some((rest, fragment)) => {
            let decoded = percent_decode(fragment).ok_or_else(|| "链接名称的百分号编码无效".to_string())?;
            let clean = decoded.trim().to_owned();
            (rest, (!clean.is_empty()).then_some(clean))
        }
        None => (rest, None),
    };
    let (rest, query) = match rest.split_once('?') {
        Some((rest, query)) => (rest, Some(query)),
        None => (rest, None),
    };
    let authority = match rest.split_once('/') {
        Some((authority, "")) => authority,
        Some((_, path)) => return Err(format!("不支持：链接路径 /{path}（WebSocket 等传输方式）")),
        None => rest,
    };
    let (password, host_port) = match authority.rsplit_once('@') {
        Some(("", _)) => return Err("@ 前面的密码是空的".into()),
        Some((raw, host_port)) => {
            let decoded = percent_decode(raw).ok_or_else(|| "密码的百分号编码无效".to_string())?;
            if !valid_password(&decoded) { return Err("密码无效".into()); }
            (Some(decoded), host_port)
        }
        None => (None, authority),
    };
    if host_port.starts_with('[') {
        return Err("暂不支持 IPv6 服务器地址，请用域名或 IPv4".into());
    }
    let (host, port) = match host_port.split_once(':') {
        Some((_, port)) if port.contains(':') => return Err("暂不支持 IPv6 服务器地址，请用域名或 IPv4".into()),
        Some((host, "")) => (host, DEFAULT_PORT),
        Some((host, port)) => (host, port.parse::<u16>().ok().filter(|p| *p > 0)
            .ok_or_else(|| "端口是 1–65535 之间的数字".to_string())?),
        None => (host_port, DEFAULT_PORT),
    };
    if !is_valid_host(host) {
        return Err("服务器地址只能是域名或 IPv4，例如 proxy.example.com 或 203.0.113.10".into());
    }
    let mut sni = None;
    let mut pin = None;
    for pair in query.unwrap_or("").split('&').filter(|pair| !pair.is_empty()) {
        let (raw_key, raw_value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode(raw_key).ok_or_else(|| "链接参数的百分号编码无效".to_string())?;
        let value = percent_decode(raw_value).ok_or_else(|| format!("参数 {key} 的百分号编码无效"))?;
        let lower = value.to_ascii_lowercase();
        match key.to_ascii_lowercase().as_str() {
            "sni" | "peer" => {
                if value.is_empty() { continue; }
                if !valid_sni(&value) { return Err("sni 必须是有效的域名".into()); }
                sni = Some(value);
            }
            "pinsha256" => if !value.is_empty() { pin = Some(normalize_pin_sha256(&value)?); },
            "allowinsecure" | "insecure" => match lower.as_str() {
                "" | "0" | "false" | "no" => {}
                "1" | "true" | "yes" => return Err("不支持跳过证书校验（allowInsecure=1），自签证书请改用 pinSHA256 指纹".into()),
                _ => return Err(format!("{key} 参数值无效：{value}")),
            },
            "type" => if !matches!(lower.as_str(), "" | "tcp" | "original") {
                return Err(format!("不支持：type={value}（只支持直接走 TCP）"));
            },
            "security" => if !matches!(lower.as_str(), "" | "tls") {
                return Err(format!("不支持：security={value}（只支持 TLS）"));
            },
            "alpn" | "fp" | "headertype" => {}
            _ => return Err(format!("不支持：{key}")),
        }
    }
    if host.parse::<Ipv4Addr>().is_ok() && sni.is_none() && pin.is_none() {
        return Err("服务器写成 IP 且没填 sni 时，必须带 pinSHA256 证书指纹".into());
    }
    Ok(ParsedTrojan {
        summary: summary(host, port, sni.as_deref(), pin.is_some()),
        host: host.to_owned(), port, password, sni, pin_sha256: pin, name,
    })
}

impl TrojanSpec {
    /// `"trojan <host> <port> auth=<enc> [sni=<enc>] [pin=<hex>] [cisco=1]"`.
    pub fn parse_rule_line(text: &str) -> Option<Self> {
        let mut parts = text.split_whitespace();
        if parts.next()? != "trojan" { return None; }
        let host = percent_decode(parts.next()?)?;
        if !is_valid_host(&host) { return None; }
        let port = parts.next()?.parse::<u16>().ok().filter(|p| *p > 0)?;
        let (mut password, mut sni, mut pin, mut via_cisco) = (None, None, None, false);
        for field in parts {
            let (key, raw) = field.split_once('=')?;
            let value = percent_decode(raw)?;
            match key {
                "auth" if valid_password(&value) => password = Some(value),
                "sni" if valid_sni(&value) => sni = Some(value),
                "pin" => pin = Some(normalize_pin_sha256(&value).ok()?),
                "cisco" if value == "1" => via_cisco = true,
                _ => return None,
            }
        }
        if host.parse::<Ipv4Addr>().is_ok() && sni.is_none() && pin.is_none() { return None; }
        Some(TrojanSpec { host, port, password: password?, sni, pin_sha256: pin, via_cisco })
    }

    pub fn to_rule_line(&self) -> String {
        let mut fields = vec![
            "trojan".to_owned(), percent_encode(&self.host), self.port.to_string(),
            format!("auth={}", percent_encode(&self.password)),
        ];
        if let Some(sni) = &self.sni { fields.push(format!("sni={}", percent_encode(sni))); }
        if let Some(pin) = &self.pin_sha256 { fields.push(format!("pin={pin}")); }
        if self.via_cisco { fields.push("cisco=1".to_owned()); }
        fields.join(" ")
    }

    /// The TLS server name: the explicit SNI, else the host when it is a name.
    pub fn server_name(&self) -> Option<&str> {
        self.sni.as_deref().or_else(|| self.host.parse::<Ipv4Addr>().is_err().then_some(self.host.as_str()))
    }
}
