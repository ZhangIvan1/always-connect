//! The Trojan request and UDP framing (trojan-gfw protocol).
//!
//! Request: hex(SHA224(password)) CRLF CMD ATYP DST.ADDR DST.PORT CRLF
//! payload…  CMD 1 = CONNECT, 3 = UDP ASSOCIATE. The server sends no reply
//! header; what comes back is the destination's data.
//! UDP frame: ATYP DST.ADDR DST.PORT LENGTH(2) CRLF payload.

use sha2::{Digest, Sha224};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

pub const CONNECT: u8 = 1;
pub const UDP_ASSOCIATE: u8 = 3;
/// Largest UDP payload one frame carries (the length field is 16 bits).
pub const MAX_UDP_PAYLOAD: usize = 65_535;

/// The destination as SOCKS5 writes it (Trojan reuses the encoding).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Address {
    V4(Ipv4Addr),
    V6(Ipv6Addr),
    Name(String),
}

impl Address {
    pub fn encode(&self, port: u16, out: &mut Vec<u8>) -> Result<(), &'static str> {
        match self {
            Address::V4(ip) => { out.push(1); out.extend_from_slice(&ip.octets()); }
            Address::V6(ip) => { out.push(4); out.extend_from_slice(&ip.octets()); }
            Address::Name(name) => {
                let bytes = name.as_bytes();
                if bytes.is_empty() || bytes.len() > 255 { return Err("网站名太长"); }
                out.push(3);
                out.push(bytes.len() as u8);
                out.extend_from_slice(bytes);
            }
        }
        out.extend_from_slice(&port.to_be_bytes());
        Ok(())
    }

    /// Decodes ATYP ADDR PORT at the start of `bytes`. None: incomplete;
    /// Some(Err): malformed.
    pub fn decode(bytes: &[u8]) -> Option<Result<(Address, u16, usize), &'static str>> {
        let kind = *bytes.first()?;
        let (address, end) = match kind {
            1 => {
                let raw: [u8; 4] = bytes.get(1..5)?.try_into().ok()?;
                (Address::V4(Ipv4Addr::from(raw)), 5)
            }
            4 => {
                let raw: [u8; 16] = bytes.get(1..17)?.try_into().ok()?;
                (Address::V6(Ipv6Addr::from(raw)), 17)
            }
            3 => {
                let length = *bytes.get(1)? as usize;
                let raw = bytes.get(2..2 + length)?;
                match std::str::from_utf8(raw) {
                    Ok(name) if !name.is_empty() => (Address::Name(name.to_owned()), 2 + length),
                    _ => return Some(Err("网站名无效")),
                }
            }
            _ => return Some(Err("地址类型无效")),
        };
        let port = u16::from_be_bytes(bytes.get(end..end + 2)?.try_into().ok()?);
        Some(Ok((address, port, end + 2)))
    }
}

impl From<SocketAddr> for Address {
    fn from(addr: SocketAddr) -> Self {
        match addr {
            SocketAddr::V4(v4) => Address::V4(*v4.ip()),
            SocketAddr::V6(v6) => Address::V6(*v6.ip()),
        }
    }
}

/// The 56 lowercase hex characters the server compares.
pub fn password_hash(password: &str) -> String {
    Sha224::digest(password.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// The request header for `command` to `address:port`.
pub fn request(password_hash: &str, command: u8, address: &Address, port: u16) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::with_capacity(56 + 2 + 1 + 1 + 258 + 2);
    out.extend_from_slice(password_hash.as_bytes());
    out.extend_from_slice(b"\r\n");
    out.push(command);
    address.encode(port, &mut out)?;
    out.extend_from_slice(b"\r\n");
    Ok(out)
}

/// One UDP frame for the stream.
pub fn udp_frame(address: &Address, port: u16, payload: &[u8], out: &mut Vec<u8>) -> Result<(), &'static str> {
    if payload.len() > MAX_UDP_PAYLOAD { return Err("UDP 包太大"); }
    address.encode(port, out)?;
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(payload);
    Ok(())
}

/// Takes one complete UDP frame from the front of `buffer`.
/// None: wait for more bytes; Some(Err): the stream is broken.
pub fn take_udp_frame(buffer: &mut Vec<u8>) -> Option<Result<(Address, u16, Vec<u8>), &'static str>> {
    let (address, port, used) = match Address::decode(buffer)? {
        Ok(decoded) => decoded,
        Err(error) => return Some(Err(error)),
    };
    let length = u16::from_be_bytes(buffer.get(used..used + 2)?.try_into().ok()?) as usize;
    if buffer.get(used + 2..used + 4)? != b"\r\n" { return Some(Err("UDP 帧格式不对")); }
    let start = used + 4;
    let payload = buffer.get(start..start + length)?.to_vec();
    buffer.drain(..start + length);
    Some(Ok((address, port, payload)))
}
