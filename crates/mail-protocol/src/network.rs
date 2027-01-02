//! Unified outbound network transport: HTTP/SOCKS5 global proxy (with bypass whitelist)
//! and custom / encrypted DNS resolution (`System`, `PlainUdp`, RFC 7858 `DoT`, RFC 8484 `DoH`).
//! Zero new dependencies; `StrictTlsConnector` preserves end-to-end target certificate verification.

use crate::http_wire::{HttpReadLimits, read_http_response};
use crate::tls::StrictTlsConnector;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STD;
use mail_core::EgressCategory;
use mail_core::domain::{DnsConfig, DnsMode, ProxyConfig, ProxyMode};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant};
use url::Url;
use zeroize::Zeroizing;

const MAX_DNS_MSG_BYTES: usize = 65_535;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_DOH_BODY_BYTES: usize = 64 * 1024;

/// Lock-free outbound egress audit callback invoked by custom DNS (`PlainUdp`/`DoT`/`DoH`)
/// and proxy tunnel failures: `(category, target_host, reason, bytes_sent, allowed)`.
pub type NetworkEgressSink =
    Arc<dyn Fn(EgressCategory, &str, &str, u64, bool) + Send + Sync>;

/// Runtime outbound transport bundle combining global proxy settings,
/// decrypted in-memory proxy password (never logged or persisted in settings JSON),
/// custom/encrypted DNS configuration, and optional egress audit sink.
#[derive(Clone, Default)]
pub struct NetworkTransportConfig {
    pub proxy: ProxyConfig,
    pub proxy_password: Option<Zeroizing<String>>,
    pub dns: DnsConfig,
    pub egress_sink: Option<NetworkEgressSink>,
}

impl std::fmt::Debug for NetworkTransportConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetworkTransportConfig")
            .field("proxy", &self.proxy)
            .field(
                "proxy_password",
                &self.proxy_password.as_ref().map(|_| "[REDACTED]"),
            )
            .field("dns", &self.dns)
            .field("has_egress_sink", &self.egress_sink.is_some())
            .finish()
    }
}

impl NetworkTransportConfig {
    pub fn new(proxy: ProxyConfig, proxy_password: Option<String>, dns: DnsConfig) -> Self {
        Self {
            proxy,
            proxy_password: proxy_password.map(Zeroizing::new),
            dns,
            egress_sink: None,
        }
    }

    pub fn with_egress_sink(mut self, sink: NetworkEgressSink) -> Self {
        self.egress_sink = Some(sink);
        self
    }

    /// Returns a clone with `egress_sink` cleared (used by explicit diagnostic tests that record
    /// their own detailed ledger row to avoid double-logging).
    pub fn without_egress_sink(&self) -> Self {
        let mut c = self.clone();
        c.egress_sink = None;
        c
    }

    pub(crate) fn emit_egress(
        &self,
        category: EgressCategory,
        target_host: &str,
        reason: &str,
        bytes_sent: u64,
        allowed: bool,
    ) {
        if let Some(sink) = &self.egress_sink {
            sink(category, target_host, reason, bytes_sent, allowed);
        }
    }

    pub fn should_use_proxy_for(&self, host: &str) -> bool {
        self.proxy.mode != ProxyMode::Disabled
            && !self.proxy.host.trim().is_empty()
            && self.proxy.port > 0
            && !should_bypass_proxy(host, &self.proxy.bypass_list)
    }
}

static GLOBAL_TRANSPORT: OnceLock<RwLock<NetworkTransportConfig>> = OnceLock::new();

fn global_slot() -> &'static RwLock<NetworkTransportConfig> {
    GLOBAL_TRANSPORT.get_or_init(|| RwLock::new(NetworkTransportConfig::default()))
}

/// Replaces the process-wide outbound network transport snapshot.
pub fn set_global_network_transport(cfg: NetworkTransportConfig) {
    if let Ok(mut guard) = global_slot().write() {
        *guard = cfg;
    }
}

/// Returns a cloned snapshot of the active outbound network transport configuration.
pub fn global_network_transport() -> NetworkTransportConfig {
    global_slot()
        .read()
        .map(|g| g.clone())
        .unwrap_or_default()
}

/// Evaluates whether `host` matches any entry in the proxy bypass whitelist.
/// Supports exact hostnames, wildcard `*.domain`, suffix `.domain`, IP literals, and IPv4/IPv6 CIDRs.
pub fn should_bypass_proxy(host: &str, bypass_list: &[String]) -> bool {
    let target = normalize_host(host);
    if target.is_empty() {
        return true;
    }
    let target_ip = target.parse::<IpAddr>().ok();

    for raw_rule in bypass_list {
        for piece in raw_rule.split([',', ';', '\n', '\r']) {
            let rule = piece.trim();
            if rule.is_empty() {
                continue;
            }
            if rule == "*" {
                return true;
            }
            // CIDR check (e.g. `10.0.0.0/8`, `fc00::/7`)
            if let Some((net_s, prefix_s)) = rule.split_once('/') {
                if let (Some(ip), Ok(net_ip), Ok(prefix)) = (
                    target_ip,
                    normalize_host(net_s).parse::<IpAddr>(),
                    prefix_s.trim().parse::<u8>(),
                ) {
                    if ip_in_cidr(ip, net_ip, prefix) {
                        return true;
                    }
                }
                continue;
            }
            let rule_norm = normalize_host(rule);
            if let (Some(ip), Ok(rule_ip)) = (target_ip, rule_norm.parse::<IpAddr>()) {
                if ip == rule_ip {
                    return true;
                }
                continue;
            }
            if let Some(suffix) = rule_norm.strip_prefix("*.") {
                if target == suffix || target.ends_with(&format!(".{suffix}")) {
                    return true;
                }
            } else if let Some(suffix) = rule_norm.strip_prefix('.') {
                if target == suffix || target.ends_with(&format!(".{suffix}")) {
                    return true;
                }
            } else if target == rule_norm {
                return true;
            }
        }
    }
    false
}

fn normalize_host(h: &str) -> String {
    h.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn ip_in_cidr(ip: IpAddr, net: IpAddr, prefix_len: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) if prefix_len <= 32 => {
            if prefix_len == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - prefix_len);
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) if prefix_len <= 128 => {
            if prefix_len == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - prefix_len);
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

/// Opens a TCP connection to `host:port` honoring the configured global proxy,
/// bypass whitelist, and custom/encrypted DNS resolver.
pub fn connect_tcp_with_transport(
    host: &str,
    port: u16,
    timeout: Duration,
    cfg: &NetworkTransportConfig,
) -> Result<TcpStream, String> {
    if cfg.should_use_proxy_for(host) {
        return connect_via_proxy(host, port, timeout, cfg);
    }
    connect_direct_tcp(host, port, timeout, cfg, true)
}

/// Opens a direct TCP socket bypassing proxy (used for proxy server itself and bypassed hosts).
fn connect_direct_tcp(
    host: &str,
    port: u16,
    timeout: Duration,
    cfg: &NetworkTransportConfig,
    allow_custom_dns: bool,
) -> Result<TcpStream, String> {
    let addrs = if let Ok(ip) = normalize_host(host).parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else if allow_custom_dns && cfg.dns.mode != DnsMode::System {
        resolve_host_ips_direct(host, port, &cfg.dns, timeout)?
    } else {
        resolve_system_addrs(host, port)?
    };
    connect_first_reachable(&addrs, host, port, timeout)
}

fn connect_first_reachable(
    addrs: &[SocketAddr],
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<TcpStream, String> {
    if addrs.is_empty() {
        return Err(format!("DNS returned no addresses for `{host}:{port}`"));
    }
    let started = Instant::now();
    let mut last_err = String::from("no address attempted");
    for addr in addrs {
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            last_err = "total connect timeout exceeded".to_owned();
            break;
        }
        match TcpStream::connect_timeout(addr, remaining) {
            Ok(sock) => {
                sock.set_read_timeout(Some(timeout))
                    .map_err(|e| format!("set TCP read timeout failed: {e}"))?;
                sock.set_write_timeout(Some(timeout))
                    .map_err(|e| format!("set TCP write timeout failed: {e}"))?;
                return Ok(sock);
            }
            Err(err) => last_err = err.to_string(),
        }
    }
    Err(format!("connect `{host}:{port}` failed: {last_err}"))
}

pub(crate) fn connect_via_proxy(
    target_host: &str,
    target_port: u16,
    timeout: Duration,
    cfg: &NetworkTransportConfig,
) -> Result<TcpStream, String> {
    let proxy_host = cfg.proxy.host.trim();
    let proxy_port = cfg.proxy.port;
    // Never recurse through proxy when dialing the proxy server itself.
    let mut sock = match connect_direct_tcp(proxy_host, proxy_port, timeout, cfg, false) {
        Ok(s) => s,
        Err(e) => {
            cfg.emit_egress(
                EgressCategory::DnsAndProxy,
                &format!("{proxy_host}:{proxy_port}"),
                &format!("Proxy connect failed for `{target_host}:{target_port}`: {e}"),
                0,
                false,
            );
            return Err(e);
        }
    };
    let tunnel_res = match cfg.proxy.mode {
        ProxyMode::Http => http_connect_tunnel(
            &mut sock,
            target_host,
            target_port,
            cfg.proxy.username.as_deref(),
            cfg.proxy_password.as_deref().map(String::as_str),
        ),
        ProxyMode::Socks5 => socks5_connect_tunnel(
            &mut sock,
            target_host,
            target_port,
            cfg.proxy.username.as_deref(),
            cfg.proxy_password.as_deref().map(String::as_str),
        ),
        ProxyMode::Disabled => Ok(()),
    };
    if let Err(e) = tunnel_res {
        cfg.emit_egress(
            EgressCategory::DnsAndProxy,
            &format!("{proxy_host}:{proxy_port}"),
            &format!("Proxy tunnel failed for `{target_host}:{target_port}`: {e}"),
            0,
            false,
        );
        return Err(e);
    }
    Ok(sock)
}

fn http_connect_tunnel(
    sock: &mut TcpStream,
    target_host: &str,
    target_port: u16,
    username: Option<&str>,
    password: Option<&str>,
) -> Result<(), String> {
    let authority = format_authority(target_host, target_port);
    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(user) = username.map(str::trim).filter(|u| !u.is_empty()) {
        let pass = password.unwrap_or("");
        let token = B64_STD.encode(format!("{user}:{pass}").as_bytes());
        req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    req.push_str("\r\n");
    sock.write_all(req.as_bytes())
        .and_then(|()| sock.flush())
        .map_err(|e| format!("HTTP CONNECT send failed: {e}"))?;

    let header = read_http_header_block(sock)?;
    let status_line = header.lines().next().unwrap_or("");
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if !(200..300).contains(&code) {
        return Err(format!("HTTP proxy rejected CONNECT `{authority}`: {status_line}"));
    }
    Ok(())
}

fn socks5_connect_tunnel(
    sock: &mut TcpStream,
    target_host: &str,
    target_port: u16,
    username: Option<&str>,
    password: Option<&str>,
) -> Result<(), String> {
    let user_opt = username.map(str::trim).filter(|u| !u.is_empty());
    let methods: &[u8] = if user_opt.is_some() {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };
    sock.write_all(methods)
        .and_then(|()| sock.flush())
        .map_err(|e| format!("SOCKS5 greeting send failed: {e}"))?;

    let mut chosen = [0u8; 2];
    sock.read_exact(&mut chosen)
        .map_err(|e| format!("SOCKS5 greeting read failed: {e}"))?;
    if chosen[0] != 0x05 {
        return Err(format!("SOCKS5 invalid version byte: {}", chosen[0]));
    }
    match chosen[1] {
        0x00 => {}
        0x02 => {
            let user = user_opt.ok_or_else(|| "SOCKS5 server requires username/password".to_owned())?;
            let pass = password.unwrap_or("");
            if user.len() > 255 || pass.len() > 255 {
                return Err("SOCKS5 username/password exceeds 255 bytes".to_owned());
            }
            let mut auth = Vec::with_capacity(3 + user.len() + pass.len());
            auth.push(0x01); // RFC 1929 subnegotiation version
            auth.push(user.len() as u8);
            auth.extend_from_slice(user.as_bytes());
            auth.push(pass.len() as u8);
            auth.extend_from_slice(pass.as_bytes());
            sock.write_all(&auth)
                .and_then(|()| sock.flush())
                .map_err(|e| format!("SOCKS5 auth send failed: {e}"))?;
            let mut auth_resp = [0u8; 2];
            sock.read_exact(&mut auth_resp)
                .map_err(|e| format!("SOCKS5 auth read failed: {e}"))?;
            if auth_resp[1] != 0x00 {
                return Err("SOCKS5 authentication rejected".to_owned());
            }
        }
        0xFF => return Err("SOCKS5 server rejected all offered auth methods".to_owned()),
        other => return Err(format!("SOCKS5 unsupported auth method: {other}")),
    }

    // Build CONNECT request; use ATYP=0x03 (domain name) for remote DNS resolution (zero local leak).
    let mut req = Vec::with_capacity(target_host.len() + 10);
    req.extend_from_slice(&[0x05, 0x01, 0x00]); // VER=5, CMD=CONNECT, RSV=0
    let clean_host = target_host.trim().trim_start_matches('[').trim_end_matches(']');
    match clean_host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            req.push(0x01);
            req.extend_from_slice(&v4.octets());
        }
        Ok(IpAddr::V6(v6)) => {
            req.push(0x04);
            req.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            let hbytes = clean_host.as_bytes();
            if hbytes.is_empty() || hbytes.len() > 255 {
                return Err(format!("SOCKS5 invalid domain name `{target_host}`"));
            }
            req.push(0x03);
            req.push(hbytes.len() as u8);
            req.extend_from_slice(hbytes);
        }
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    sock.write_all(&req)
        .and_then(|()| sock.flush())
        .map_err(|e| format!("SOCKS5 CONNECT send failed: {e}"))?;

    let mut hdr = [0u8; 4];
    sock.read_exact(&mut hdr)
        .map_err(|e| format!("SOCKS5 reply read failed: {e}"))?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(format!(
            "SOCKS5 CONNECT failed (ver={}, rep=0x{:02x})",
            hdr[0], hdr[1]
        ));
    }
    // Drain BND.ADDR + BND.PORT
    let drain_len: usize = match hdr[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut len_b = [0u8; 1];
            sock.read_exact(&mut len_b)
                .map_err(|e| format!("SOCKS5 BND.ADDR len read failed: {e}"))?;
            (len_b[0] as usize) + 2
        }
        other => return Err(format!("SOCKS5 unknown BND ATYP: {other}")),
    };
    let mut discard = vec![0u8; drain_len];
    sock.read_exact(&mut discard)
        .map_err(|e| format!("SOCKS5 BND drain failed: {e}"))?;
    Ok(())
}

fn format_authority(host: &str, port: u16) -> String {
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    if clean.contains(':') {
        format!("[{clean}]:{port}")
    } else {
        format!("{clean}:{port}")
    }
}

fn read_http_header_block<R: Read>(reader: &mut R) -> Result<String, String> {
    let mut buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while buf.len() < MAX_HTTP_HEADER_BYTES {
        let n = reader
            .read(&mut byte)
            .map_err(|e| format!("read HTTP header failed: {e}"))?;
        if n == 0 {
            break;
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    String::from_utf8(buf).map_err(|e| format!("HTTP header not UTF-8: {e}"))
}

fn resolve_system_addrs(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    (clean, port)
        .to_socket_addrs()
        .map(|it| it.collect())
        .map_err(|e| format!("resolve `{host}:{port}` failed: {e}"))
}

/// Resolves `host` to `SocketAddr` list with `port` using the configured DNS mode.
/// For direct / bypassed connections, does NOT use proxy for `PlainUdp`.
pub fn resolve_host_ips_with_transport(
    host: &str,
    port: u16,
    timeout: Duration,
    cfg: &NetworkTransportConfig,
) -> Result<Vec<SocketAddr>, String> {
    if let Ok(ip) = normalize_host(host).parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    match cfg.dns.mode {
        DnsMode::System => resolve_system_addrs(host, port),
        DnsMode::PlainUdp => resolve_host_ips_direct(host, port, &cfg.dns, timeout),
        DnsMode::DoT | DnsMode::DoH => resolve_host_ips_encrypted(host, port, cfg, timeout),
    }
}

fn resolve_host_ips_direct(
    host: &str,
    port: u16,
    dns: &DnsConfig,
    timeout: Duration,
) -> Result<Vec<SocketAddr>, String> {
    let tmp_cfg = NetworkTransportConfig {
        proxy: ProxyConfig::default(),
        proxy_password: None,
        dns: dns.clone(),
        egress_sink: global_network_transport().egress_sink,
    };
    match dns.mode {
        DnsMode::System => resolve_system_addrs(host, port),
        DnsMode::PlainUdp => query_a_aaaa_via_fn(host, port, |qname, qtype, tx_id| {
            let (pkt, _srv, _s, _r) = query_dns_wire_with_transport(qname, qtype, tx_id, &tmp_cfg, timeout)?;
            Ok(pkt)
        }),
        DnsMode::DoT | DnsMode::DoH => resolve_host_ips_encrypted(host, port, &tmp_cfg, timeout),
    }
}

fn resolve_host_ips_encrypted(
    host: &str,
    port: u16,
    cfg: &NetworkTransportConfig,
    timeout: Duration,
) -> Result<Vec<SocketAddr>, String> {
    query_a_aaaa_via_fn(host, port, |qname, qtype, tx_id| {
        let (pkt, _srv, _s, _r) = query_dns_wire_with_transport(qname, qtype, tx_id, cfg, timeout)?;
        Ok(pkt)
    })
}

fn random_dns_tx_id() -> u16 {
    let mut b = [0u8; 2];
    if getrandom::fill(&mut b).is_ok() {
        u16::from_be_bytes(b)
    } else {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0x42A1);
        (nanos ^ (nanos >> 16)) as u16
    }
}

fn query_a_aaaa_via_fn<F>(host: &str, port: u16, mut f: F) -> Result<Vec<SocketAddr>, String>
where
    F: FnMut(&str, u16, u16) -> Result<Vec<u8>, String>,
{
    let mut out = Vec::new();
    let mut last_err = None;
    for qtype in [1u16, 28u16] {
        let tx_id = random_dns_tx_id();
        match f(host, qtype, tx_id) {
            Ok(pkt) => {
                if let Ok(ips) = parse_dns_addr_response(&pkt, tx_id) {
                    for ip in ips {
                        out.push(SocketAddr::new(ip, port));
                    }
                }
            }
            Err(e) => last_err = Some(e),
        }
    }
    if out.is_empty() {
        return Err(last_err.unwrap_or_else(|| format!("DNS returned no A/AAAA records for `{host}`")));
    }
    Ok(out)
}

/// Queries TXT records using the configured DNS transport (`PlainUdp`, `DoT`, or `DoH`).
/// Returns `(txt_records, resolver_label, bytes_sent, bytes_received)`.
pub fn query_txt_records_with_transport(
    qname: &str,
    cfg: &NetworkTransportConfig,
    timeout: Duration,
) -> Result<(Vec<String>, String, u64, u64), String> {
    let tx_id = random_dns_tx_id();
    let (pkt, srv, sent, recv) = query_dns_wire_with_transport(qname, 16, tx_id, cfg, timeout)?;
    let txts = parse_dns_txt_response_generic(&pkt, tx_id)?;
    Ok((txts, srv, sent, recv))
}

fn query_dns_wire_with_transport(
    qname: &str,
    qtype: u16,
    tx_id: u16,
    cfg: &NetworkTransportConfig,
    timeout: Duration,
) -> Result<(Vec<u8>, String, u64, u64), String> {
    let (mode_label, res) = match cfg.dns.mode {
        DnsMode::System => {
            return Err("DnsMode::System does not use custom DNS wire transport".to_owned());
        }
        DnsMode::PlainUdp => (
            "DNS UDP",
            query_dns_plain_udp(qname, qtype, tx_id, &cfg.dns, timeout),
        ),
        DnsMode::DoT => ("DoT", query_dns_dot(qname, qtype, tx_id, cfg, timeout)),
        DnsMode::DoH => ("DoH", query_dns_doh(qname, qtype, tx_id, cfg, timeout)),
    };
    match &res {
        Ok((_pkt, srv, sent, _recv)) => {
            cfg.emit_egress(
                EgressCategory::DnsAndProxy,
                srv,
                &format!("{mode_label} query `{qname}` (qtype={qtype})"),
                *sent,
                true,
            );
        }
        Err(err) => {
            let srv = cfg
                .dns
                .servers
                .first()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .unwrap_or("custom-dns");
            cfg.emit_egress(
                EgressCategory::DnsAndProxy,
                srv,
                &format!("{mode_label} query `{qname}` failed: {err}"),
                0,
                false,
            );
        }
    }
    res
}

fn query_dns_plain_tcp_fallback(
    addr: SocketAddr,
    query: &[u8],
    timeout: Duration,
) -> Result<(Vec<u8>, u64, u64), String> {
    let mut tcp = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("DNS TCP fallback connect {addr}: {e}"))?;
    let _ = tcp.set_read_timeout(Some(timeout));
    let _ = tcp.set_write_timeout(Some(timeout));
    let len_b = (query.len() as u16).to_be_bytes();
    tcp.write_all(&len_b)
        .and_then(|()| tcp.write_all(query))
        .and_then(|()| tcp.flush())
        .map_err(|e| format!("DNS TCP fallback write {addr}: {e}"))?;
    let mut rlen_b = [0u8; 2];
    tcp.read_exact(&mut rlen_b)
        .map_err(|e| format!("DNS TCP fallback length read {addr}: {e}"))?;
    let rlen = u16::from_be_bytes(rlen_b) as usize;
    let mut body = vec![0u8; rlen];
    tcp.read_exact(&mut body)
        .map_err(|e| format!("DNS TCP fallback body read {addr}: {e}"))?;
    Ok((body, (2 + query.len()) as u64, (2 + rlen) as u64))
}

fn query_dns_plain_udp(
    qname: &str,
    qtype: u16,
    tx_id: u16,
    dns: &DnsConfig,
    timeout: Duration,
) -> Result<(Vec<u8>, String, u64, u64), String> {
    let servers = effective_dns_servers(dns);
    if servers.is_empty() {
        return Err("No custom DNS server configured".to_owned());
    }
    let query = build_dns_query(qname, qtype, tx_id);
    let mut last_err = String::from("no DNS server attempted");
    for server in servers {
        let addr = parse_host_port(&server, 53).and_then(|(h, p)| {
            let ip: IpAddr = normalize_host(&h)
                .parse()
                .map_err(|_| format!("PlainUdp DNS server must be IP address: `{server}`"))?;
            Ok(SocketAddr::new(ip, p))
        });
        let addr = match addr {
            Ok(a) => a,
            Err(e) => {
                last_err = e;
                continue;
            }
        };
        let bind_addr = if addr.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let sock = match UdpSocket::bind(bind_addr) {
            Ok(s) => s,
            Err(e) => {
                last_err = format!("bind DNS UDP: {e}");
                continue;
            }
        };
        if let Err(e) = sock.connect(addr) {
            last_err = format!("connect DNS UDP {addr}: {e}");
            continue;
        }
        let _ = sock.set_read_timeout(Some(timeout));
        let _ = sock.set_write_timeout(Some(timeout));
        let sent = match sock.send(&query) {
            Ok(n) => n as u64,
            Err(e) => {
                last_err = format!("send DNS UDP to {addr}: {e}");
                continue;
            }
        };
        let mut buf = vec![0u8; MAX_DNS_MSG_BYTES];
        match sock.recv(&mut buf) {
            Ok(n) => {
                buf.truncate(n);
                // RFC 1035 §4.2.2: if TC bit (0x02) is set, retry over TCP.
                if buf.len() >= 12 && (buf[2] & 0x02) != 0 {
                    match query_dns_plain_tcp_fallback(addr, &query, timeout) {
                        Ok((tcp_body, ts, tr)) => {
                            return Ok((tcp_body, format!("tcp://{addr}"), sent + ts, n as u64 + tr));
                        }
                        Err(e) => {
                            last_err = e;
                            continue;
                        }
                    }
                }
                return Ok((buf, addr.to_string(), sent, n as u64));
            }
            Err(e) => {
                last_err = format!("recv DNS UDP from {addr}: {e}");
            }
        }
    }
    Err(last_err)
}

fn query_dns_dot(
    qname: &str,
    qtype: u16,
    tx_id: u16,
    cfg: &NetworkTransportConfig,
    timeout: Duration,
) -> Result<(Vec<u8>, String, u64, u64), String> {
    let servers = effective_dns_servers(&cfg.dns);
    if servers.is_empty() {
        return Err("No DoT server configured".to_owned());
    }
    let query = build_dns_query(qname, qtype, tx_id);
    let len_prefix = (query.len() as u16).to_be_bytes();
    let tls_conn = StrictTlsConnector::new()?;
    let mut last_err = String::from("no DoT server attempted");

    for raw in servers {
        let cleaned = raw.trim().strip_prefix("tls://").unwrap_or(raw.trim());
        let (host, port) = match parse_host_port(cleaned, 853) {
            Ok(hp) => hp,
            Err(e) => {
                last_err = e;
                continue;
            }
        };
        let sni = cfg
            .dns
            .dot_tls_server_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&host);
        let tcp_res = if cfg.should_use_proxy_for(&host) {
            connect_via_proxy(&host, port, timeout, cfg)
        } else {
            connect_with_bootstrap(&host, port, &cfg.dns.bootstrap_ips, timeout)
        };
        let tcp = match tcp_res {
            Ok(s) => s,
            Err(e) => {
                last_err = format!("DoT connect `{host}:{port}` failed: {e}");
                continue;
            }
        };
        let mut tls = match tls_conn.upgrade_starttls(tcp, sni, timeout) {
            Ok(s) => s,
            Err(e) => {
                last_err = format!("DoT TLS handshake `{sni}` failed: {e}");
                continue;
            }
        };
        if let Err(e) = tls
            .write_all(&len_prefix)
            .and_then(|()| tls.write_all(&query))
            .and_then(|()| tls.flush())
        {
            last_err = format!("DoT write failed: {e}");
            continue;
        }
        let mut rlen_b = [0u8; 2];
        if let Err(e) = tls.read_exact(&mut rlen_b) {
            last_err = format!("DoT read length failed: {e}");
            continue;
        }
        let rlen = u16::from_be_bytes(rlen_b) as usize;
        let mut body = vec![0u8; rlen];
        if let Err(e) = tls.read_exact(&mut body) {
            last_err = format!("DoT read body failed: {e}");
            continue;
        }
        let sent = (2 + query.len()) as u64;
        let recv = (2 + body.len()) as u64;
        return Ok((body, format!("dot://{host}:{port}"), sent, recv));
    }
    Err(last_err)
}

fn query_dns_doh(
    qname: &str,
    qtype: u16,
    tx_id: u16,
    cfg: &NetworkTransportConfig,
    timeout: Duration,
) -> Result<(Vec<u8>, String, u64, u64), String> {
    let servers = effective_dns_servers(&cfg.dns);
    if servers.is_empty() {
        return Err("No DoH server URL configured".to_owned());
    }
    let query = build_dns_query(qname, qtype, tx_id);
    let tls_conn = StrictTlsConnector::new()?;
    let mut last_err = String::from("no DoH server attempted");

    for raw in servers {
        let url_str = if raw.contains("://") {
            raw.clone()
        } else {
            format!("https://{raw}/dns-query")
        };
        let parsed = match Url::parse(url_str.trim()) {
            Ok(u) if u.scheme() == "https" => u,
            Ok(_) => {
                last_err = format!("DoH URL must use https:// (`{raw}`)");
                continue;
            }
            Err(e) => {
                last_err = format!("invalid DoH URL `{raw}`: {e}");
                continue;
            }
        };
        let Some(host) = parsed.host_str().map(str::to_owned) else {
            last_err = format!("DoH URL missing host (`{raw}`)");
            continue;
        };
        let port = parsed.port_or_known_default().unwrap_or(443);
        let mut path = parsed.path().to_owned();
        if path.is_empty() {
            path.push_str("/dns-query");
        }
        if let Some(q) = parsed.query() {
            path.push('?');
            path.push_str(q);
        }
        let host_hdr = if port == 443 {
            host.clone()
        } else {
            format!("{host}:{port}")
        };
        let tcp_res = if cfg.should_use_proxy_for(&host) {
            connect_via_proxy(&host, port, timeout, cfg)
        } else {
            connect_with_bootstrap(&host, port, &cfg.dns.bootstrap_ips, timeout)
        };
        let tcp = match tcp_res {
            Ok(s) => s,
            Err(e) => {
                last_err = format!("DoH connect `{host}:{port}` failed: {e}");
                continue;
            }
        };
        let mut tls = match tls_conn.upgrade_starttls(tcp, &host, timeout) {
            Ok(s) => s,
            Err(e) => {
                last_err = format!("DoH TLS handshake `{host}` failed: {e}");
                continue;
            }
        };
        let header = format!(
            "POST {path} HTTP/1.1\r\nHost: {host_hdr}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            query.len()
        );
        if let Err(e) = tls
            .write_all(header.as_bytes())
            .and_then(|()| tls.write_all(&query))
            .and_then(|()| tls.flush())
        {
            last_err = format!("DoH send failed: {e}");
            continue;
        }
        let limits = HttpReadLimits {
            max_header_bytes: MAX_HTTP_HEADER_BYTES,
            max_body_bytes: MAX_DOH_BODY_BYTES,
            total_timeout: timeout,
            allow_close_notify_eof: true,
        };
        let resp = match read_http_response(&mut tls, &limits) {
            Ok(r) => r,
            Err(e) => {
                last_err = format!("DoH read failed: {e}");
                continue;
            }
        };
        if resp.status != 200 {
            last_err = format!("DoH response error ({url_str}): HTTP status {}", resp.status);
            continue;
        }
        let sent = (header.len() + query.len()) as u64;
        let recv = resp.raw_bytes_read as u64;
        return Ok((resp.body, url_str, sent, recv));
    }
    Err(last_err)
}

fn connect_with_bootstrap(
    host: &str,
    port: u16,
    bootstrap_ips: &[String],
    timeout: Duration,
) -> Result<TcpStream, String> {
    if let Ok(ip) = normalize_host(host).parse::<IpAddr>() {
        return connect_first_reachable(&[SocketAddr::new(ip, port)], host, port, timeout);
    }
    let mut addrs = Vec::new();
    for raw in bootstrap_ips {
        for piece in raw.split([',', ';', ' ', '\n']) {
            if let Ok(ip) = normalize_host(piece).parse::<IpAddr>() {
                addrs.push(SocketAddr::new(ip, port));
            }
        }
    }
    if addrs.is_empty() {
        addrs = resolve_system_addrs(host, port)?;
    }
    connect_first_reachable(&addrs, host, port, timeout)
}

fn effective_dns_servers(dns: &DnsConfig) -> Vec<String> {
    dns.servers
        .iter()
        .flat_map(|s| s.split([',', ';', '\n']))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn parse_host_port(raw: &str, default_port: u16) -> Result<(String, u16), String> {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix('[') {
        let (ip_part, tail) = rest
            .split_once(']')
            .ok_or_else(|| format!("invalid bracketed host `{raw}`"))?;
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| format!("invalid port in `{raw}`"))?
        } else {
            default_port
        };
        return Ok((ip_part.to_owned(), port));
    }
    if s.matches(':').count() == 1 {
        if let Some((h, p)) = s.rsplit_once(':') {
            if let Ok(port) = p.parse::<u16>() {
                return Ok((h.to_owned(), port));
            }
        }
    }
    Ok((s.to_owned(), default_port))
}

/// Encodes an RFC 1035 DNS query for arbitrary `qtype` (`1=A`, `28=AAAA`, `16=TXT`).
pub fn build_dns_query(qname: &str, qtype: u16, tx_id: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    for label in qname.trim_end_matches('.').split('.') {
        let bytes = label.as_bytes();
        let len = bytes.len().min(63);
        pkt.push(len as u8);
        pkt.extend_from_slice(&bytes[..len]);
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    pkt
}

/// Parses `A` (1) and `AAAA` (28) IP records from an RFC 1035 response packet.
pub fn parse_dns_addr_response(pkt: &[u8], expected_tx_id: u16) -> Result<Vec<IpAddr>, String> {
    let (ancount, mut off) = parse_dns_header_and_skip_questions(pkt, expected_tx_id)?;
    let mut ips = Vec::new();
    for _ in 0..ancount {
        off = skip_name_bounded(pkt, off)?;
        if off + 10 > pkt.len() {
            return Err("DNS answer RR truncated".to_owned());
        }
        let rtype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let rdlength = u16::from_be_bytes([pkt[off + 8], pkt[off + 9]]) as usize;
        off += 10;
        let end = off
            .checked_add(rdlength)
            .filter(|&e| e <= pkt.len())
            .ok_or("DNS RDATA out of bounds")?;
        if rtype == 1 && rdlength == 4 {
            ips.push(IpAddr::V4(Ipv4Addr::new(
                pkt[off],
                pkt[off + 1],
                pkt[off + 2],
                pkt[off + 3],
            )));
        } else if rtype == 28 && rdlength == 16 {
            let mut b = [0u8; 16];
            b.copy_from_slice(&pkt[off..end]);
            ips.push(IpAddr::V6(Ipv6Addr::from(b)));
        }
        off = end;
    }
    Ok(ips)
}

/// Parses `TXT` (16) records from an RFC 1035 response packet.
pub fn parse_dns_txt_response_generic(pkt: &[u8], expected_tx_id: u16) -> Result<Vec<String>, String> {
    let (ancount, mut off) = parse_dns_header_and_skip_questions(pkt, expected_tx_id)?;
    let mut out = Vec::new();
    for _ in 0..ancount {
        off = skip_name_bounded(pkt, off)?;
        if off + 10 > pkt.len() {
            return Err("DNS answer RR truncated".to_owned());
        }
        let rtype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let rdlength = u16::from_be_bytes([pkt[off + 8], pkt[off + 9]]) as usize;
        off += 10;
        let end = off
            .checked_add(rdlength)
            .filter(|&e| e <= pkt.len())
            .ok_or("DNS RDATA out of bounds")?;
        if rtype == 16 {
            let mut pos = off;
            let mut joined = String::new();
            while pos < end {
                let seg = pkt[pos] as usize;
                pos += 1;
                if pos + seg > end {
                    return Err("DNS TXT chunk out of bounds".to_owned());
                }
                joined.push_str(&String::from_utf8_lossy(&pkt[pos..pos + seg]));
                pos += seg;
            }
            if !joined.is_empty() {
                out.push(joined);
            }
        }
        off = end;
    }
    Ok(out)
}

fn parse_dns_header_and_skip_questions(pkt: &[u8], expected_tx_id: u16) -> Result<(usize, usize), String> {
    if pkt.len() < 12 {
        return Err("DNS packet shorter than 12 bytes".to_owned());
    }
    let rx_id = u16::from_be_bytes([pkt[0], pkt[1]]);
    if rx_id != expected_tx_id {
        return Err("DNS transaction ID mismatch".to_owned());
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    let rcode = flags & 0x000F;
    if rcode != 0 {
        return Err(format!("DNS server returned RCODE={rcode}"));
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let mut off = 12usize;
    for _ in 0..qdcount {
        off = skip_name_bounded(pkt, off)?;
        off = off
            .checked_add(4)
            .filter(|&e| e <= pkt.len())
            .ok_or("DNS question truncated")?;
    }
    Ok((ancount, off))
}

fn skip_name_bounded(pkt: &[u8], mut off: usize) -> Result<usize, String> {
    let mut jumps = 0usize;
    while off < pkt.len() {
        let len = pkt[off];
        if len == 0 {
            return Ok(off + 1);
        }
        if (len & 0xC0) == 0xC0 {
            if off + 1 >= pkt.len() {
                return Err("Truncated DNS compression pointer".to_owned());
            }
            return Ok(off + 2);
        }
        jumps += 1;
        if jumps > 64 {
            return Err("DNS name exceeds label limit".to_owned());
        }
        off = off
            .checked_add(1 + len as usize)
            .filter(|&p| p <= pkt.len())
            .ok_or("DNS label out of bounds")?;
    }
    Err("Unterminated DNS name".to_owned())
}

/// Tests configured proxy tunnel latency by dialing `test_host:test_port` through it.
pub fn test_proxy_connectivity(
    cfg: &NetworkTransportConfig,
    test_host: &str,
    test_port: u16,
    timeout: Duration,
) -> Result<u64, String> {
    if cfg.proxy.mode == ProxyMode::Disabled {
        return Err("Proxy is disabled".to_owned());
    }
    if cfg.proxy.host.trim().is_empty() || cfg.proxy.port == 0 {
        return Err("Proxy host/port is empty".to_owned());
    }
    let started = Instant::now();
    let _sock = connect_via_proxy(test_host, test_port, timeout, cfg)?;
    Ok(started.elapsed().as_millis() as u64)
}

/// Tests configured DNS resolution (`test_domain`) and returns `(ips, elapsed_ms, label)`.
pub fn test_dns_resolution(
    cfg: &NetworkTransportConfig,
    test_domain: &str,
    timeout: Duration,
) -> Result<(Vec<String>, u64, String), String> {
    let started = Instant::now();
    let label = match cfg.dns.mode {
        DnsMode::System => "system".to_owned(),
        DnsMode::PlainUdp => format!("udp://{}", cfg.dns.servers.join(",")),
        DnsMode::DoT => format!("dot://{}", cfg.dns.servers.join(",")),
        DnsMode::DoH => cfg.dns.servers.join(","),
    };
    let clean_cfg = cfg.without_egress_sink();
    let addrs = resolve_host_ips_with_transport(test_domain, 443, timeout, &clean_cfg)?;
    let ips: Vec<String> = addrs.into_iter().map(|a| a.ip().to_string()).collect();
    Ok((ips, started.elapsed().as_millis() as u64, label))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn proxy_bypass_supports_domains_wildcards_suffixes_ips_and_cidrs() {
        let rules = vec![
            "localhost, 127.0.0.1".to_owned(),
            "*.corp.local".to_owned(),
            ".internal".to_owned(),
            "10.0.0.0/8".to_owned(),
            "192.168.1.0/24".to_owned(),
            "fc00::/7".to_owned(),
        ];
        assert!(should_bypass_proxy("localhost", &rules));
        assert!(should_bypass_proxy("127.0.0.1", &rules));
        assert!(should_bypass_proxy("mail.corp.local", &rules));
        assert!(should_bypass_proxy("CORP.LOCAL", &rules));
        assert!(should_bypass_proxy("imap.internal", &rules));
        assert!(should_bypass_proxy("10.23.45.67", &rules));
        assert!(should_bypass_proxy("192.168.1.55", &rules));
        assert!(should_bypass_proxy("fd12::1", &rules));
        assert!(!should_bypass_proxy("192.168.2.55", &rules));
        assert!(!should_bypass_proxy("imap.gmail.com", &rules));
    }

    #[test]
    fn http_connect_tunnel_sends_basic_auth_and_forwards_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let hdr = read_http_header_block(&mut sock).unwrap();
            assert!(hdr.starts_with("CONNECT imap.example.com:993 HTTP/1.1"));
            assert!(hdr.contains("Proxy-Authorization: Basic "));
            sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nPONG")
                .unwrap();
        });

        let cfg = NetworkTransportConfig {
            proxy: ProxyConfig {
                mode: ProxyMode::Http,
                host: "127.0.0.1".to_owned(),
                port: proxy_addr.port(),
                username: Some("alice".to_owned()),
                has_password: true,
                bypass_list: vec![],
            },
            proxy_password: Some(Zeroizing::new("s3cr3t".to_owned())),
            dns: DnsConfig::default(),
            egress_sink: None,
        };
        let mut s = connect_tcp_with_transport("imap.example.com", 993, Duration::from_secs(2), &cfg)
            .expect("http connect");
        let mut buf = [0u8; 4];
        s.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"PONG");
        srv.join().unwrap();
    }

    #[test]
    fn socks5_connect_uses_rfc1929_auth_and_remote_domain_atyp() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut greet = [0u8; 4];
            sock.read_exact(&mut greet).unwrap();
            assert_eq!(greet, [0x05, 0x02, 0x00, 0x02]);
            sock.write_all(&[0x05, 0x02]).unwrap(); // pick user/pass

            let mut auth_hdr = [0u8; 2];
            sock.read_exact(&mut auth_hdr).unwrap();
            let mut u = vec![0u8; auth_hdr[1] as usize];
            sock.read_exact(&mut u).unwrap();
            let mut plen = [0u8; 1];
            sock.read_exact(&mut plen).unwrap();
            let mut p = vec![0u8; plen[0] as usize];
            sock.read_exact(&mut p).unwrap();
            assert_eq!(&u, b"bob");
            assert_eq!(&p, b"pw");
            sock.write_all(&[0x01, 0x00]).unwrap();

            let mut req_hdr = [0u8; 5];
            sock.read_exact(&mut req_hdr).unwrap();
            assert_eq!(&req_hdr[..4], &[0x05, 0x01, 0x00, 0x03]); // ATYP=DOMAINNAME
            let mut dom = vec![0u8; req_hdr[4] as usize];
            sock.read_exact(&mut dom).unwrap();
            let mut port_b = [0u8; 2];
            sock.read_exact(&mut port_b).unwrap();
            assert_eq!(&dom, b"mail.example.org");
            assert_eq!(u16::from_be_bytes(port_b), 993);

            sock.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80])
                .unwrap();
            sock.write_all(b"OK!").unwrap();
        });

        let cfg = NetworkTransportConfig {
            proxy: ProxyConfig {
                mode: ProxyMode::Socks5,
                host: "127.0.0.1".to_owned(),
                port: proxy_addr.port(),
                username: Some("bob".to_owned()),
                has_password: true,
                bypass_list: vec![],
            },
            proxy_password: Some(Zeroizing::new("pw".to_owned())),
            dns: DnsConfig::default(),
            egress_sink: None,
        };
        let mut s = connect_tcp_with_transport("mail.example.org", 993, Duration::from_secs(2), &cfg)
            .expect("socks5 connect");
        let mut buf = [0u8; 3];
        s.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"OK!");
        srv.join().unwrap();
    }

    #[test]
    fn plain_udp_dns_parses_a_record() {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let dns_addr = sock.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (n, peer) = sock.recv_from(&mut buf).unwrap();
            let mut resp = buf[..n].to_vec();
            resp[2] = 0x81;
            resp[3] = 0x80; // QR=1, NOERROR
            resp[6] = 0x00;
            resp[7] = 0x01; // ANCOUNT=1
            // Name pointer to question (offset 12) + A + IN + TTL 60 + len 4 + 93.184.216.34
            resp.extend_from_slice(&[
                0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 93, 184,
                216, 34,
            ]);
            sock.send_to(&resp, peer).unwrap();
        });

        let dns = DnsConfig {
            mode: DnsMode::PlainUdp,
            servers: vec![dns_addr.to_string()],
            dot_tls_server_name: None,
            bootstrap_ips: vec![],
        };
        let addrs = resolve_host_ips_direct("example.com", 443, &dns, Duration::from_secs(2))
            .expect("udp dns resolve");
        assert!(addrs.iter().any(|a| a.ip().to_string() == "93.184.216.34"));
        srv.join().unwrap();
    }

    #[test]
    fn doh_reader_handles_missing_tls_close_notify_after_full_body() {
        struct AbruptEofReader {
            data: Vec<u8>,
            pos: usize,
        }
        impl Read for AbruptEofReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.pos < self.data.len() {
                    let n = (self.data.len() - self.pos).min(buf.len());
                    buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
                    self.pos += n;
                    Ok(n)
                } else {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "peer closed connection without sending TLS close_notify",
                    ))
                }
            }
        }

        // Content-Length response stops immediately without needing close_notify
        let mut r1 = AbruptEofReader {
            data: b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nABCD".to_vec(),
            pos: 0,
        };
        let limits = HttpReadLimits::new(1024, Duration::from_secs(2));
        let resp1 = read_http_response(&mut r1, &limits).expect("read content-length");
        assert_eq!(resp1.body, b"ABCD");

        // Response without Content-Length that closes abruptly without TLS close_notify
        let mut r2 = AbruptEofReader {
            data: b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nWXYZ".to_vec(),
            pos: 0,
        };
        let resp2 = read_http_response(&mut r2, &limits).expect("read abrupt close");
        assert_eq!(resp2.body, b"WXYZ");
    }
}
