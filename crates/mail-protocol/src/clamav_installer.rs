//! Silent portable ClamAV installer & `freshclam` signature updater (Windows x64).
//!
//! Uses only existing workspace dependencies (`StrictTlsConnector`, `http_wire`,
//! `flate2`, `sha2`, `url`) with zero `unsafe`, streaming SHA-256 verification
//! against the official Cisco-Talos ClamAV release checksum, strict HTTPS-only
//! redirect checks, Zip-Slip/symlink defenses, and `CREATE_NO_WINDOW` subprocesses.

use crate::http_wire::{HttpReadLimits, stream_http_response_with_sink};
use crate::privacy_proxy::is_forbidden_ip;
use crate::tls::StrictTlsConnector;
use flate2::read::DeflateDecoder;
use mail_core::EgressCategory;
use mail_core::domain::{ProxyConfig, ProxyMode};
use mail_core::ledger::OutboundLedgerEntry;
use mail_storage::db::MailDatabase;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};
use url::Url;

/// Pinned official Cisco-Talos ClamAV Windows x64 portable release.
/// Source: <https://github.com/Cisco-Talos/clamav/releases/tag/clamav-1.5.5>
/// (`clamav-1.5.5.win.x64.zip`). SHA-256 verified against the live GitHub Release
/// download during v2.6.3/v2.6.4 Windows testing (see `docs/handoff/archive/WORKLOG_v2.6.0_v2.6.5.md`).
pub const CLAMAV_WIN_VERSION: &str = "1.5.5";
pub const CLAMAV_WIN_ZIP_URL: &str = "https://github.com/Cisco-Talos/clamav/releases/download/clamav-1.5.5/clamav-1.5.5.win.x64.zip";
pub const CLAMAV_WIN_ZIP_SHA256: &str =
    "90169f5e551010bfbd0208b50d9b2fa8988ef396cccbd46b0cc8cae03e22a4a4";

pub const MAX_CLAMAV_ZIP_BYTES: usize = 320 * 1024 * 1024;
const MAX_ZIP_ENTRY_BYTES: u64 = 768 * 1024 * 1024;
const MAX_ZIP_TOTAL_BYTES: u64 = 1536 * 1024 * 1024;
const MAX_ZIP_ENTRIES: usize = 4096;
const MAX_REDIRECTS: usize = 5;
const MAX_FRESHCLAM_OUTPUT_BYTES: usize = 256 * 1024;
pub const CLAMAV_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(600);
pub const FRESHCLAM_TIMEOUT: Duration = Duration::from_secs(300);

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Receipt produced after Stage 1 (download, verify, extract, config generation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClamAvInstallStageReceipt {
    pub version: String,
    pub install_dir: PathBuf,
    pub clamscan_path: PathBuf,
    pub freshclam_path: PathBuf,
    pub freshclam_conf_path: PathBuf,
    pub proxy_warning: Option<String>,
}

/// Returns `<Tmail install dir>/clamav` alongside the running executable.
pub fn default_clamav_install_dir() -> Result<PathBuf, String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("Failed to locate current executable: {e}"))?;
    let parent = exe
        .parent()
        .ok_or_else(|| "Current executable has no parent directory".to_owned())?;
    Ok(parent.join("clamav"))
}

/// Returns the expected `clamscan` binary path inside `install_dir`.
pub fn portable_clamscan_binary(install_dir: &Path) -> PathBuf {
    if cfg!(target_os = "windows") {
        install_dir.join("clamscan.exe")
    } else {
        install_dir.join("clamscan")
    }
}

/// Returns the expected `freshclam` binary path inside `install_dir`.
pub fn portable_freshclam_binary(install_dir: &Path) -> PathBuf {
    if cfg!(target_os = "windows") {
        install_dir.join("freshclam.exe")
    } else {
        install_dir.join("freshclam")
    }
}

/// Detects an already-installed system `clamscan` binary on Unix platforms.
pub fn detect_system_clamscan() -> Option<PathBuf> {
    #[cfg(unix)]
    {
        for cand in ["/usr/bin/clamscan", "/usr/local/bin/clamscan"] {
            let p = PathBuf::from(cand);
            if p.exists() {
                return Some(p);
            }
        }
    }
    None
}

/// Probes whether `dir` is writable by creating and immediately removing a probe file.
fn ensure_dir_writable(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| {
        format!(
            "Install directory `{}` is not writable ({e}). Please move Tmail to a user-writable folder or install ClamAV manually.",
            dir.display()
        )
    })?;
    let probe = dir.join(".tmail-write-probe.tmp");
    {
        let mut f = File::create(&probe).map_err(|e| {
            format!(
                "Install directory `{}` is not writable ({e}). Please move Tmail to a user-writable folder or install ClamAV manually.",
                dir.display()
            )
        })?;
        f.write_all(b"ok")
            .map_err(|e| format!("Write probe in `{}` failed: {e}", dir.display()))?;
    }
    let _ = fs::remove_file(&probe);
    Ok(())
}

fn validate_conf_value(label: &str, val: &str) -> Result<(), String> {
    if val.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n' || b == b'"') {
        return Err(format!("Invalid character in ClamAV config field `{label}`"));
    }
    Ok(())
}

fn validate_proxy_token(label: &str, val: &str) -> Result<(), String> {
    validate_conf_value(label, val)?;
    if val.chars().any(char::is_whitespace) {
        return Err(format!("Whitespace not permitted in ClamAV proxy field `{label}`"));
    }
    Ok(())
}

/// Generates `<clamav_dir>/freshclam.conf` (and creates `<clamav_dir>/database`).
/// Omits `Example` and omits `HTTPUserAgent` (required by `database.clamav.net` CDN).
/// Returns `(conf_path, optional_proxy_warning)`.
pub fn write_portable_freshclam_conf(
    clamav_dir: &Path,
    proxy: &ProxyConfig,
    proxy_password: Option<&str>,
) -> Result<(PathBuf, Option<String>), String> {
    let db_dir = clamav_dir.join("database");
    fs::create_dir_all(&db_dir)
        .map_err(|e| format!("create ClamAV database dir `{}` failed: {e}", db_dir.display()))?;
    let db_str = db_dir.to_string_lossy();
    validate_conf_value("DatabaseDirectory", &db_str)?;

    let mut lines = vec![
        "# Generated by Tmail for portable ClamAV (do not set HTTPUserAgent on official CDN)."
            .to_owned(),
        format!("DatabaseDirectory \"{db_str}\""),
        "DatabaseMirror database.clamav.net".to_owned(),
        "DNSDatabaseInfo current.cvd.clamav.net".to_owned(),
        "ConnectTimeout 30".to_owned(),
        "ReceiveTimeout 120".to_owned(),
    ];
    let mut warning = None;

    if !proxy.host.trim().is_empty() && proxy.port > 0 {
        match proxy.mode {
            ProxyMode::Disabled => {}
            ProxyMode::Http => {
                let host = proxy.host.trim();
                validate_proxy_token("HTTPProxyServer", host)?;
                lines.push(format!("HTTPProxyServer {host}"));
                lines.push(format!("HTTPProxyPort {}", proxy.port));
                if let Some(user) = proxy.username.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    validate_proxy_token("HTTPProxyUsername", user)?;
                    lines.push(format!("HTTPProxyUsername {user}"));
                    if let Some(pw) = proxy_password.filter(|s| !s.is_empty()) {
                        validate_conf_value("HTTPProxyPassword", pw)?;
                        lines.push(format!("HTTPProxyPassword {pw}"));
                    }
                }
            }
            ProxyMode::Socks5 => {
                warning = Some(
                    "SOCKS5 proxy is enabled, but freshclam only supports HTTP proxies; signature updates may connect directly or require an HTTP proxy."
                        .to_owned(),
                );
            }
        }
    }

    let conf_path = clamav_dir.join("freshclam.conf");
    let mut content = lines.join("\n");
    content.push('\n');
    fs::write(&conf_path, content.as_bytes())
        .map_err(|e| format!("write `{}` failed: {e}", conf_path.display()))?;
    Ok((conf_path, warning))
}

struct HashingWriter<W: Write> {
    inner: W,
    hasher: Sha256,
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn validate_download_url(raw_url: &str, allow_test_loopback: bool) -> Result<(Url, String, u16), String> {
    let url = Url::parse(raw_url).map_err(|e| format!("invalid ClamAV download URL `{raw_url}`: {e}"))?;
    if url.scheme() != "https" {
        return Err("ClamAV download URL must strictly use https://".to_owned());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("ClamAV download URL must not contain userinfo".to_owned());
    }
    let host = url
        .host_str()
        .ok_or_else(|| "ClamAV download URL missing host".to_owned())?
        .trim_matches(|c| c == '[' || c == ']')
        .to_owned();
    let lower = host.to_ascii_lowercase();
    if lower.is_empty() || lower.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("invalid host in ClamAV download URL".to_owned());
    }
    let port = url.port_or_known_default().unwrap_or(443);

    if let Ok(ip) = lower.parse::<IpAddr>() {
        if is_forbidden_ip(ip) && !(allow_test_loopback && ip.is_loopback()) {
            return Err(format!("refusing forbidden IP `{ip}` for ClamAV download"));
        }
    } else if !allow_test_loopback
        && (lower == "localhost"
            || lower.ends_with(".localhost")
            || lower.ends_with(".local")
            || lower.ends_with(".internal")
            || !lower.contains('.'))
    {
        return Err(format!(
            "refusing internal/non-public host `{host}` for ClamAV download"
        ));
    }
    Ok((url, host, port))
}

fn constant_time_eq_ascii_hex(a: &str, b: &str) -> bool {
    let ab = a.trim().to_ascii_lowercase();
    let bb = b.trim().to_ascii_lowercase();
    if ab.len() != bb.len() || ab.is_empty() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.as_bytes().iter().zip(bb.as_bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn sha256_bytes_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Downloads `raw_url` over strict HTTPS (following up to `MAX_REDIRECTS` HTTPS redirects),
/// streams directly to `dest_zip` while hashing SHA-256, and deletes `dest_zip` on mismatch/error.
pub fn download_and_verify_clamav_zip(
    connector: &StrictTlsConnector,
    raw_url: &str,
    expected_sha256: &str,
    dest_zip: &Path,
    timeout: Duration,
) -> Result<(String, u64), String> {
    download_and_verify_clamav_zip_detailed(
        connector,
        raw_url,
        expected_sha256,
        dest_zip,
        timeout,
        false,
    )
    .map_err(|(_, _, e)| e)
}

#[cfg(test)]
fn download_and_verify_clamav_zip_inner(
    connector: &StrictTlsConnector,
    raw_url: &str,
    expected_sha256: &str,
    dest_zip: &Path,
    timeout: Duration,
    allow_test_loopback: bool,
) -> Result<(String, u64), String> {
    download_and_verify_clamav_zip_detailed(
        connector,
        raw_url,
        expected_sha256,
        dest_zip,
        timeout,
        allow_test_loopback,
    )
    .map_err(|(_, _, e)| e)
}

fn download_and_verify_clamav_zip_detailed(
    connector: &StrictTlsConnector,
    raw_url: &str,
    expected_sha256: &str,
    dest_zip: &Path,
    timeout: Duration,
    allow_test_loopback: bool,
) -> Result<(String, u64), (String, u64, String)> {
    let started = Instant::now();
    let mut current_url = raw_url.to_owned();
    let mut total_sent = 0u64;
    let mut last_host = Url::parse(raw_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_else(|| "clamav-download".to_owned());

    for _hop in 0..=MAX_REDIRECTS {
        let remaining = timeout
            .checked_sub(started.elapsed())
            .ok_or_else(|| (last_host.clone(), total_sent, "ClamAV download exceeded total timeout".to_owned()))?;
        let (url, host, port) = validate_download_url(&current_url, allow_test_loopback)
            .map_err(|e| (last_host.clone(), total_sent, e))?;
        last_host = host.clone();
        let mut path = if url.path().is_empty() {
            "/".to_owned()
        } else {
            url.path().to_owned()
        };
        if let Some(q) = url.query() {
            path.push('?');
            path.push_str(q);
        }

        let transport = crate::network::global_network_transport();
        let conn_timeout = remaining.min(Duration::from_secs(30));
        let pinned_addrs = crate::privacy_proxy::resolve_and_validate_public_addrs(
            &host,
            port,
            allow_test_loopback,
            conn_timeout,
            &transport,
        )
        .map_err(|e| (host.clone(), total_sent, e))?;
        let mut tls_opt = None;
        let mut last_err = String::from("no validated address attempted");
        if transport.should_use_proxy_for(&host) {
            for &addr in &pinned_addrs {
                let pinned_ip_str = addr.ip().to_string();
                match crate::network::connect_via_proxy(
                    &pinned_ip_str,
                    port,
                    conn_timeout,
                    &transport,
                )
                .and_then(|tcp| connector.upgrade_starttls(tcp, &host, remaining))
                {
                    Ok(t) => {
                        tls_opt = Some(t);
                        break;
                    }
                    Err(e) => last_err = e,
                }
            }
        } else {
            for &addr in &pinned_addrs {
                match connector.connect_pinned_tls(addr, &host, conn_timeout, remaining) {
                    Ok(t) => {
                        tls_opt = Some(t);
                        break;
                    }
                    Err(e) => last_err = e,
                }
            }
        }
        let mut tls = tls_opt.ok_or_else(|| (host.clone(), total_sent, last_err))?;
        let host_hdr = if port == 443 {
            host.clone()
        } else {
            format!("{host}:{port}")
        };
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: Tmail-Portable-ClamAV-Installer\r\nAccept: application/octet-stream, */*\r\nConnection: close\r\n\r\n"
        );
        tls.write_all(req.as_bytes())
            .and_then(|_| tls.flush())
            .map_err(|e| (host.clone(), total_sent, format!("write ClamAV download request failed: {e}")))?;
        total_sent = total_sent.saturating_add(req.len() as u64);

        let limits = HttpReadLimits::new(MAX_CLAMAV_ZIP_BYTES, remaining);
        let mut writer_slot: Option<HashingWriter<BufWriter<File>>> = None;
        let streamed = stream_http_response_with_sink(&mut tls, &limits, |status, _headers| {
            if status == 200 {
                let file = File::create(dest_zip)
                    .map_err(|e| format!("create temp zip `{}` failed: {e}", dest_zip.display()))?;
                writer_slot = Some(HashingWriter {
                    inner: BufWriter::with_capacity(64 * 1024, file),
                    hasher: Sha256::new(),
                });
                Ok(writer_slot.as_mut())
            } else {
                Ok(None)
            }
        });

        let header = match streamed {
            Ok(h) => h,
            Err(e) => {
                drop(writer_slot);
                let _ = fs::remove_file(dest_zip);
                return Err((host, total_sent, e));
            }
        };

        if matches!(header.status, 301 | 302 | 303 | 307 | 308) {
            let loc = header.header("location").ok_or_else(|| {
                (
                    host.clone(),
                    total_sent,
                    format!("HTTP {} redirect missing Location header", header.status),
                )
            })?;
            let next = url.join(loc.trim()).map_err(|e| {
                (
                    host.clone(),
                    total_sent,
                    format!("invalid redirect Location `{loc}`: {e}"),
                )
            })?;
            current_url = next.to_string();
            continue;
        }

        if header.status != 200 {
            drop(writer_slot);
            let _ = fs::remove_file(dest_zip);
            return Err((
                host,
                total_sent,
                format!("ClamAV download server returned HTTP {}", header.status),
            ));
        }

        let Some(mut hw) = writer_slot else {
            let _ = fs::remove_file(dest_zip);
            return Err((host, total_sent, "internal error: missing download writer".to_owned()));
        };
        if let Err(e) = hw.flush() {
            let _ = fs::remove_file(dest_zip);
            return Err((host, total_sent, format!("flush ClamAV zip failed: {e}")));
        }
        let HashingWriter { inner, hasher } = hw;
        drop(inner);
        let actual_hex = sha256_bytes_hex(&hasher.finalize());

        if !constant_time_eq_ascii_hex(&actual_hex, expected_sha256) {
            let _ = fs::remove_file(dest_zip);
            return Err((
                host,
                total_sent,
                format!(
                    "ClamAV ZIP SHA-256 verification failed (expected {expected_sha256}, got {actual_hex}); aborted and deleted download"
                ),
            ));
        }
        return Ok((host, total_sent));
    }

    let _ = fs::remove_file(dest_zip);
    Err((last_host, total_sent, "ClamAV download exceeded maximum redirect hops".to_owned()))
}

struct ZipEntryMeta {
    name: String,
    compression_method: u16,
    compressed_size: u64,
    uncompressed_size: u64,
    local_header_offset: u64,
    external_attr: u32,
}

fn read_zip_central_directory_file(file: &mut File, file_len: u64) -> Result<Vec<ZipEntryMeta>, String> {
    if file_len < 22 {
        return Err("ClamAV ZIP file too small".to_owned());
    }
    let tail_len = file_len.min(65_557);
    let tail_start = file_len - tail_len;
    file.seek(SeekFrom::Start(tail_start))
        .map_err(|e| format!("seek ZIP EOCD failed: {e}"))?;
    let mut tail = vec![0u8; tail_len as usize];
    file.read_exact(&mut tail)
        .map_err(|e| format!("read ZIP EOCD failed: {e}"))?;
    let eocd_rel = (0..=tail.len() - 22)
        .rev()
        .find(|&i| &tail[i..i + 4] == b"PK\x05\x06")
        .ok_or_else(|| "ZIP End-of-Central-Directory not found".to_owned())?;
    let total_entries = u16::from_le_bytes([tail[eocd_rel + 10], tail[eocd_rel + 11]]) as usize;
    let cd_size = u32::from_le_bytes([
        tail[eocd_rel + 12],
        tail[eocd_rel + 13],
        tail[eocd_rel + 14],
        tail[eocd_rel + 15],
    ]) as u64;
    let cd_offset = u32::from_le_bytes([
        tail[eocd_rel + 16],
        tail[eocd_rel + 17],
        tail[eocd_rel + 18],
        tail[eocd_rel + 19],
    ]) as u64;
    if cd_size == u32::MAX as u64 || cd_offset == u32::MAX as u64 || total_entries == u16::MAX as usize {
        return Err("ZIP64 archives are not supported for ClamAV extraction".to_owned());
    }
    if total_entries > MAX_ZIP_ENTRIES {
        return Err(format!("ClamAV ZIP entry count {total_entries} exceeds {MAX_ZIP_ENTRIES}"));
    }
    let cd_end = cd_offset
        .checked_add(cd_size)
        .filter(|&e| e <= file_len)
        .ok_or_else(|| "ZIP central directory out of bounds".to_owned())?;
    let mut cd = vec![0u8; cd_size as usize];
    file.seek(SeekFrom::Start(cd_offset))
        .map_err(|e| format!("seek ZIP central directory failed: {e}"))?;
    file.read_exact(&mut cd)
        .map_err(|e| format!("read ZIP central directory failed: {e}"))?;

    let mut out = Vec::with_capacity(total_entries);
    let mut pos = 0usize;
    let cd_len = (cd_end - cd_offset) as usize;
    while pos + 46 <= cd_len {
        if &cd[pos..pos + 4] != b"PK\x01\x02" {
            break;
        }
        let compression_method = u16::from_le_bytes([cd[pos + 10], cd[pos + 11]]);
        let compressed_size =
            u32::from_le_bytes([cd[pos + 20], cd[pos + 21], cd[pos + 22], cd[pos + 23]]) as u64;
        let uncompressed_size =
            u32::from_le_bytes([cd[pos + 24], cd[pos + 25], cd[pos + 26], cd[pos + 27]]) as u64;
        let name_len = u16::from_le_bytes([cd[pos + 28], cd[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([cd[pos + 30], cd[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([cd[pos + 32], cd[pos + 33]]) as usize;
        let external_attr =
            u32::from_le_bytes([cd[pos + 38], cd[pos + 39], cd[pos + 40], cd[pos + 41]]);
        let local_header_offset =
            u32::from_le_bytes([cd[pos + 42], cd[pos + 43], cd[pos + 44], cd[pos + 45]]) as u64;
        if compressed_size == u32::MAX as u64
            || uncompressed_size == u32::MAX as u64
            || local_header_offset == u32::MAX as u64
        {
            return Err("ZIP64 entry is not supported".to_owned());
        }
        let name_start = pos + 46;
        let name_end = name_start + name_len;
        let next_pos = name_end + extra_len + comment_len;
        if next_pos > cd_len {
            return Err("truncated ZIP central directory entry".to_owned());
        }
        let name = String::from_utf8(cd[name_start..name_end].to_vec())
            .map_err(|_| "non-UTF8 filename in ClamAV ZIP".to_owned())?;
        out.push(ZipEntryMeta {
            name,
            compression_method,
            compressed_size,
            uncompressed_size,
            local_header_offset,
            external_attr,
        });
        pos = next_pos;
    }
    Ok(out)
}

fn validate_safe_rel_path(norm: &str) -> Result<PathBuf, String> {
    if norm.is_empty()
        || norm.starts_with('/')
        || norm.contains(':')
        || norm.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(format!("unsafe path in ClamAV ZIP: `{norm}`"));
    }
    let mut out = PathBuf::new();
    for seg in norm.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." || seg.contains('\\') {
            return Err(format!("path traversal in ClamAV ZIP: `{norm}`"));
        }
        out.push(seg);
    }
    if out.as_os_str().is_empty() {
        return Err(format!("empty normalized path in ClamAV ZIP: `{norm}`"));
    }
    Ok(out)
}

/// Extracts a verified ClamAV portable ZIP strictly to `target_dir` using a file-backed
/// streaming ZIP reader, stripping a single common top-level directory, blocking Zip-Slip
/// and symlinks, preserving any existing `target_dir/database` across upgrades, and swapping
/// atomically via a sibling staging directory.
pub fn extract_clamav_zip_to_dir(zip_path: &Path, target_dir: &Path) -> Result<PathBuf, String> {
    let mut zip = File::open(zip_path)
        .map_err(|e| format!("open ClamAV zip `{}` failed: {e}", zip_path.display()))?;
    let file_len = zip
        .metadata()
        .map_err(|e| format!("stat ClamAV zip failed: {e}"))?
        .len();
    let entries = read_zip_central_directory_file(&mut zip, file_len)?;
    if entries.is_empty() {
        return Err("ClamAV ZIP contains no entries".to_owned());
    }

    // Detect single common leading root folder (e.g. `clamav-1.5.5.win.x64/`).
    let mut common_root: Option<String> = None;
    let mut all_share_root = true;
    for e in &entries {
        let norm = e.name.replace('\\', "/");
        if norm.ends_with('/') {
            continue;
        }
        let Some((first, _)) = norm.split_once('/') else {
            all_share_root = false;
            break;
        };
        match common_root.as_deref() {
            None => common_root = Some(first.to_owned()),
            Some(prev) if prev == first => {}
            Some(_) => {
                all_share_root = false;
                break;
            }
        }
    }
    let strip_prefix = all_share_root
        .then_some(common_root)
        .flatten()
        .map(|r| format!("{r}/"));

    let parent = target_dir
        .parent()
        .ok_or_else(|| "target ClamAV directory has no parent".to_owned())?;
    let dir_name = target_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("clamav");
    let staging_dir = parent.join(format!("{dir_name}.staging"));
    let backup_dir = parent.join(format!("{dir_name}.bak"));
    if staging_dir.exists() {
        let _ = fs::remove_dir_all(&staging_dir);
    }
    fs::create_dir_all(&staging_dir)
        .map_err(|e| format!("create staging dir `{}` failed: {e}", staging_dir.display()))?;

    let mut total_extracted: u64 = 0;
    let extract_res: Result<(), String> = (|| {
        for entry in &entries {
            // Reject Unix symlink entries stored in central directory external attributes.
            if (entry.external_attr >> 16) & 0o170000 == 0o120000 {
                return Err(format!("refusing symlink entry in ClamAV ZIP: `{}`", entry.name));
            }
            let norm = entry.name.replace('\\', "/");
            if norm.ends_with('/') {
                continue;
            }
            let stripped = match strip_prefix.as_deref() {
                Some(p) => norm.strip_prefix(p).unwrap_or(&norm),
                None => &norm,
            };
            let rel = validate_safe_rel_path(stripped)?;
            // Skip link-time/debug SDK artifacts (`*.lib`, `*.pdb`, `*.exp`) such as the
            // >256 MiB `clamav_rust.lib` — never loaded at runtime by `clamscan`/`freshclam`.
            if rel.extension().and_then(|e| e.to_str()).is_some_and(|ext| {
                ext.eq_ignore_ascii_case("lib")
                    || ext.eq_ignore_ascii_case("pdb")
                    || ext.eq_ignore_ascii_case("exp")
            }) {
                continue;
            }
            if entry.uncompressed_size > MAX_ZIP_ENTRY_BYTES {
                return Err(format!(
                    "ZIP entry `{}` exceeds {MAX_ZIP_ENTRY_BYTES} byte cap",
                    entry.name
                ));
            }
            let dest_path = staging_dir.join(&rel);
            if let Some(p) = dest_path.parent() {
                fs::create_dir_all(p)
                    .map_err(|e| format!("create subdir `{}` failed: {e}", p.display()))?;
            }

            let mut lh = [0u8; 30];
            zip.seek(SeekFrom::Start(entry.local_header_offset))
                .map_err(|e| format!("seek local header failed: {e}"))?;
            zip.read_exact(&mut lh)
                .map_err(|e| format!("read local header failed: {e}"))?;
            if &lh[..4] != b"PK\x03\x04" {
                return Err(format!("invalid local header for `{}`", entry.name));
            }
            let lh_name_len = u16::from_le_bytes([lh[26], lh[27]]) as u64;
            let lh_extra_len = u16::from_le_bytes([lh[28], lh[29]]) as u64;
            let data_start = entry
                .local_header_offset
                .checked_add(30)
                .and_then(|v| v.checked_add(lh_name_len))
                .and_then(|v| v.checked_add(lh_extra_len))
                .ok_or_else(|| "ZIP local data offset overflow".to_owned())?;
            let data_end = data_start
                .checked_add(entry.compressed_size)
                .filter(|&e| e <= file_len)
                .ok_or_else(|| format!("ZIP entry `{}` out of bounds", entry.name))?;
            let _ = data_end;

            zip.seek(SeekFrom::Start(data_start))
                .map_err(|e| format!("seek ZIP payload failed: {e}"))?;
            let out_file = File::create(&dest_path)
                .map_err(|e| format!("create extracted file `{}` failed: {e}", dest_path.display()))?;
            let mut writer = BufWriter::with_capacity(64 * 1024, out_file);
            let copied = match entry.compression_method {
                0 => {
                    let mut limited = (&zip).take(entry.compressed_size);
                    std::io::copy(&mut limited, &mut writer)
                        .map_err(|e| format!("extract stored `{}` failed: {e}", entry.name))?
                }
                8 => {
                    let limited = (&zip).take(entry.compressed_size);
                    let mut dec = DeflateDecoder::new(limited).take(MAX_ZIP_ENTRY_BYTES + 1);
                    std::io::copy(&mut dec, &mut writer)
                        .map_err(|e| format!("extract deflated `{}` failed: {e}", entry.name))?
                }
                m => return Err(format!("unsupported ZIP compression method {m} in `{}`", entry.name)),
            };
            writer
                .flush()
                .map_err(|e| format!("flush extracted `{}` failed: {e}", dest_path.display()))?;
            if copied > MAX_ZIP_ENTRY_BYTES || copied != entry.uncompressed_size {
                return Err(format!(
                    "extracted size mismatch for `{}` (expected {}, got {copied})",
                    entry.name, entry.uncompressed_size
                ));
            }
            total_extracted = total_extracted
                .checked_add(copied)
                .filter(|&t| t <= MAX_ZIP_TOTAL_BYTES)
                .ok_or_else(|| "ClamAV ZIP exceeded total extracted size cap".to_owned())?;
        }
        Ok(())
    })();

    if let Err(e) = extract_res {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(e);
    }

    let staged_clamscan = portable_clamscan_binary(&staging_dir);
    let staged_freshclam = portable_freshclam_binary(&staging_dir);
    if !staged_clamscan.exists() || !staged_freshclam.exists() {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err("Extracted archive is missing clamscan or freshclam binary".to_owned());
    }

    // Swap directories BEFORE relocating existing `database/` so a failed swap never
    // leaves the old install without its signature database.
    if backup_dir.exists() {
        let _ = fs::remove_dir_all(&backup_dir);
    }
    let had_old = target_dir.exists();
    if had_old {
        fs::rename(target_dir, &backup_dir)
            .map_err(|e| format!("backup existing ClamAV dir failed: {e}"))?;
    }
    if let Err(e) = fs::rename(&staging_dir, target_dir) {
        if had_old {
            let _ = fs::rename(&backup_dir, target_dir);
        }
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(format!("swap ClamAV staging dir into place failed: {e}"));
    }
    let new_db = target_dir.join("database");
    let old_db = backup_dir.join("database");
    if had_old && old_db.exists() && !new_db.exists() {
        let _ = fs::rename(&old_db, &new_db);
    } else if !new_db.exists() {
        let _ = fs::create_dir_all(&new_db);
    }
    if had_old {
        let _ = fs::remove_dir_all(&backup_dir);
    }
    Ok(portable_clamscan_binary(target_dir))
}

fn run_freshclam_command_with_timeout(cmd: &mut Command, timeout: Duration) -> Result<Output, String> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt as _;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn freshclam failed: {e}"))?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let read_capped = |stream: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut out = Vec::new();
            if let Some(s) = stream {
                let _ = s.take(MAX_FRESHCLAM_OUTPUT_BYTES as u64).read_to_end(&mut out);
            }
            out
        })
    };
    let out_h = read_capped(stdout.map(|s| Box::new(s) as Box<dyn Read + Send>));
    let err_h = read_capped(stderr.map(|s| Box::new(s) as Box<dyn Read + Send>));

    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if started.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_h.join();
                    let _ = err_h.join();
                    return Err(format!("freshclam timed out after {}s", timeout.as_secs()));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_h.join();
                let _ = err_h.join();
                return Err(format!("wait freshclam failed: {e}"));
            }
        }
    };
    Ok(Output {
        status,
        stdout: out_h.join().unwrap_or_default(),
        stderr: err_h.join().unwrap_or_default(),
    })
}

/// Executes `freshclam` silently inside `clamav_dir` using generated `freshclam.conf`.
pub fn run_freshclam_update(
    clamav_dir: &Path,
    proxy: &ProxyConfig,
    proxy_password: Option<&str>,
    timeout: Duration,
) -> Result<String, String> {
    let freshclam_bin = portable_freshclam_binary(clamav_dir);
    if !freshclam_bin.exists() {
        return Err(format!(
            "freshclam binary not found at `{}`",
            freshclam_bin.display()
        ));
    }
    let (conf_path, proxy_warn) = write_portable_freshclam_conf(clamav_dir, proxy, proxy_password)?;
    let output = run_freshclam_command_with_timeout(
        Command::new(&freshclam_bin)
            .current_dir(clamav_dir)
            .arg("--config-file")
            .arg(&conf_path)
            .arg("--stdout"),
        timeout,
    )?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let last_line = stdout
        .lines()
        .chain(stderr.lines())
        .map(str::trim)
        .rfind(|l| !l.is_empty())
        .unwrap_or("")
        .to_owned();
    if output.status.success() {
        let mut msg = if last_line.is_empty() {
            "ClamAV signature database is up to date.".to_owned()
        } else {
            last_line
        };
        if let Some(w) = proxy_warn {
            msg.push_str(&format!(" ({w})"));
        }
        return Ok(msg);
    }
    let hint = if stdout.contains("403") || stderr.contains("403") {
        " (database.clamav.net returned HTTP 403 / rate-limited; retry later or try another network/HTTP proxy)"
    } else {
        ""
    };
    Err(format!(
        "freshclam exited {:?}: {}{hint}",
        output.status.code(),
        if last_line.is_empty() {
            "unknown error".to_owned()
        } else {
            last_line
        }
    ))
}

/// Stage 1 of one-click portable ClamAV setup: downloads the pinned official ZIP over strict TLS,
/// verifies its SHA-256, extracts cleanly into `install_dir` (inside Tmail's install folder),
/// writes portable `freshclam.conf`, and logs an explicit `ManualUpdateCheck` egress ledger entry.
pub fn install_portable_clamav_stage1(
    db: &MailDatabase,
    connector: &StrictTlsConnector,
    install_dir: &Path,
    proxy: &ProxyConfig,
    proxy_password: Option<&str>,
    timeout: Duration,
    now_ms: i64,
) -> Result<ClamAvInstallStageReceipt, String> {
    let parent = install_dir
        .parent()
        .ok_or_else(|| "ClamAV install directory has no parent".to_owned())?;
    ensure_dir_writable(parent)?;

    let temp_zip = parent.join(format!(".clamav-{CLAMAV_WIN_VERSION}-download.tmp"));
    let (host, sent) = match download_and_verify_clamav_zip_detailed(
        connector,
        CLAMAV_WIN_ZIP_URL,
        CLAMAV_WIN_ZIP_SHA256,
        &temp_zip,
        timeout,
        false,
    ) {
        Ok(pair) => pair,
        Err((err_host, err_sent, err_msg)) => {
            let _ = db.record_ledger_entry(&OutboundLedgerEntry {
                id: 0,
                timestamp_ms: now_ms,
                category: EgressCategory::ManualUpdateCheck,
                target_host: err_host,
                reason: format!("Install portable ClamAV {CLAMAV_WIN_VERSION} failed: {err_msg}"),
                bytes_sent: err_sent,
                allowed: false,
            });
            return Err(err_msg);
        }
    };
    let _ = db.record_ledger_entry(&OutboundLedgerEntry {
        id: 0,
        timestamp_ms: now_ms,
        category: EgressCategory::ManualUpdateCheck,
        target_host: host,
        reason: format!("Install portable ClamAV {CLAMAV_WIN_VERSION} (SHA-256 verified)"),
        bytes_sent: sent,
        allowed: true,
    });

    let extract_res = extract_clamav_zip_to_dir(&temp_zip, install_dir);
    let _ = fs::remove_file(&temp_zip);
    let clamscan_path = extract_res?;
    let freshclam_path = portable_freshclam_binary(install_dir);
    let (freshclam_conf_path, proxy_warning) =
        write_portable_freshclam_conf(install_dir, proxy, proxy_password)?;

    Ok(ClamAvInstallStageReceipt {
        version: CLAMAV_WIN_VERSION.to_owned(),
        install_dir: install_dir.to_path_buf(),
        clamscan_path,
        freshclam_path,
        freshclam_conf_path,
        proxy_warning,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::DeflateEncoder;

    fn build_zip(entries: &[(&str, &[u8], u16, u32)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for &(name, raw, method, ext_attr) in entries {
            let payload = if method == 8 {
                let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
                enc.write_all(raw).unwrap();
                enc.finish().unwrap()
            } else {
                raw.to_vec()
            };
            let local_off = out.len() as u32;
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes()); // time/date
            out.extend_from_slice(&0u32.to_le_bytes()); // crc
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&payload);

            cd.extend_from_slice(b"PK\x01\x02");
            cd.extend_from_slice(&0x0314u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&method.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&ext_attr.to_le_bytes());
            cd.extend_from_slice(&local_off.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
        }
        let cd_off = out.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn extracts_single_root_zip_and_rejects_zip_slip_and_symlinks() {
        let dir = std::env::temp_dir().join(format!("tmail-clam-ext-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("clamav");
        let zip_path = dir.join("ok.zip");
        let cs_name = if cfg!(target_os = "windows") {
            "clamav-1.5.5.win.x64/clamscan.exe"
        } else {
            "clamav-1.5.5.win.x64/clamscan"
        };
        let fc_name = if cfg!(target_os = "windows") {
            "clamav-1.5.5.win.x64/freshclam.exe"
        } else {
            "clamav-1.5.5.win.x64/freshclam"
        };
        let good = build_zip(&[
            (cs_name, b"fake-clamscan-bin", 8, 0),
            (fc_name, b"fake-freshclam-bin", 0, 0),
            ("clamav-1.5.5.win.x64/clamav_rust.lib", b"sdk-only-static-lib", 0, 0),
            ("clamav-1.5.5.win.x64/lib/readme.txt", b"hello", 8, 0),
        ]);
        fs::write(&zip_path, &good).unwrap();
        let bin = extract_clamav_zip_to_dir(&zip_path, &target).unwrap();
        assert_eq!(fs::read(&bin).unwrap(), b"fake-clamscan-bin");
        assert!(target.join("lib/readme.txt").exists());
        assert!(
            !target.join("clamav_rust.lib").exists(),
            "SDK-only .lib artifacts should be skipped during portable extraction"
        );
        assert!(target.join("database").is_dir());

        let evil_zip = dir.join("evil.zip");
        fs::write(&evil_zip, build_zip(&[("../escape.txt", b"pwn", 0, 0)])).unwrap();
        assert!(extract_clamav_zip_to_dir(&evil_zip, &dir.join("bad1")).is_err());

        let sym_zip = dir.join("sym.zip");
        let sym_attr = 0o120777u32 << 16;
        fs::write(&sym_zip, build_zip(&[("clamav/link", b"/etc/passwd", 0, sym_attr)])).unwrap();
        assert!(extract_clamav_zip_to_dir(&sym_zip, &dir.join("bad2")).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn writes_quoted_freshclam_conf_without_user_agent_and_validates_proxy() {
        let dir = std::env::temp_dir().join(format!("tmail-fc-{}", uuid::Uuid::new_v4()));
        let spaced = dir.join("My Tmail").join("clamav");
        let mut proxy = ProxyConfig {
            mode: ProxyMode::Http,
            host: "127.0.0.1".to_owned(),
            port: 7890,
            username: Some("alice".to_owned()),
            has_password: true,
            bypass_list: Vec::new(),
        };
        let (conf, warn) = write_portable_freshclam_conf(&spaced, &proxy, Some("s3cr3t")).unwrap();
        assert!(warn.is_none());
        let txt = fs::read_to_string(&conf).unwrap();
        assert!(txt.contains("DatabaseDirectory \""));
        assert!(txt.contains("HTTPProxyServer 127.0.0.1"));
        assert!(txt.contains("HTTPProxyPort 7890"));
        assert!(txt.contains("HTTPProxyUsername alice"));
        assert!(txt.contains("HTTPProxyPassword s3cr3t"));
        assert!(!txt.lines().any(|l| l.trim_start().starts_with("Example")));
        assert!(!txt.lines().any(|l| l.trim_start().starts_with("HTTPUserAgent")));

        proxy.host = "bad\nDirective 1".to_owned();
        assert!(write_portable_freshclam_conf(&spaced, &proxy, None).is_err());

        proxy.host = "127.0.0.1".to_owned();
        proxy.mode = ProxyMode::Socks5;
        let (_, socks_warn) = write_portable_freshclam_conf(&spaced, &proxy, None).unwrap();
        assert!(socks_warn.is_some());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_non_https_and_private_download_urls() {
        assert!(validate_download_url("http://github.com/a.zip", false).is_err());
        assert!(validate_download_url("https://127.0.0.1/a.zip", false).is_err());
        assert!(validate_download_url("https://localhost/a.zip", false).is_err());
        assert!(validate_download_url("https://user:pw@github.com/a.zip", false).is_err());
        assert!(validate_download_url(CLAMAV_WIN_ZIP_URL, false).is_ok());
    }

    #[test]
    fn verifies_sha256_streaming_download_and_cleans_up_on_mismatch() {
        use std::net::TcpListener;
        use std::sync::Arc;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

        let body = b"clamav-mock-payload-bytes";
        let expected_hex = sha256_bytes_hex(&Sha256::digest(body));

        let rc = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let cert_der = CertificateDer::from(rc.cert.der().to_vec());
        let key_der =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(rc.signing_key.serialize_der()));
        #[allow(deprecated)]
        let prov = Arc::new(rustls::crypto::ring::default_provider());
        let server_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(prov)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der.clone()], key_der)
                .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_handle = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().unwrap();
                let mut conn = rustls::ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
                let mut tls = rustls::Stream::new(&mut conn, &mut sock);
                let mut req_buf = [0u8; 1024];
                let _ = tls.read(&mut req_buf);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = tls.write_all(resp.as_bytes());
                let _ = tls.write_all(body);
                let _ = tls.flush();
            }
        });

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let connector = StrictTlsConnector::with_custom_root_store(Arc::new(roots)).unwrap();
        let dir = std::env::temp_dir().join(format!("tmail-clam-dl-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("dl.zip");
        let url = format!("https://localhost:{}/clamav.zip", addr.port());

        let (host, sent) = download_and_verify_clamav_zip_inner(
            &connector,
            &url,
            &expected_hex,
            &dest,
            Duration::from_secs(5),
            true,
        )
        .unwrap();
        assert_eq!(host, "localhost");
        assert!(sent > 0);
        assert_eq!(fs::read(&dest).unwrap(), body);

        let err = download_and_verify_clamav_zip_inner(
            &connector,
            &url,
            "0000000000000000000000000000000000000000000000000000000000000000",
            &dest,
            Duration::from_secs(5),
            true,
        );
        assert!(err.is_err());
        assert!(!dest.exists(), "mismatched download must be deleted");

        srv_handle.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }
}
