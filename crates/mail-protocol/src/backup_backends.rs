//! Pluggable storage backends for `TMBK1` encrypted backups:
//! - [`LocalBackupBackend`]: local/removable/SMB directory with atomic `.tmp` + `rename`
//! - [`S3BackupBackend`]: S3-compatible object storage with pure-Rust AWS SigV4 (`ring` + `sha2`)
//! - [`WebDavBackupBackend`]: RFC 4918 WebDAV (`Basic` / `Bearer`, cached `MKCOL`, `PROPFIND`)
//!
//! All network backends route through [`StrictTlsConnector`] and `connect_tcp_with_timeout`,
//! inheriting global HTTP/SOCKS5 proxy, bypass whitelist, and DoH/DoT DNS settings.
//! Public endpoints enforce strict HTTPS; plaintext HTTP is permitted ONLY when the user
//! explicitly opts in AND the target host is `localhost` or a private/RFC1918/loopback IP.

use crate::http_wire::{HttpReadLimits, ParsedHttpResponse, read_http_response};
use crate::tls::{StrictTlsConnector, connect_tcp_with_timeout};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STD;
use mail_core::domain::BackupConfig;
use ring::hmac;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::Url;
use zeroize::Zeroizing;

pub const BACKUP_IO_TIMEOUT: Duration = Duration::from_secs(30);
pub const BACKUP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const MAX_BACKUP_OBJECT_BYTES: usize = 32 * 1024 * 1024;
const MAX_LIST_XML_BYTES: usize = 4 * 1024 * 1024;
const MAX_LIST_PAGES: usize = 200;

/// Audit callback invoked on every outbound backup HTTP call (`target_host, reason, bytes_sent, allowed`).
pub type BackupLedgerCallback = Arc<dyn Fn(&str, &str, u64, bool) + Send + Sync>;

/// Uniform synchronous backend trait used by `backup_manager` on a background thread.
pub trait BackupStorageBackend: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn target_host(&self) -> Option<String>;
    fn test_connection(&self) -> Result<String, String>;
    fn exists(&self, rel_key: &str) -> Result<bool, String>;
    fn get_bytes(&self, rel_key: &str, max_bytes: usize) -> Result<Vec<u8>, String>;
    fn put_bytes(&self, rel_key: &str, data: &[u8]) -> Result<(), String>;
    fn delete(&self, rel_key: &str) -> Result<(), String>;
    fn list_prefix(&self, prefix: &str) -> Result<Vec<String>, String>;
}

/// Validates a repository-relative object key (`repo.tmbk.json`, `snapshots/...`, `chunks/ab/...`).
pub fn validate_rel_key(key: &str) -> Result<String, String> {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return Err("empty backup object key".to_owned());
    }
    if trimmed.starts_with('/') || trimmed.contains('\\') || trimmed.contains('\0') {
        return Err(format!("invalid backup object key `{trimmed}`"));
    }
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!("unsafe segment in backup object key `{trimmed}`"));
        }
        if seg.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err("control character in backup object key".to_owned());
        }
    }
    Ok(trimmed.to_owned())
}

/// Returns `true` only for `localhost` or loopback / RFC1918 / ULA / link-local IP literals.
pub fn is_lan_or_loopback_host(host: &str) -> bool {
    let norm = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if norm == "localhost" {
        return true;
    }
    match norm.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        Ok(IpAddr::V6(v6)) => {
            v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00
        }
        Err(_) => false,
    }
}

fn validate_endpoint_scheme(url: &Url, allow_lan_http: bool, label: &str) -> Result<(), String> {
    let scheme = url.scheme().to_ascii_lowercase();
    let host = url
        .host_str()
        .ok_or_else(|| format!("{label} URL is missing host"))?;
    match scheme.as_str() {
        "https" => Ok(()),
        "http" => {
            if !allow_lan_http {
                return Err(format!(
                    "{label} requires HTTPS (plaintext HTTP disabled unless LAN HTTP opt-in is enabled)"
                ));
            }
            if !is_lan_or_loopback_host(host) {
                return Err(format!(
                    "{label} refuses plaintext HTTP to public host `{host}` (only localhost/RFC1918 LAN IPs allowed)"
                ));
            }
            Ok(())
        }
        other => Err(format!("{label} unsupported URL scheme `{other}`")),
    }
}

trait ReadWriteStream: Read + Write {}
impl<T: Read + Write> ReadWriteStream for T {}

fn open_stream(
    connector: &StrictTlsConnector,
    url: &Url,
    allow_lan_http: bool,
    timeout: Duration,
) -> Result<(Box<dyn ReadWriteStream>, String, u16), String> {
    let scheme = url.scheme().to_ascii_lowercase();
    let host = url
        .host_str()
        .ok_or_else(|| "URL missing host".to_owned())?
        .to_owned();
    let port = url
        .port_or_known_default()
        .ok_or_else(|| "URL missing port".to_owned())?;
    let host_for_hdr = if scheme == "https" && port == 443 || scheme == "http" && port == 80 {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    if scheme == "https" {
        let mut tls = connector.connect_implicit_tls(&host, port, BACKUP_CONNECT_TIMEOUT)?;
        tls.set_timeouts(timeout)?;
        Ok((Box::new(tls), host_for_hdr, port))
    } else if allow_lan_http && is_lan_or_loopback_host(&host) {
        let tcp = connect_tcp_with_timeout(&host, port, BACKUP_CONNECT_TIMEOUT)?;
        let _ = tcp.set_read_timeout(Some(timeout));
        let _ = tcp.set_write_timeout(Some(timeout));
        Ok((Box::new(tcp), host_for_hdr, port))
    } else {
        Err(format!("refusing plaintext HTTP connection to `{host}`"))
    }
}

/// Percent-encodes a URI path segment (or full path keeping `/` when `encode_slash == false`)
/// strictly following AWS SigV4 RFC 3986 unreserved set.
fn uri_encode(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if unreserved || (!encode_slash && b == b'/') {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex_lower(&digest)
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn hmac_sha256_bytes(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let s_key = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&s_key, msg).as_ref().to_vec()
}

fn format_amz_date(epoch_secs: u64) -> (String, String) {
    let days = (epoch_secs / 86_400) as i64;
    let sod = epoch_secs % 86_400;
    let hh = sod / 3600;
    let mm = (sod % 3600) / 60;
    let ss = sod % 60;
    let (y, m, d) = civil_from_days(days);
    (
        format!("{y:04}{m:02}{d:02}"),
        format!("{y:04}{m:02}{d:02}T{hh:02}{mm:02}{ss:02}Z"),
    )
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (y + i64::from(m <= 2), m as u32, d as u32)
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Computes the AWS SigV4 `Authorization` header value plus `(amz_date, payload_sha256_hex)`.
#[allow(clippy::too_many_arguments)]
pub fn sign_s3_request_sigv4(
    method: &str,
    canonical_uri: &str,
    canonical_query: &str,
    host_header: &str,
    region: &str,
    access_key_id: &str,
    secret_access_key: &str,
    payload: &[u8],
    epoch_secs: u64,
) -> (String, String, String) {
    let (date_stamp, amz_date) = format_amz_date(epoch_secs);
    let payload_hash = sha256_hex(payload);

    let canonical_headers = format!(
        "host:{host_header}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
    );
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );

    let credential_scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let k_secret = Zeroizing::new(format!("AWS4{secret_access_key}"));
    let k_date = hmac_sha256_bytes(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256_bytes(&k_date, region.as_bytes());
    let k_service = hmac_sha256_bytes(&k_region, b"s3");
    let k_signing = hmac_sha256_bytes(&k_service, b"aws4_request");
    let signature = hex_lower(&hmac_sha256_bytes(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key_id}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );
    (authorization, amz_date, payload_hash)
}

// ============================================================================
// 1. LocalBackupBackend
// ============================================================================

pub struct LocalBackupBackend {
    root: PathBuf,
}

impl LocalBackupBackend {
    pub fn new(root: PathBuf) -> Result<Self, String> {
        if root.as_os_str().is_empty() {
            return Err("local backup directory path is empty".to_owned());
        }
        Ok(Self { root })
    }

    fn full_path(&self, rel_key: &str) -> Result<PathBuf, String> {
        let clean = validate_rel_key(rel_key)?;
        Ok(self.root.join(clean))
    }
}

impl BackupStorageBackend for LocalBackupBackend {
    fn backend_name(&self) -> &'static str {
        "local"
    }

    fn target_host(&self) -> Option<String> {
        None
    }

    fn test_connection(&self) -> Result<String, String> {
        fs::create_dir_all(&self.root)
            .map_err(|e| format!("create local backup dir `{}` failed: {e}", self.root.display()))?;
        let probe = self.root.join(".tmail-write-probe");
        fs::write(&probe, b"ok").map_err(|e| format!("local backup dir not writable: {e}"))?;
        let _ = fs::remove_file(&probe);
        Ok(format!("Local backup directory OK: {}", self.root.display()))
    }

    fn exists(&self, rel_key: &str) -> Result<bool, String> {
        Ok(self.full_path(rel_key)?.is_file())
    }

    fn get_bytes(&self, rel_key: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
        let path = self.full_path(rel_key)?;
        let meta = fs::metadata(&path)
            .map_err(|e| format!("read backup object `{rel_key}` metadata failed: {e}"))?;
        if meta.len() > max_bytes as u64 {
            return Err(format!("backup object `{rel_key}` exceeds {max_bytes} byte limit"));
        }
        fs::read(&path).map_err(|e| format!("read backup object `{rel_key}` failed: {e}"))
    }

    fn put_bytes(&self, rel_key: &str, data: &[u8]) -> Result<(), String> {
        let path = self.full_path(rel_key)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create backup subdir `{}` failed: {e}", parent.display()))?;
        }
        let tmp = path.with_extension("tmbk.tmp");
        fs::write(&tmp, data).map_err(|e| format!("write backup tmp failed: {e}"))?;
        fs::rename(&tmp, &path).map_err(|e| format!("commit backup object failed: {e}"))?;
        Ok(())
    }

    fn delete(&self, rel_key: &str) -> Result<(), String> {
        let path = self.full_path(rel_key)?;
        if path.exists() {
            fs::remove_file(&path)
                .map_err(|e| format!("delete backup object `{rel_key}` failed: {e}"))?;
        }
        Ok(())
    }

    fn list_prefix(&self, prefix: &str) -> Result<Vec<String>, String> {
        if !self.root.is_dir() {
            return Ok(Vec::new());
        }
        let norm_prefix = prefix.trim().trim_start_matches('/').to_owned();
        let mut out = Vec::new();
        walk_local_keys(&self.root, &self.root, &norm_prefix, &mut out);
        out.sort();
        Ok(out)
    }
}

fn walk_local_keys(root: &Path, dir: &Path, prefix: &str, out: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk_local_keys(root, &path, prefix, out);
        } else if path.is_file() {
            if let Ok(rel) = path.strip_prefix(root) {
                let key = rel.to_string_lossy().replace('\\', "/");
                if key.ends_with(".tmp") || key == ".tmail-write-probe" {
                    continue;
                }
                if prefix.is_empty() || key.starts_with(prefix) {
                    out.push(key);
                }
            }
        }
    }
}

// ============================================================================
// 2. S3BackupBackend (Pure-Rust AWS SigV4)
// ============================================================================

#[derive(Clone)]
pub struct S3BackendConfig {
    pub endpoint_url: String,
    pub region: String,
    pub bucket: String,
    pub prefix: String,
    pub access_key_id: String,
    pub secret_access_key: Zeroizing<String>,
    pub force_path_style: bool,
    pub allow_lan_http: bool,
}

pub struct S3BackupBackend {
    cfg: S3BackendConfig,
    base_url: Url,
    connector: StrictTlsConnector,
    ledger: Option<BackupLedgerCallback>,
}

impl S3BackupBackend {
    pub fn new(
        cfg: S3BackendConfig,
        connector: StrictTlsConnector,
        ledger: Option<BackupLedgerCallback>,
    ) -> Result<Self, String> {
        let ep_raw = cfg.endpoint_url.trim();
        if ep_raw.is_empty() {
            return Err("S3 endpoint URL is required".to_owned());
        }
        if cfg.bucket.trim().is_empty() {
            return Err("S3 bucket name is required".to_owned());
        }
        if cfg.access_key_id.trim().is_empty() || cfg.secret_access_key.is_empty() {
            return Err("S3 Access Key ID and Secret Access Key are required".to_owned());
        }
        let parsed = Url::parse(ep_raw).map_err(|e| format!("invalid S3 endpoint URL: {e}"))?;
        validate_endpoint_scheme(&parsed, cfg.allow_lan_http, "S3 backup")?;
        let base_url = if cfg.force_path_style {
            parsed
        } else {
            let host = parsed
                .host_str()
                .ok_or_else(|| "S3 endpoint missing host".to_owned())?;
            let mut virtual_url = parsed.clone();
            let vhost = format!("{}.{}", cfg.bucket.trim(), host);
            virtual_url
                .set_host(Some(&vhost))
                .map_err(|e| format!("invalid virtual-hosted S3 bucket `{vhost}`: {e}"))?;
            virtual_url
        };
        Ok(Self {
            cfg,
            base_url,
            connector,
            ledger,
        })
    }

    fn full_object_key(&self, rel_key: &str) -> Result<String, String> {
        let clean = validate_rel_key(rel_key)?;
        let pfx = self.cfg.prefix.trim().trim_matches('/');
        if pfx.is_empty() {
            Ok(clean)
        } else {
            Ok(format!("{pfx}/{clean}"))
        }
    }

    fn canonical_path_for_object(&self, object_key: &str) -> String {
        let base_path = self.base_url.path().trim_end_matches('/');
        let encoded_key = uri_encode(object_key, false);
        if self.cfg.force_path_style {
            let bkt = uri_encode(self.cfg.bucket.trim(), true);
            format!("{base_path}/{bkt}/{encoded_key}")
        } else {
            format!("{base_path}/{encoded_key}")
        }
    }

    fn canonical_path_for_bucket(&self) -> String {
        let base_path = self.base_url.path().trim_end_matches('/');
        if self.cfg.force_path_style {
            let bkt = uri_encode(self.cfg.bucket.trim(), true);
            format!("{base_path}/{bkt}")
        } else if base_path.is_empty() {
            "/".to_owned()
        } else {
            format!("{base_path}/")
        }
    }

    fn execute_signed(
        &self,
        method: &str,
        canonical_uri: &str,
        query_params: &mut [(String, String)],
        body: &[u8],
        max_resp_bytes: usize,
        op_label: &str,
    ) -> Result<ParsedHttpResponse, String> {
        query_params.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let canonical_query = query_params
            .iter()
            .map(|(k, v)| format!("{}={}", uri_encode(k, true), uri_encode(v, true)))
            .collect::<Vec<_>>()
            .join("&");

        let ledger_host = self.base_url.host_str().unwrap_or("s3").to_owned();
        let (mut stream, host_hdr, _port) = match open_stream(
            &self.connector,
            &self.base_url,
            self.cfg.allow_lan_http,
            BACKUP_IO_TIMEOUT,
        ) {
            Ok(s) => s,
            Err(e) => {
                if let Some(cb) = &self.ledger {
                    cb(&ledger_host, &format!("S3 {op_label} connect failed: {e}"), 0, false);
                }
                return Err(e);
            }
        };
        let region = if self.cfg.region.trim().is_empty() {
            "auto"
        } else {
            self.cfg.region.trim()
        };
        let (auth, amz_date, payload_hash) = sign_s3_request_sigv4(
            method,
            canonical_uri,
            &canonical_query,
            &host_hdr,
            region,
            self.cfg.access_key_id.trim(),
            self.cfg.secret_access_key.as_str(),
            body,
            now_epoch_secs(),
        );

        let target = if canonical_query.is_empty() {
            canonical_uri.to_owned()
        } else {
            format!("{canonical_uri}?{canonical_query}")
        };
        let req_head = format!(
            "{method} {target} HTTP/1.1\r\n\
Host: {host_hdr}\r\n\
x-amz-content-sha256: {payload_hash}\r\n\
x-amz-date: {amz_date}\r\n\
Authorization: {auth}\r\n\
Content-Length: {}\r\n\
Connection: close\r\n\r\n",
            body.len()
        );
        let sent_bytes = (req_head.len() + body.len()) as u64;

        let write_res = stream
            .write_all(req_head.as_bytes())
            .and_then(|()| {
                if !body.is_empty() {
                    stream.write_all(body)
                } else {
                    Ok(())
                }
            })
            .and_then(|()| stream.flush());
        if let Err(e) = write_res {
            if let Some(cb) = &self.ledger {
                cb(&ledger_host, &format!("S3 {op_label} write failed: {e}"), sent_bytes, false);
            }
            return Err(format!("S3 {op_label} write failed: {e}"));
        }

        let resp_res = read_http_response(
            &mut *stream,
            &HttpReadLimits::new(max_resp_bytes, BACKUP_IO_TIMEOUT),
        );
        match resp_res {
            Ok(resp) => {
                let allowed = resp.status < 400 || (method == "HEAD" && resp.status == 404);
                if let Some(cb) = &self.ledger {
                    cb(
                        &ledger_host,
                        &format!("S3 {op_label} HTTP {}", resp.status),
                        sent_bytes,
                        allowed,
                    );
                }
                Ok(resp)
            }
            Err(e) => {
                if let Some(cb) = &self.ledger {
                    cb(&ledger_host, &format!("S3 {op_label} read failed: {e}"), sent_bytes, false);
                }
                Err(format!("S3 {op_label} read failed: {e}"))
            }
        }
    }
}

impl BackupStorageBackend for S3BackupBackend {
    fn backend_name(&self) -> &'static str {
        "s3"
    }

    fn target_host(&self) -> Option<String> {
        self.base_url.host_str().map(str::to_owned)
    }

    fn test_connection(&self) -> Result<String, String> {
        let mut q = vec![
            ("list-type".to_owned(), "2".to_owned()),
            ("max-keys".to_owned(), "1".to_owned()),
        ];
        let pfx = self.cfg.prefix.trim().trim_matches('/');
        if !pfx.is_empty() {
            q.push(("prefix".to_owned(), format!("{pfx}/")));
        }
        let resp = self.execute_signed(
            "GET",
            &self.canonical_path_for_bucket(),
            &mut q,
            &[],
            MAX_LIST_XML_BYTES,
            "test_connection",
        )?;
        if (200..300).contains(&resp.status) {
            Ok(format!("S3 connection OK (bucket `{}`)", self.cfg.bucket.trim()))
        } else {
            let body_s = String::from_utf8_lossy(&resp.body);
            Err(format!(
                "S3 returned HTTP {}: {}",
                resp.status,
                body_s.chars().take(180).collect::<String>()
            ))
        }
    }

    fn exists(&self, rel_key: &str) -> Result<bool, String> {
        let full_key = self.full_object_key(rel_key)?;
        let mut q = Vec::new();
        let resp = self.execute_signed(
            "HEAD",
            &self.canonical_path_for_object(&full_key),
            &mut q,
            &[],
            4096,
            "HEAD",
        )?;
        match resp.status {
            200..=299 => Ok(true),
            404 => Ok(false),
            code => Err(format!("S3 HEAD `{rel_key}` returned HTTP {code}")),
        }
    }

    fn get_bytes(&self, rel_key: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
        let full_key = self.full_object_key(rel_key)?;
        let mut q = Vec::new();
        let resp = self.execute_signed(
            "GET",
            &self.canonical_path_for_object(&full_key),
            &mut q,
            &[],
            max_bytes,
            "GET",
        )?;
        if (200..300).contains(&resp.status) {
            Ok(resp.body)
        } else {
            Err(format!("S3 GET `{rel_key}` returned HTTP {}", resp.status))
        }
    }

    fn put_bytes(&self, rel_key: &str, data: &[u8]) -> Result<(), String> {
        let full_key = self.full_object_key(rel_key)?;
        let mut q = Vec::new();
        let resp = self.execute_signed(
            "PUT",
            &self.canonical_path_for_object(&full_key),
            &mut q,
            data,
            16 * 1024,
            "PUT",
        )?;
        if (200..300).contains(&resp.status) {
            Ok(())
        } else {
            let body_s = String::from_utf8_lossy(&resp.body);
            Err(format!(
                "S3 PUT `{rel_key}` returned HTTP {}: {}",
                resp.status,
                body_s.chars().take(180).collect::<String>()
            ))
        }
    }

    fn delete(&self, rel_key: &str) -> Result<(), String> {
        let full_key = self.full_object_key(rel_key)?;
        let mut q = Vec::new();
        let resp = self.execute_signed(
            "DELETE",
            &self.canonical_path_for_object(&full_key),
            &mut q,
            &[],
            16 * 1024,
            "DELETE",
        )?;
        if (200..300).contains(&resp.status) || resp.status == 404 {
            Ok(())
        } else {
            Err(format!("S3 DELETE `{rel_key}` returned HTTP {}", resp.status))
        }
    }

    fn list_prefix(&self, prefix: &str) -> Result<Vec<String>, String> {
        let base_pfx = self.cfg.prefix.trim().trim_matches('/');
        let rel_pfx = prefix.trim().trim_start_matches('/');
        let full_pfx = match (base_pfx.is_empty(), rel_pfx.is_empty()) {
            (true, true) => String::new(),
            (true, false) => rel_pfx.to_owned(),
            (false, true) => format!("{base_pfx}/"),
            (false, false) => format!("{base_pfx}/{rel_pfx}"),
        };
        let strip_pfx = if base_pfx.is_empty() {
            String::new()
        } else {
            format!("{base_pfx}/")
        };

        let mut token: Option<String> = None;
        let mut results = Vec::new();
        for _ in 0..MAX_LIST_PAGES {
            let mut q = vec![("list-type".to_owned(), "2".to_owned())];
            if !full_pfx.is_empty() {
                q.push(("prefix".to_owned(), full_pfx.clone()));
            }
            if let Some(tok) = &token {
                q.push(("continuation-token".to_owned(), tok.clone()));
            }
            let resp = self.execute_signed(
                "GET",
                &self.canonical_path_for_bucket(),
                &mut q,
                &[],
                MAX_LIST_XML_BYTES,
                "LIST",
            )?;
            if !(200..300).contains(&resp.status) {
                return Err(format!("S3 ListObjectsV2 returned HTTP {}", resp.status));
            }
            let xml = String::from_utf8_lossy(&resp.body);
            let (keys, next_tok) = parse_s3_list_v2_xml(&xml);
            for k in keys {
                let rel = if !strip_pfx.is_empty() {
                    k.strip_prefix(&strip_pfx).unwrap_or(&k).to_owned()
                } else {
                    k
                };
                if !rel.is_empty() {
                    results.push(rel);
                }
            }
            match next_tok {
                Some(t) if !t.is_empty() => token = Some(t),
                _ => break,
            }
        }
        results.sort();
        Ok(results)
    }
}

pub fn parse_s3_list_v2_xml(xml: &str) -> (Vec<String>, Option<String>) {
    let keys = extract_xml_tag_values(xml, "Key");
    let truncated = extract_xml_tag_values(xml, "IsTruncated")
        .first()
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
    let next = if truncated {
        extract_xml_tag_values(xml, "NextContinuationToken")
            .into_iter()
            .next()
    } else {
        None
    };
    (keys, next)
}

// ============================================================================
// 3. WebDavBackupBackend (RFC 4918)
// ============================================================================

#[derive(Clone)]
pub struct WebDavBackendConfig {
    pub base_url: String,
    pub username: String,
    pub password: Zeroizing<String>,
    pub bearer_auth: bool,
    pub allow_lan_http: bool,
}

pub struct WebDavBackupBackend {
    cfg: WebDavBackendConfig,
    base_url: Url,
    connector: StrictTlsConnector,
    ensured_dirs: Mutex<HashSet<String>>,
    ledger: Option<BackupLedgerCallback>,
}

impl WebDavBackupBackend {
    pub fn new(
        cfg: WebDavBackendConfig,
        connector: StrictTlsConnector,
        ledger: Option<BackupLedgerCallback>,
    ) -> Result<Self, String> {
        let raw = cfg.base_url.trim();
        if raw.is_empty() {
            return Err("WebDAV URL is required".to_owned());
        }
        let parsed = Url::parse(raw).map_err(|e| format!("invalid WebDAV URL: {e}"))?;
        validate_endpoint_scheme(&parsed, cfg.allow_lan_http, "WebDAV backup")?;
        Ok(Self {
            cfg,
            base_url: parsed,
            connector,
            ensured_dirs: Mutex::new(HashSet::new()),
            ledger,
        })
    }

    fn base_path_normalized(&self) -> String {
        let p = self.base_url.path().trim_end_matches('/');
        p.to_owned()
    }

    fn path_for_key(&self, rel_key: &str) -> Result<String, String> {
        let clean = validate_rel_key(rel_key)?;
        let bp = self.base_path_normalized();
        Ok(format!("{bp}/{}", uri_encode(&clean, false)))
    }

    fn auth_header(&self) -> Zeroizing<String> {
        if self.cfg.bearer_auth {
            Zeroizing::new(format!("Bearer {}", self.cfg.password.trim()))
        } else {
            let pair = Zeroizing::new(format!(
                "{}:{}",
                self.cfg.username.trim(),
                self.cfg.password.as_str()
            ));
            let b64 = Zeroizing::new(B64_STD.encode(pair.as_bytes()));
            Zeroizing::new(format!("Basic {}", b64.as_str()))
        }
    }

    fn execute_req(
        &self,
        method: &str,
        path: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
        max_resp_bytes: usize,
        op_label: &str,
    ) -> Result<ParsedHttpResponse, String> {
        let ledger_host = self.base_url.host_str().unwrap_or("webdav").to_owned();
        let (mut stream, host_hdr, _port) = match open_stream(
            &self.connector,
            &self.base_url,
            self.cfg.allow_lan_http,
            BACKUP_IO_TIMEOUT,
        ) {
            Ok(s) => s,
            Err(e) => {
                if let Some(cb) = &self.ledger {
                    cb(&ledger_host, &format!("WebDAV {op_label} connect failed: {e}"), 0, false);
                }
                return Err(e);
            }
        };
        let auth = self.auth_header();
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\n\
Host: {host_hdr}\r\n\
Authorization: {}\r\n\
Content-Length: {}\r\n\
Connection: close\r\n",
            auth.as_str(),
            body.len()
        );
        for (k, v) in extra_headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");

        let sent_bytes = (head.len() + body.len()) as u64;

        let write_res = stream
            .write_all(head.as_bytes())
            .and_then(|()| {
                if !body.is_empty() {
                    stream.write_all(body)
                } else {
                    Ok(())
                }
            })
            .and_then(|()| stream.flush());
        if let Err(e) = write_res {
            if let Some(cb) = &self.ledger {
                cb(&ledger_host, &format!("WebDAV {op_label} write failed: {e}"), sent_bytes, false);
            }
            return Err(format!("WebDAV {op_label} write failed: {e}"));
        }

        let resp_res = read_http_response(
            &mut *stream,
            &HttpReadLimits::new(max_resp_bytes, BACKUP_IO_TIMEOUT),
        );
        match resp_res {
            Ok(resp) => {
                let allowed = resp.status < 400
                    || (method == "HEAD" && resp.status == 404)
                    || (method == "MKCOL" && resp.status == 405);
                if let Some(cb) = &self.ledger {
                    cb(
                        &ledger_host,
                        &format!("WebDAV {op_label} HTTP {}", resp.status),
                        sent_bytes,
                        allowed,
                    );
                }
                Ok(resp)
            }
            Err(e) => {
                if let Some(cb) = &self.ledger {
                    cb(&ledger_host, &format!("WebDAV {op_label} read failed: {e}"), sent_bytes, false);
                }
                Err(format!("WebDAV {op_label} read failed: {e}"))
            }
        }
    }

    fn ensure_parent_dirs(&self, rel_key: &str) -> Result<(), String> {
        let bp = self.base_path_normalized();
        let mut current = String::new();
        let mut parts: Vec<&str> = rel_key.split('/').collect();
        parts.pop(); // drop filename
        if !bp.is_empty() {
            self.ensure_single_dir(&bp)?;
        }
        for part in parts {
            if current.is_empty() {
                current.push_str(part);
            } else {
                current.push('/');
                current.push_str(part);
            }
            let dir_path = format!("{bp}/{}", uri_encode(&current, false));
            self.ensure_single_dir(&dir_path)?;
        }
        Ok(())
    }

    fn ensure_single_dir(&self, dir_path: &str) -> Result<(), String> {
        let norm = format!("{}/", dir_path.trim_end_matches('/'));
        if self
            .ensured_dirs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&norm)
        {
            return Ok(());
        }
        let resp = self.execute_req("MKCOL", &norm, &[], &[], 16 * 1024, "MKCOL")?;
        if matches!(resp.status, 200..=299 | 301 | 405 | 409) {
            if resp.status != 409 {
                self.ensured_dirs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(norm);
            }
            Ok(())
        } else {
            Err(format!("WebDAV MKCOL `{norm}` returned HTTP {}", resp.status))
        }
    }

    fn propfind_dir(&self, rel_dir: &str) -> Result<Vec<(String, bool)>, String> {
        let bp = self.base_path_normalized();
        let clean_dir = rel_dir.trim().trim_matches('/');
        let req_path = if clean_dir.is_empty() {
            format!("{}/", bp.trim_end_matches('/'))
        } else {
            format!("{}/{}/", bp.trim_end_matches('/'), uri_encode(clean_dir, false))
        };
        let prop_body = br#"<?xml version="1.0" encoding="utf-8"?><d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/></d:prop></d:propfind>"#;
        let resp = self.execute_req(
            "PROPFIND",
            &req_path,
            &[("Depth", "1"), ("Content-Type", "application/xml; charset=utf-8")],
            prop_body,
            MAX_LIST_XML_BYTES,
            "PROPFIND",
        )?;
        if resp.status == 404 {
            return Ok(Vec::new());
        }
        if !(200..300).contains(&resp.status) {
            return Err(format!("WebDAV PROPFIND `{req_path}` returned HTTP {}", resp.status));
        }
        let xml = String::from_utf8_lossy(&resp.body);
        Ok(parse_webdav_propfind_entries(&xml, &bp, &req_path))
    }
}

impl BackupStorageBackend for WebDavBackupBackend {
    fn backend_name(&self) -> &'static str {
        "webdav"
    }

    fn target_host(&self) -> Option<String> {
        self.base_url.host_str().map(str::to_owned)
    }

    fn test_connection(&self) -> Result<String, String> {
        let bp = self.base_path_normalized();
        let req_path = format!("{}/", bp.trim_end_matches('/'));
        let resp = self.execute_req(
            "PROPFIND",
            &req_path,
            &[("Depth", "0"), ("Content-Type", "application/xml; charset=utf-8")],
            br#"<?xml version="1.0" encoding="utf-8"?><d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/></d:prop></d:propfind>"#,
            MAX_LIST_XML_BYTES,
            "test_connection",
        )?;
        if (200..300).contains(&resp.status) {
            Ok(format!("WebDAV connection OK ({})", self.base_url.as_str()))
        } else {
            Err(format!("WebDAV returned HTTP {}", resp.status))
        }
    }

    fn exists(&self, rel_key: &str) -> Result<bool, String> {
        let path = self.path_for_key(rel_key)?;
        let resp = self.execute_req("HEAD", &path, &[], &[], 4096, "HEAD")?;
        match resp.status {
            200..=299 => Ok(true),
            404 => Ok(false),
            code => Err(format!("WebDAV HEAD `{rel_key}` returned HTTP {code}")),
        }
    }

    fn get_bytes(&self, rel_key: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
        let path = self.path_for_key(rel_key)?;
        let resp = self.execute_req("GET", &path, &[], &[], max_bytes, "GET")?;
        if (200..300).contains(&resp.status) {
            Ok(resp.body)
        } else {
            Err(format!("WebDAV GET `{rel_key}` returned HTTP {}", resp.status))
        }
    }

    fn put_bytes(&self, rel_key: &str, data: &[u8]) -> Result<(), String> {
        self.ensure_parent_dirs(rel_key)?;
        let path = self.path_for_key(rel_key)?;
        let resp = self.execute_req(
            "PUT",
            &path,
            &[("Content-Type", "application/octet-stream")],
            data,
            16 * 1024,
            "PUT",
        )?;
        if (200..300).contains(&resp.status) {
            Ok(())
        } else {
            Err(format!("WebDAV PUT `{rel_key}` returned HTTP {}", resp.status))
        }
    }

    fn delete(&self, rel_key: &str) -> Result<(), String> {
        let path = self.path_for_key(rel_key)?;
        let resp = self.execute_req("DELETE", &path, &[], &[], 16 * 1024, "DELETE")?;
        if (200..300).contains(&resp.status) || resp.status == 404 {
            Ok(())
        } else {
            Err(format!("WebDAV DELETE `{rel_key}` returned HTTP {}", resp.status))
        }
    }

    fn list_prefix(&self, prefix: &str) -> Result<Vec<String>, String> {
        let norm_pfx = prefix.trim().trim_start_matches('/');
        let start_dir = if let Some(slash) = norm_pfx.rfind('/') {
            &norm_pfx[..slash]
        } else {
            ""
        };
        let mut queue = vec![start_dir.to_owned()];
        let mut visited = HashSet::new();
        let mut out = Vec::new();
        while let Some(dir) = queue.pop() {
            if !visited.insert(dir.clone()) || visited.len() > 512 {
                continue;
            }
            for (rel, is_dir) in self.propfind_dir(&dir)? {
                if is_dir {
                    queue.push(rel);
                } else if norm_pfx.is_empty() || rel.starts_with(norm_pfx) {
                    out.push(rel);
                }
            }
        }
        out.sort();
        Ok(out)
    }
}

/// Namespace-agnostic parser for WebDAV `PROPFIND` multistatus XML responses.
pub fn parse_webdav_propfind_entries(
    xml: &str,
    base_path: &str,
    requested_dir_path: &str,
) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    let norm_base = format!("{}/", base_path.trim_end_matches('/'));
    let norm_req = format!("{}/", requested_dir_path.trim_end_matches('/'));

    let blocks = split_xml_local_blocks(xml, "response");
    for block in blocks {
        let Some(raw_href) = extract_xml_tag_values(&block, "href").into_iter().next() else {
            continue;
        };
        let href_path = if raw_href.starts_with("http://") || raw_href.starts_with("https://") {
            Url::parse(&raw_href)
                .map(|u| u.path().to_owned())
                .unwrap_or_else(|_| raw_href.clone())
        } else {
            raw_href.clone()
        };
        let decoded = percent_decode_path(&href_path);
        let decoded_slash = format!("{}/", decoded.trim_end_matches('/'));
        if decoded_slash == norm_req || decoded_slash == norm_base {
            continue;
        }
        let is_dir = href_path.ends_with('/')
            || contains_xml_local_tag(&block, "collection");
        let base_decoded = percent_decode_path(&norm_base);
        let rel = decoded
            .strip_prefix(&base_decoded)
            .or_else(|| decoded.strip_prefix(base_decoded.trim_end_matches('/')))
            .unwrap_or(&decoded)
            .trim_matches('/')
            .to_owned();
        if !rel.is_empty() {
            out.push((rel, is_dir));
        }
    }
    out
}

fn contains_xml_local_tag(xml: &str, local: &str) -> bool {
    let lower = xml.to_ascii_lowercase();
    let needle = local.to_ascii_lowercase();
    lower.contains(&format!("<{needle}")) || lower.contains(&format!(":{needle}"))
}

fn split_xml_local_blocks(xml: &str, local: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = xml.to_ascii_lowercase();
    let target = local.to_ascii_lowercase();
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find('<') {
        let open = pos + rel;
        let rest = &lower[open + 1..];
        let name_end = rest
            .find(|c: char| c.is_whitespace() || c == '>' || c == '/')
            .unwrap_or(rest.len());
        let full_name = &rest[..name_end];
        let local_name = full_name.rsplit(':').next().unwrap_or(full_name);
        if local_name == target && !full_name.starts_with('/') {
            let close_pat = format!("</{full_name}>");
            if let Some(end_rel) = lower[open..].find(&close_pat) {
                let end = open + end_rel + close_pat.len();
                out.push(xml[open..end].to_owned());
                pos = end;
                continue;
            }
        }
        pos = open + 1;
    }
    out
}

fn extract_xml_tag_values(xml: &str, local: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = xml.to_ascii_lowercase();
    let target = local.to_ascii_lowercase();
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find('<') {
        let open = pos + rel;
        let rest = &lower[open + 1..];
        let name_end = rest
            .find(|c: char| c.is_whitespace() || c == '>' || c == '/')
            .unwrap_or(rest.len());
        let full_name = &rest[..name_end];
        let local_name = full_name.rsplit(':').next().unwrap_or(full_name);
        if local_name == target && !full_name.starts_with('/') {
            if let Some(gt_rel) = rest.find('>') {
                if gt_rel > 0 && rest.as_bytes()[gt_rel - 1] == b'/' {
                    pos = open + 1 + gt_rel + 1;
                    continue;
                }
                let content_start = open + 1 + gt_rel + 1;
                let close_pat = format!("</{full_name}>");
                if let Some(end_rel) = lower[content_start..].find(&close_pat) {
                    let raw = &xml[content_start..content_start + end_rel];
                    out.push(xml_unescape(raw.trim()));
                    pos = content_start + end_rel + close_pat.len();
                    continue;
                }
            }
        }
        pos = open + 1;
    }
    out
}

fn xml_unescape(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn percent_decode_path(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Ok(s), Some(v)) = (
                std::str::from_utf8(&bytes[i + 1..i + 3]),
                std::str::from_utf8(&bytes[i + 1..i + 3])
                    .ok()
                    .and_then(|h| u8::from_str_radix(h, 16).ok()),
            ) {
                let _ = s;
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Convenience factory building the active backend from `BackupConfig` + decrypted secrets.
pub fn build_backup_backend(
    cfg: &BackupConfig,
    s3_secret_key: Option<&str>,
    webdav_password: Option<&str>,
    ledger: Option<BackupLedgerCallback>,
) -> Result<Box<dyn BackupStorageBackend>, String> {
    match cfg.target_kind {
        mail_core::domain::BackupTargetKind::Local => {
            Ok(Box::new(LocalBackupBackend::new(PathBuf::from(cfg.local_dir.trim()))?))
        }
        mail_core::domain::BackupTargetKind::S3 => {
            let connector = StrictTlsConnector::new()?;
            let secret = s3_secret_key.unwrap_or("").to_owned();
            Ok(Box::new(S3BackupBackend::new(
                S3BackendConfig {
                    endpoint_url: cfg.s3_endpoint.clone(),
                    region: cfg.s3_region.clone(),
                    bucket: cfg.s3_bucket.clone(),
                    prefix: cfg.s3_prefix.clone(),
                    access_key_id: cfg.s3_access_key_id.clone(),
                    secret_access_key: Zeroizing::new(secret),
                    force_path_style: cfg.s3_force_path_style,
                    allow_lan_http: cfg.s3_allow_lan_http,
                },
                connector,
                ledger,
            )?))
        }
        mail_core::domain::BackupTargetKind::WebDav => {
            let connector = StrictTlsConnector::new()?;
            let pw = webdav_password.unwrap_or("").to_owned();
            Ok(Box::new(WebDavBackupBackend::new(
                WebDavBackendConfig {
                    base_url: cfg.webdav_base_url.clone(),
                    username: cfg.webdav_username.clone(),
                    password: Zeroizing::new(pw),
                    bearer_auth: cfg.webdav_bearer_auth,
                    allow_lan_http: cfg.webdav_allow_lan_http,
                },
                connector,
                ledger,
            )?))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};
    use std::collections::HashMap;
    use std::net::TcpListener;

    #[test]
    fn key_validation_and_lan_http_guard_work() {
        assert!(validate_rel_key("chunks/ab/abcd.tmbk").is_ok());
        assert!(validate_rel_key("../escape").is_err());
        assert!(validate_rel_key("/abs").is_err());
        assert!(validate_rel_key("a\\b").is_err());

        assert!(is_lan_or_loopback_host("127.0.0.1"));
        assert!(is_lan_or_loopback_host("192.168.1.50"));
        assert!(is_lan_or_loopback_host("10.0.0.8"));
        assert!(is_lan_or_loopback_host("localhost"));
        assert!(!is_lan_or_loopback_host("s3.amazonaws.com"));
        assert!(!is_lan_or_loopback_host("1.1.1.1"));

        let pub_http = Url::parse("http://dav.example.com/backup").unwrap();
        assert!(validate_endpoint_scheme(&pub_http, true, "WebDAV").is_err());
        let lan_http = Url::parse("http://192.168.1.5:5005/backup").unwrap();
        assert!(validate_endpoint_scheme(&lan_http, false, "WebDAV").is_err());
        assert!(validate_endpoint_scheme(&lan_http, true, "WebDAV").is_ok());
    }

    #[test]
    fn local_backend_roundtrip_and_listing() {
        let dir = std::env::temp_dir().join(format!("tmail-local-bk-{}", uuid::Uuid::new_v4()));
        let be = LocalBackupBackend::new(dir.clone()).unwrap();
        assert!(be.test_connection().is_ok());
        assert!(!be.exists("repo.tmbk.json").unwrap());
        be.put_bytes("repo.tmbk.json", b"{}").unwrap();
        be.put_bytes("chunks/aa/aa11.tmbk", b"data").unwrap();
        assert!(be.exists("chunks/aa/aa11.tmbk").unwrap());
        assert_eq!(be.get_bytes("chunks/aa/aa11.tmbk", 1024).unwrap(), b"data");
        assert_eq!(be.list_prefix("chunks/").unwrap(), vec!["chunks/aa/aa11.tmbk"]);
        be.delete("chunks/aa/aa11.tmbk").unwrap();
        assert!(!be.exists("chunks/aa/aa11.tmbk").unwrap());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sigv4_signature_is_deterministic_and_xml_parsers_work() {
        let (auth1, date1, hash1) = sign_s3_request_sigv4(
            "GET",
            "/mybucket/tmail-backup/repo.tmbk.json",
            "",
            "s3.example.com",
            "us-east-1",
            "AKIAEXAMPLE",
            "secret-example",
            b"",
            1_700_000_000,
        );
        let (auth2, date2, hash2) = sign_s3_request_sigv4(
            "GET",
            "/mybucket/tmail-backup/repo.tmbk.json",
            "",
            "s3.example.com",
            "us-east-1",
            "AKIAEXAMPLE",
            "secret-example",
            b"",
            1_700_000_000,
        );
        assert_eq!(auth1, auth2);
        assert_eq!(date1, date2);
        assert_eq!(hash1, hash2);
        assert!(auth1.starts_with("AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/"));

        let s3_xml = "<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>tok1</NextContinuationToken><Contents><Key>tmail-backup/snapshots/s1.tmbk</Key></Contents></ListBucketResult>";
        let (keys, next) = parse_s3_list_v2_xml(s3_xml);
        assert_eq!(keys, vec!["tmail-backup/snapshots/s1.tmbk"]);
        assert_eq!(next.as_deref(), Some("tok1"));

        let dav_xml = r#"<D:multistatus xmlns:D="DAV:">
            <D:response><D:href>/dav/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop></D:propstat></D:response>
            <D:response><D:href>/dav/snapshots/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop></D:propstat></D:response>
            <D:response><D:href>/dav/repo.tmbk.json</D:href><D:propstat><D:prop><D:resourcetype/></D:prop></D:propstat></D:response>
        </D:multistatus>"#;
        let entries = parse_webdav_propfind_entries(dav_xml, "/dav", "/dav/");
        assert_eq!(
            entries,
            vec![
                ("snapshots".to_owned(), true),
                ("repo.tmbk.json".to_owned(), false),
            ]
        );
    }

    fn spawn_mock_tls_object_server(
        is_webdav: bool,
    ) -> (
        u16,
        Arc<RootCertStore>,
        Arc<std::sync::atomic::AtomicBool>,
        std::thread::JoinHandle<()>,
    ) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let mut roots = RootCertStore::empty();
        roots.add(cert_der.clone()).unwrap();
        let server_cfg = Arc::new({
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der], key_der.into())
                .unwrap()
        });
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            let mut objects: HashMap<String, Vec<u8>> = HashMap::new();
            while !stop_bg.load(std::sync::atomic::Ordering::Relaxed) {
                let (mut sock, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(_) => break,
                };
                let _ = sock.set_nonblocking(false);
                let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
                let _ = sock.set_write_timeout(Some(Duration::from_secs(3)));
                let mut conn = ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
                if conn.complete_io(&mut sock).is_err() {
                    continue;
                }
                let mut tls = StreamOwned::new(conn, sock);
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let header_end = loop {
                    match tls.read(&mut buf) {
                        Ok(0) | Err(_) => break None,
                        Ok(n) => {
                            raw.extend_from_slice(&buf[..n]);
                            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                                break Some(pos);
                            }
                        }
                    }
                };
                let Some(hend) = header_end else { continue };
                let head_str = String::from_utf8_lossy(&raw[..hend]).into_owned();
                let mut lines = head_str.lines();
                let req_line = lines.next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let target = parts.next().unwrap_or("/");
                let path = target.split('?').next().unwrap_or(target);
                let content_len: usize = lines
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim().eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                let mut body = raw[hend + 4..].to_vec();
                while body.len() < content_len {
                    match tls.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => body.extend_from_slice(&buf[..n]),
                    }
                }
                body.truncate(content_len);

                let (status, resp_body) = match method {
                    "MKCOL" => ("201 Created", Vec::new()),
                    "PUT" => {
                        objects.insert(path.to_owned(), body);
                        ("201 Created", Vec::new())
                    }
                    "HEAD" => {
                        if objects.contains_key(path) {
                            ("200 OK", Vec::new())
                        } else {
                            ("404 Not Found", Vec::new())
                        }
                    }
                    "GET" if !is_webdav && target.contains("list-type=2") => {
                        let mut xml = String::from("<ListBucketResult><IsTruncated>false</IsTruncated>");
                        for k in objects.keys() {
                            let stripped = k.trim_start_matches("/bkt/");
                            xml.push_str(&format!("<Contents><Key>{stripped}</Key></Contents>"));
                        }
                        xml.push_str("</ListBucketResult>");
                        ("200 OK", xml.into_bytes())
                    }
                    "GET" => match objects.get(path) {
                        Some(v) => ("200 OK", v.clone()),
                        None => ("404 Not Found", Vec::new()),
                    },
                    "DELETE" => {
                        objects.remove(path);
                        ("204 No Content", Vec::new())
                    }
                    "PROPFIND" => {
                        let mut xml = String::from("<D:multistatus xmlns:D=\"DAV:\">");
                        xml.push_str(&format!("<D:response><D:href>{path}</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop></D:propstat></D:response>"));
                        for k in objects.keys() {
                            xml.push_str(&format!("<D:response><D:href>{k}</D:href><D:propstat><D:prop><D:resourcetype/></D:prop></D:propstat></D:response>"));
                        }
                        xml.push_str("</D:multistatus>");
                        ("207 Multi-Status", xml.into_bytes())
                    }
                    _ => ("405 Method Not Allowed", Vec::new()),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_body.len()
                );
                let _ = tls.write_all(resp.as_bytes());
                let _ = tls.write_all(&resp_body);
                let _ = tls.flush();
            }
        });
        (port, Arc::new(roots), stop, handle)
    }

    #[test]
    fn s3_and_webdav_roundtrip_over_strict_tls_with_ledger_callbacks() {
        let (s3_port, s3_roots, s3_stop, s3_h) = spawn_mock_tls_object_server(false);
        let s3_events = Arc::new(Mutex::new(0usize));
        let s3_ev_cb = Arc::clone(&s3_events);
        let s3 = S3BackupBackend::new(
            S3BackendConfig {
                endpoint_url: format!("https://localhost:{s3_port}"),
                region: "us-east-1".to_owned(),
                bucket: "bkt".to_owned(),
                prefix: "tmail-backup".to_owned(),
                access_key_id: "AK".to_owned(),
                secret_access_key: Zeroizing::new("SK".to_owned()),
                force_path_style: true,
                allow_lan_http: false,
            },
            StrictTlsConnector::with_custom_root_store(s3_roots).unwrap(),
            Some(Arc::new(move |_, _, _, _| {
                *s3_ev_cb.lock().unwrap() += 1;
            })),
        )
        .unwrap();
        assert!(s3.test_connection().is_ok());
        assert!(!s3.exists("repo.tmbk.json").unwrap());
        s3.put_bytes("repo.tmbk.json", b"hello-s3").unwrap();
        assert!(s3.exists("repo.tmbk.json").unwrap());
        assert_eq!(s3.get_bytes("repo.tmbk.json", 1024).unwrap(), b"hello-s3");
        assert_eq!(s3.list_prefix("").unwrap(), vec!["repo.tmbk.json"]);
        s3.delete("repo.tmbk.json").unwrap();
        assert!(*s3_events.lock().unwrap() >= 6);
        s3_stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = s3_h.join();

        let (dav_port, dav_roots, dav_stop, dav_h) = spawn_mock_tls_object_server(true);
        let dav_events = Arc::new(Mutex::new(0usize));
        let dav_ev_cb = Arc::clone(&dav_events);
        let dav = WebDavBackupBackend::new(
            WebDavBackendConfig {
                base_url: format!("https://localhost:{dav_port}/dav"),
                username: "u".to_owned(),
                password: Zeroizing::new("p".to_owned()),
                bearer_auth: false,
                allow_lan_http: false,
            },
            StrictTlsConnector::with_custom_root_store(dav_roots).unwrap(),
            Some(Arc::new(move |_, _, _, _| {
                *dav_ev_cb.lock().unwrap() += 1;
            })),
        )
        .unwrap();
        assert!(dav.test_connection().is_ok());
        dav.put_bytes("repo.tmbk.json", b"hello-dav").unwrap();
        assert!(dav.exists("repo.tmbk.json").unwrap());
        assert_eq!(dav.get_bytes("repo.tmbk.json", 1024).unwrap(), b"hello-dav");
        assert_eq!(dav.list_prefix("").unwrap(), vec!["repo.tmbk.json"]);
        dav.delete("repo.tmbk.json").unwrap();
        assert!(*dav_events.lock().unwrap() >= 5);
        dav_stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = dav_h.join();
    }
}
