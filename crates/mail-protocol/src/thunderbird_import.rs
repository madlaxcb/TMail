//! Thunderbird full account + password + optional local mail migration.
//! Supports:
//! - Auto-detecting local Thunderbird profiles (`%APPDATA%\Thunderbird\Profiles`, `~/.thunderbird`)
//! - Reading a Thunderbird Profile directory OR Thunderbird Export `.zip` archive
//! - Parsing `prefs.js` (accounts, IMAP/SMTP servers, ports, TLS modes, auth modes, identities)
//! - Decrypting Mozilla NSS `key4.db` (PBES2 PBKDF2-HMAC-SHA256 + AES-256-CBC and legacy
//!   PBE-SHA1-3DES) and `logins.json` (3DES-EDE-CBC / AES-256-CBC) in pure Rust (`#![forbid(unsafe_code)]`)
//!   with zero new Cargo dependencies.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STD;
use flate2::read::DeflateDecoder;
use mail_core::domain::{AuthMode, TlsMode};
use mail_storage::db::ThunderbirdKey4Raw;
use ring::{digest, hmac, pbkdf2};
use std::collections::HashMap;
use std::fs;
use std::io::Read as _;
use std::num::NonZeroU32;
use std::path::{Component, Path, PathBuf};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const MAX_ZIP_ENTRY_BYTES: usize = 64 * 1024 * 1024;
const MAX_ZIP_TOTAL_BYTES: u64 = 512 * 1024 * 1024;
const MAX_ZIP_MAILBOX_ENTRIES: usize = 10_000;
const MAX_PBKDF2_ITERATIONS: u32 = 1_000_000;
const MAX_NSS_PRIVATE_ROWS: usize = 256;

/// Validates a Thunderbird `directory-rel` path so it can never escape the profile directory.
pub fn sanitize_profile_relative_path(raw: &str) -> Option<String> {
    let stripped = raw
        .trim()
        .trim_start_matches("[ProfD]")
        .trim_start_matches(['/', '\\']);
    if stripped.is_empty() || stripped.contains('\0') {
        return None;
    }
    let normalized = stripped.replace('\\', "/");
    // Reject Windows drive prefixes (e.g. `C:...`) and UNC paths.
    let nb = normalized.as_bytes();
    if nb.len() >= 2 && nb[0].is_ascii_alphabetic() && nb[1] == b':' {
        return None;
    }
    let mut parts = Vec::new();
    for seg in normalized.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return None;
    }
    let joined = parts.join("/");
    let p = Path::new(&joined);
    if !p.components().all(|c| matches!(c, Component::Normal(_))) {
        return None;
    }
    Some(joined)
}

/// Discovered local Thunderbird profile candidate on the user's machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThunderbirdProfileCandidate {
    pub name: String,
    pub path: PathBuf,
    pub has_logins: bool,
    pub has_key4: bool,
}

/// Decrypted account record parsed from Thunderbird `prefs.js` + `logins.json` + `key4.db`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ImportedThunderbirdAccount {
    pub label: String,
    pub email: String,
    pub provider_id: String,
    pub imap_host: String,
    pub imap_port: u16,
    #[zeroize(skip)]
    pub imap_tls: TlsMode,
    pub smtp_host: String,
    pub smtp_port: u16,
    #[zeroize(skip)]
    pub smtp_tls: TlsMode,
    #[zeroize(skip)]
    pub auth_mode: AuthMode,
    pub username: String,
    pub password: Option<String>,
    /// Relative directory inside profile (e.g. `ImapMail/imap.example.com`) for optional mail import.
    pub mail_dir_rel: Option<String>,
    pub is_pop3_only: bool,
}

impl std::fmt::Debug for ImportedThunderbirdAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportedThunderbirdAccount")
            .field("label", &self.label)
            .field("email", &self.email)
            .field("provider_id", &self.provider_id)
            .field("imap_host", &self.imap_host)
            .field("imap_port", &self.imap_port)
            .field("smtp_host", &self.smtp_host)
            .field("smtp_port", &self.smtp_port)
            .field("auth_mode", &self.auth_mode)
            .field("has_password", &self.password.is_some())
            .finish()
    }
}

/// Decrypted `(hostname, username, password)` credential from Thunderbird `logins.json`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DecryptedThunderbirdLogin {
    pub hostname: String,
    pub username: String,
    pub password: String,
}

/// Auto-detects local Thunderbird profile directories on Windows and Linux.
pub fn discover_local_thunderbird_profiles() -> Vec<ThunderbirdProfileCandidate> {
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Ok(appdata) = std::env::var("APPDATA") {
        let tb = PathBuf::from(&appdata).join("Thunderbird");
        roots.push(tb.join("Profiles"));
        roots.push(tb);
    }
    if let Ok(home) = std::env::var("HOME") {
        let tb = PathBuf::from(&home).join(".thunderbird");
        roots.push(tb);
    }
    if let Ok(userprofile) = std::env::var("USERPROFILE") {
        let tb = PathBuf::from(&userprofile)
            .join("AppData")
            .join("Roaming")
            .join("Thunderbird")
            .join("Profiles");
        if !roots.contains(&tb) {
            roots.push(tb);
        }
    }

    let mut found = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for root in roots {
        let Ok(entries) = fs::read_dir(&root) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_dir() {
                continue;
            }
            if !p.join("prefs.js").is_file() {
                continue;
            }
            let canon = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
            if !seen.insert(canon) {
                continue;
            }
            let name = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("default")
                .to_owned();
            found.push(ThunderbirdProfileCandidate {
                name,
                has_logins: p.join("logins.json").is_file(),
                has_key4: p.join("key4.db").is_file(),
                path: p,
            });
        }
    }
    // Prefer profiles that have both key4.db and logins.json, and `default-release` first.
    found.sort_by(|a, b| {
        let score = |c: &ThunderbirdProfileCandidate| {
            (
                c.has_key4 && c.has_logins,
                c.name.contains("default-release"),
                c.name.contains("default"),
            )
        };
        score(b).cmp(&score(a)).then_with(|| a.name.cmp(&b.name))
    });
    found
}

/// Extracts `prefs.js`, `logins.json`, `key4.db` (and optionally mail file bytes) from a
/// Thunderbird Export `.zip` file using pure-Rust ZIP central directory + `flate2`.
pub struct ExtractedThunderbirdZip {
    pub prefs_js: String,
    pub logins_json: Option<String>,
    pub key4_db_bytes: Option<Vec<u8>>,
    /// `(relative_path, raw_bytes)` for optional `ImapMail/*` / `Mail/*` mailbox files.
    pub mailbox_files: Vec<(String, Vec<u8>)>,
}

pub fn read_thunderbird_export_zip(
    zip_path: &Path,
    include_mailboxes: bool,
) -> Result<ExtractedThunderbirdZip, String> {
    let meta = fs::symlink_metadata(zip_path)
        .map_err(|e| format!("stat Thunderbird export zip `{}` failed: {e}", zip_path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("Refusing to read symlink or non-regular Thunderbird export zip".to_owned());
    }
    if meta.len() > MAX_ZIP_TOTAL_BYTES {
        return Err("Thunderbird export zip exceeds 512 MiB cap".to_owned());
    }
    let data = fs::read(zip_path)
        .map_err(|e| format!("read Thunderbird export zip `{}` failed: {e}", zip_path.display()))?;
    read_thunderbird_export_zip_bytes(&data, include_mailboxes)
}

pub fn read_thunderbird_export_zip_bytes(
    data: &[u8],
    include_mailboxes: bool,
) -> Result<ExtractedThunderbirdZip, String> {
    let entries = parse_zip_central_directory(data)?;
    let mut prefs_js: Option<String> = None;
    let mut logins_json: Option<String> = None;
    let mut key4_db_bytes: Option<Vec<u8>> = None;
    let mut mailbox_files = Vec::new();
    let mut cumulative_mailbox_bytes: u64 = 0;

    for entry in entries {
        let norm = entry.name.replace('\\', "/");
        if norm.contains("..") || norm.starts_with('/') {
            continue;
        }
        let base = norm.rsplit('/').next().unwrap_or("");
        if base.eq_ignore_ascii_case("prefs.js") && prefs_js.is_none() {
            let bytes = extract_zip_entry(data, &entry)?;
            prefs_js = Some(String::from_utf8_lossy(&bytes).into_owned());
        } else if base.eq_ignore_ascii_case("logins.json") && logins_json.is_none() {
            let bytes = extract_zip_entry(data, &entry)?;
            logins_json = Some(String::from_utf8_lossy(&bytes).into_owned());
        } else if base.eq_ignore_ascii_case("key4.db") && key4_db_bytes.is_none() {
            key4_db_bytes = Some(extract_zip_entry(data, &entry)?);
        } else if include_mailboxes && !norm.ends_with('/') {
            if mailbox_files.len() >= MAX_ZIP_MAILBOX_ENTRIES {
                break;
            }
            let low = norm.to_ascii_lowercase();
            let in_mail = low.contains("/imapmail/")
                || low.starts_with("imapmail/")
                || low.contains("/mail/")
                || low.starts_with("mail/");
            let is_meta = low.ends_with(".msf")
                || low.ends_with(".dat")
                || low.ends_with(".json")
                || low.ends_with(".sqlite");
            if in_mail && !is_meta && entry.uncompressed_size > 0 && entry.uncompressed_size <= MAX_ZIP_ENTRY_BYTES {
                if cumulative_mailbox_bytes.saturating_add(entry.uncompressed_size as u64) > MAX_ZIP_TOTAL_BYTES {
                    break;
                }
                if let Ok(bytes) = extract_zip_entry(data, &entry) {
                    cumulative_mailbox_bytes = cumulative_mailbox_bytes.saturating_add(bytes.len() as u64);
                    if cumulative_mailbox_bytes > MAX_ZIP_TOTAL_BYTES {
                        break;
                    }
                    if bytes.starts_with(b"From ") || low.ends_with(".eml") || low.ends_with(".mbox") {
                        mailbox_files.push((norm, bytes));
                    }
                }
            }
        }
    }

    let prefs_js = prefs_js
        .ok_or_else(|| "Thunderbird export ZIP does not contain `prefs.js`".to_owned())?;
    Ok(ExtractedThunderbirdZip {
        prefs_js,
        logins_json,
        key4_db_bytes,
        mailbox_files,
    })
}

struct ZipEntryMeta {
    name: String,
    compression_method: u16,
    compressed_size: usize,
    uncompressed_size: usize,
    local_header_offset: usize,
}

fn parse_zip_central_directory(data: &[u8]) -> Result<Vec<ZipEntryMeta>, String> {
    if data.len() < 22 {
        return Err("ZIP file too small".to_owned());
    }
    let search_start = data.len().saturating_sub(65_557);
    let eocd_pos = (search_start..=data.len() - 22)
        .rev()
        .find(|&i| &data[i..i + 4] == b"PK\x05\x06")
        .ok_or_else(|| "ZIP End-of-Central-Directory signature not found".to_owned())?;
    let total_entries = u16::from_le_bytes([data[eocd_pos + 10], data[eocd_pos + 11]]) as usize;
    let cd_size = u32::from_le_bytes([
        data[eocd_pos + 12],
        data[eocd_pos + 13],
        data[eocd_pos + 14],
        data[eocd_pos + 15],
    ]) as usize;
    let cd_offset = u32::from_le_bytes([
        data[eocd_pos + 16],
        data[eocd_pos + 17],
        data[eocd_pos + 18],
        data[eocd_pos + 19],
    ]) as usize;
    if cd_offset.saturating_add(cd_size) > data.len() {
        return Err("ZIP central directory out of bounds".to_owned());
    }

    let mut out = Vec::with_capacity(total_entries.min(4096));
    let mut pos = cd_offset;
    let cd_end = cd_offset + cd_size;
    while pos + 46 <= cd_end {
        if &data[pos..pos + 4] != b"PK\x01\x02" {
            break;
        }
        let compression_method = u16::from_le_bytes([data[pos + 10], data[pos + 11]]);
        let compressed_size = u32::from_le_bytes([
            data[pos + 20],
            data[pos + 21],
            data[pos + 22],
            data[pos + 23],
        ]) as usize;
        let uncompressed_size = u32::from_le_bytes([
            data[pos + 24],
            data[pos + 25],
            data[pos + 26],
            data[pos + 27],
        ]) as usize;
        let name_len = u16::from_le_bytes([data[pos + 28], data[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([data[pos + 30], data[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([data[pos + 32], data[pos + 33]]) as usize;
        let local_header_offset = u32::from_le_bytes([
            data[pos + 42],
            data[pos + 43],
            data[pos + 44],
            data[pos + 45],
        ]) as usize;
        let name_start = pos + 46;
        let name_end = name_start + name_len;
        if name_end > cd_end {
            break;
        }
        let name = String::from_utf8_lossy(&data[name_start..name_end]).into_owned();
        out.push(ZipEntryMeta {
            name,
            compression_method,
            compressed_size,
            uncompressed_size,
            local_header_offset,
        });
        pos = name_end + extra_len + comment_len;
    }
    Ok(out)
}

fn extract_zip_entry(data: &[u8], entry: &ZipEntryMeta) -> Result<Vec<u8>, String> {
    if entry.uncompressed_size > MAX_ZIP_ENTRY_BYTES {
        return Err(format!(
            "ZIP entry `{}` exceeds {} byte limit",
            entry.name, MAX_ZIP_ENTRY_BYTES
        ));
    }
    let lh = entry.local_header_offset;
    if lh + 30 > data.len() || &data[lh..lh + 4] != b"PK\x03\x04" {
        return Err(format!("ZIP local header invalid for `{}`", entry.name));
    }
    let name_len = u16::from_le_bytes([data[lh + 26], data[lh + 27]]) as usize;
    let extra_len = u16::from_le_bytes([data[lh + 28], data[lh + 29]]) as usize;
    let payload_start = lh + 30 + name_len + extra_len;
    let payload_end = payload_start
        .checked_add(entry.compressed_size)
        .filter(|&e| e <= data.len())
        .ok_or_else(|| format!("ZIP payload out of bounds for `{}`", entry.name))?;
    let slice = &data[payload_start..payload_end];
    match entry.compression_method {
        0 => Ok(slice.to_vec()),
        8 => {
            let dec = DeflateDecoder::new(slice);
            let mut out = Vec::with_capacity(entry.uncompressed_size.min(1024 * 1024));
            dec.take((MAX_ZIP_ENTRY_BYTES + 1) as u64)
                .read_to_end(&mut out)
                .map_err(|e| format!("DEFLATE `{}` failed: {e}", entry.name))?;
            if out.len() > MAX_ZIP_ENTRY_BYTES {
                return Err(format!("DEFLATE `{}` exceeded size cap", entry.name));
            }
            Ok(out)
        }
        m => Err(format!(
            "Unsupported ZIP compression method {m} for `{}`",
            entry.name
        )),
    }
}

// ============================================================================
// Thunderbird prefs.js Parser & Account Assembly
// ============================================================================

#[derive(Debug, Clone)]
enum PrefVal {
    Str(String),
    Int(i64),
    Bool,
}

impl PrefVal {
    fn as_str(&self) -> Option<&str> {
        match self {
            PrefVal::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }
    fn as_i64(&self) -> Option<i64> {
        match self {
            PrefVal::Int(n) => Some(*n),
            _ => None,
        }
    }
}

fn parse_prefs_js(content: &str) -> HashMap<String, PrefVal> {
    let mut map = HashMap::new();
    for line in content.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("user_pref(") else {
            continue;
        };
        let Some(rest) = rest.strip_suffix(");") else {
            continue;
        };
        let Some((key, after_key)) = parse_js_quoted_string(rest.trim()) else {
            continue;
        };
        let Some(val_part) = after_key.trim().strip_prefix(',') else {
            continue;
        };
        let val_str = val_part.trim();
        if let Some((s, _)) = parse_js_quoted_string(val_str) {
            map.insert(key, PrefVal::Str(s));
        } else if val_str == "true" || val_str == "false" {
            map.insert(key, PrefVal::Bool);
        } else if let Ok(n) = val_str.parse::<i64>() {
            map.insert(key, PrefVal::Int(n));
        }
    }
    map
}

fn parse_js_quoted_string(s: &str) -> Option<(String, &str)> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || (bytes[0] != b'"' && bytes[0] != b'\'') {
        return None;
    }
    let quote = bytes[0];
    let mut out = String::new();
    let mut i = 1usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            let next_ch = s[i + 1..].chars().next()?;
            match next_ch {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                '\\' => out.push('\\'),
                '"' => out.push('"'),
                '\'' => out.push('\''),
                other => out.push(other),
            }
            i += 1 + next_ch.len_utf8();
            continue;
        }
        if b == quote {
            return Some((out, &s[i + 1..]));
        }
        // Preserve UTF-8 characters cleanly.
        let ch = s[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    None
}

fn infer_provider_id(email: &str, imap_host: &str) -> String {
    let e = email.to_ascii_lowercase();
    let h = imap_host.to_ascii_lowercase();
    if h.contains("gmail.com") || h.contains("googlemail.com") || e.ends_with("@gmail.com") {
        "gmail".to_owned()
    } else if h.contains("office365.com")
        || h.contains("outlook.com")
        || e.ends_with("@outlook.com")
        || e.ends_with("@hotmail.com")
    {
        "outlook".to_owned()
    } else if h.contains("fastmail.com") || e.ends_with("@fastmail.com") {
        "fastmail".to_owned()
    } else if h.contains("icloud.com") || h.contains("me.com") || e.ends_with("@icloud.com") {
        "icloud".to_owned()
    } else if h.contains("qq.com") || e.ends_with("@qq.com") {
        "qq".to_owned()
    } else if h.contains("163.com") || h.contains("126.com") || e.ends_with("@163.com") {
        "163".to_owned()
    } else {
        "generic".to_owned()
    }
}

/// Parses Thunderbird `prefs.js` and matches decrypted `logins.json` passwords into full account records.
pub fn parse_thunderbird_accounts(
    prefs_js: &str,
    logins: &[DecryptedThunderbirdLogin],
) -> Vec<ImportedThunderbirdAccount> {
    let prefs = parse_prefs_js(prefs_js);
    let get_s = |k: &str| prefs.get(k).and_then(PrefVal::as_str).map(str::to_owned);
    let get_i = |k: &str| prefs.get(k).and_then(PrefVal::as_i64);

    let default_smtp = get_s("mail.smtp.defaultserver").unwrap_or_default();
    let acct_list_raw = get_s("mail.accountmanager.accounts").unwrap_or_default();
    let mut accounts = Vec::new();

    for acct_key in acct_list_raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let Some(srv) = get_s(&format!("mail.account.{acct_key}.server")) else {
            continue;
        };
        let srv_type = get_s(&format!("mail.server.{srv}.type"))
            .unwrap_or_default()
            .to_ascii_lowercase();
        if srv_type != "imap" && srv_type != "pop3" {
            continue;
        }
        let is_pop3_only = srv_type == "pop3";
        let orig_imap_host = get_s(&format!("mail.server.{srv}.hostname")).unwrap_or_default();
        let imap_host = get_s(&format!("mail.server.{srv}.realhostname"))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| orig_imap_host.clone());
        if imap_host.is_empty() {
            continue;
        }
        let socket_type = get_i(&format!("mail.server.{srv}.socketType")).unwrap_or(3);
        let imap_tls = if socket_type == 2 {
            TlsMode::StartTls
        } else {
            TlsMode::ImplicitTls
        };
        let imap_port = get_i(&format!("mail.server.{srv}.port"))
            .and_then(|p| u16::try_from(p).ok())
            .filter(|&p| p > 0)
            .unwrap_or(if imap_tls == TlsMode::StartTls { 143 } else { 993 });
        let auth_num = get_i(&format!("mail.server.{srv}.authMethod")).unwrap_or(3);
        let auth_mode = if auth_num == 10 {
            AuthMode::OAuth2Pkce
        } else {
            AuthMode::AppPassword
        };
        let orig_username = get_s(&format!("mail.server.{srv}.userName")).unwrap_or_default();
        let username = get_s(&format!("mail.server.{srv}.realuserName"))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| orig_username.clone());
        let srv_name = get_s(&format!("mail.server.{srv}.name")).unwrap_or_default();
        let mail_dir_rel = get_s(&format!("mail.server.{srv}.directory-rel"))
            .and_then(|r| sanitize_profile_relative_path(&r));

        let first_id = get_s(&format!("mail.account.{acct_key}.identities"))
            .and_then(|ids| ids.split(',').next().map(|s| s.trim().to_owned()))
            .unwrap_or_default();
        let email = if !first_id.is_empty() {
            get_s(&format!("mail.identity.{first_id}.useremail")).unwrap_or_default()
        } else {
            String::new()
        };
        let email = if email.is_empty() {
            username.clone()
        } else {
            email
        };
        let full_name = if !first_id.is_empty() {
            get_s(&format!("mail.identity.{first_id}.fullName")).unwrap_or_default()
        } else {
            String::new()
        };
        let smtp_key = if !first_id.is_empty() {
            get_s(&format!("mail.identity.{first_id}.smtpServer"))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| default_smtp.clone())
        } else {
            default_smtp.clone()
        };

        let smtp_host = if !smtp_key.is_empty() {
            get_s(&format!("mail.smtpserver.{smtp_key}.hostname")).unwrap_or_default()
        } else {
            String::new()
        };
        let smtp_try_ssl = if !smtp_key.is_empty() {
            get_i(&format!("mail.smtpserver.{smtp_key}.try_ssl")).unwrap_or(3)
        } else {
            3
        };
        let smtp_tls = if smtp_try_ssl == 2 {
            TlsMode::StartTls
        } else {
            TlsMode::ImplicitTls
        };
        let smtp_port = if !smtp_key.is_empty() {
            get_i(&format!("mail.smtpserver.{smtp_key}.port"))
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p > 0)
                .unwrap_or(if smtp_tls == TlsMode::StartTls { 587 } else { 465 })
        } else {
            465
        };

        let effective_user = if username.is_empty() {
            email.clone()
        } else {
            username.clone()
        };
        let smtp_username = if !smtp_key.is_empty() {
            get_s(&format!("mail.smtpserver.{smtp_key}.username")).unwrap_or_default()
        } else {
            String::new()
        };
        let password = find_matching_login_password(
            logins,
            &[imap_host.as_str(), orig_imap_host.as_str()],
            &smtp_host,
            &[
                effective_user.as_str(),
                orig_username.as_str(),
                email.as_str(),
                smtp_username.as_str(),
            ],
        );
        let label = if !srv_name.is_empty() {
            srv_name
        } else if !full_name.is_empty() {
            format!("{full_name} ({email})")
        } else {
            email.clone()
        };
        let provider_id = infer_provider_id(&email, &imap_host);

        accounts.push(ImportedThunderbirdAccount {
            label,
            email,
            provider_id,
            imap_host: imap_host.clone(),
            imap_port,
            imap_tls,
            smtp_host: if smtp_host.is_empty() {
                imap_host
            } else {
                smtp_host
            },
            smtp_port,
            smtp_tls,
            auth_mode,
            username: effective_user,
            password,
            mail_dir_rel,
            is_pop3_only,
        });
    }
    accounts
}

fn find_matching_login_password(
    logins: &[DecryptedThunderbirdLogin],
    imap_hosts: &[&str],
    smtp_host: &str,
    user_candidates: &[&str],
) -> Option<String> {
    let imap_lows: Vec<String> = imap_hosts
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect();
    let smtp_low = smtp_host.trim().to_ascii_lowercase();
    let mut user_lows: Vec<String> = Vec::new();
    for u in user_candidates {
        let low = u.trim().to_ascii_lowercase();
        if !low.is_empty() && !user_lows.contains(&low) {
            user_lows.push(low.clone());
            if let Some((local, _)) = low.split_once('@') {
                if !local.is_empty() && !user_lows.contains(&local.to_owned()) {
                    user_lows.push(local.to_owned());
                }
            }
        }
    }

    let extract_host = |h: &str| -> String {
        let hl = h.trim().to_ascii_lowercase();
        let after_scheme = hl.split("://").nth(1).unwrap_or(&hl);
        let authority = after_scheme.split('/').next().unwrap_or(after_scheme);
        let without_user = authority.rsplit('@').next().unwrap_or(authority);
        without_user
            .trim_start_matches('[')
            .split(':')
            .next()
            .unwrap_or("")
            .trim_end_matches(']')
            .to_owned()
    };
    let user_matches = |lu: &str| -> bool {
        let l = lu.trim().to_ascii_lowercase();
        if user_lows.iter().any(|u| u == &l) {
            return true;
        }
        if let Some((local, _)) = l.split_once('@') {
            if user_lows.iter().any(|u| u == local) {
                return true;
            }
        }
        false
    };

    // 1) Exact IMAP/mailbox host + username/email/local-part match
    for l in logins {
        if l.hostname.to_ascii_lowercase().starts_with("oauth://") {
            continue;
        }
        let h = extract_host(&l.hostname);
        if imap_lows.iter().any(|target| target == &h) && user_matches(&l.username) {
            return Some(l.password.clone());
        }
    }
    // 2) Fallback SMTP host + username/email/local-part match
    if !smtp_low.is_empty() {
        for l in logins {
            if l.hostname.to_ascii_lowercase().starts_with("oauth://") {
                continue;
            }
            let h = extract_host(&l.hostname);
            if h == smtp_low && user_matches(&l.username) {
                return Some(l.password.clone());
            }
        }
    }
    // 3) Fallback: if exactly one non-oauth login matches an IMAP host, use it
    let host_only: Vec<&DecryptedThunderbirdLogin> = logins
        .iter()
        .filter(|l| {
            !l.hostname.to_ascii_lowercase().starts_with("oauth://")
                && imap_lows.iter().any(|t| t == &extract_host(&l.hostname))
        })
        .collect();
    if host_only.len() == 1 {
        return Some(host_only[0].password.clone());
    }
    None
}

// ============================================================================
// Mozilla NSS key4.db + logins.json Decryption (Pure Rust, Zero Unsafe)
// ============================================================================

/// Decrypts all saved credentials in Thunderbird `logins.json` using `key4.db` raw rows
/// and optional `primary_password` (pass `""` when no Thunderbird primary password is set).
pub fn decrypt_thunderbird_logins(
    key4: &ThunderbirdKey4Raw,
    logins_json: &str,
    primary_password: &str,
) -> Result<Vec<DecryptedThunderbirdLogin>, String> {
    // 1) Verify password-check item2 against primary_password
    let check_plain = decrypt_nss_pbe(
        &key4.password_check_item2,
        &key4.global_salt,
        primary_password.as_bytes(),
    )
    .map_err(|e| format!("Thunderbird key4.db password verification failed ({e})"))?;
    if check_plain != b"password-check" {
        return Err(
            "Thunderbird primary password is incorrect (key4.db password-check mismatch)".to_owned(),
        );
    }

    // 2) Decrypt ALL valid NSS master keys (24-byte 3DES and/or 32-byte AES-256) from nssPrivate.a11
    let mut decrypted_keys: Vec<(Vec<u8>, Zeroizing<Vec<u8>>)> = Vec::new();
    for (a11, a102) in key4.private_key_rows.iter().take(MAX_NSS_PRIVATE_ROWS) {
        if let Ok(k) = decrypt_nss_pbe(a11, &key4.global_salt, primary_password.as_bytes()) {
            if k.len() == 24 || k.len() == 32 {
                decrypted_keys.push((a102.clone(), Zeroizing::new(k)));
            }
        }
    }
    if decrypted_keys.is_empty() {
        return Err(
            "Failed to decrypt any 24-byte (3DES) or 32-byte (AES-256) NSS master key from key4.db"
                .to_owned(),
        );
    }

    // 3) Parse logins.json and decrypt each entry's username & password using its matching keyId
    let root: serde_json::Value =
        serde_json::from_str(logins_json).map_err(|e| format!("parse logins.json failed: {e}"))?;
    let Some(arr) = root.get("logins").and_then(|v| v.as_array()) else {
        return Ok(Vec::new());
    };

    let mut out = Vec::new();
    let mut first_sdr_err: Option<String> = None;
    for entry in arr {
        let Some(hostname) = entry.get("hostname").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(enc_user_b64) = entry.get("encryptedUsername").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(enc_pass_b64) = entry.get("encryptedPassword").and_then(|v| v.as_str()) else {
            continue;
        };
        let user_bytes = match decrypt_sdr_b64(enc_user_b64, &decrypted_keys) {
            Ok(b) => Zeroizing::new(b),
            Err(e) => {
                if first_sdr_err.is_none() {
                    first_sdr_err = Some(format!("username SDR ({hostname}): {e}"));
                }
                continue;
            }
        };
        let pass_bytes = match decrypt_sdr_b64(enc_pass_b64, &decrypted_keys) {
            Ok(b) => Zeroizing::new(b),
            Err(e) => {
                if first_sdr_err.is_none() {
                    first_sdr_err = Some(format!("password SDR ({hostname}): {e}"));
                }
                continue;
            }
        };
        let username = String::from_utf8_lossy(&user_bytes).into_owned();
        let password = String::from_utf8_lossy(&pass_bytes).into_owned();
        out.push(DecryptedThunderbirdLogin {
            hostname: hostname.to_owned(),
            username,
            password,
        });
    }
    if out.is_empty() && !arr.is_empty() {
        if let Some(err) = first_sdr_err {
            return Err(format!(
                "logins.json had {} entries but 0 decrypted ({err})",
                arr.len()
            ));
        }
    }
    Ok(out)
}

fn decrypt_sdr_b64(b64: &str, keys: &[(Vec<u8>, Zeroizing<Vec<u8>>)]) -> Result<Vec<u8>, String> {
    let der = B64_STD
        .decode(b64.trim())
        .map_err(|e| format!("SDR base64 decode: {e}"))?;
    // SEQUENCE { keyId OCTET STRING, alg SEQUENCE { OID, iv OCTET STRING }, ciphertext OCTET STRING }
    let (seq_tag, seq_body, _) = der_read_tlv(&der)?;
    if seq_tag != 0x30 {
        return Err("SDR outer tag not SEQUENCE".to_owned());
    }
    let (_, key_id_bytes, rest1) = der_read_tlv(seq_body)?; // keyId
    let (alg_tag, alg_body, rest2) = der_read_tlv(rest1)?;
    if alg_tag != 0x30 {
        return Err("SDR alg tag not SEQUENCE".to_owned());
    }
    let (oid_tag, oid_bytes, alg_rest) = der_read_tlv(alg_body)?;
    if oid_tag != 0x06 {
        return Err("SDR alg missing OID".to_owned());
    }
    let (iv_tag, iv_bytes, _) = der_read_tlv(alg_rest)?;
    if iv_tag != 0x04 {
        return Err("SDR alg missing IV".to_owned());
    }
    let (ct_tag, ct_bytes, _) = der_read_tlv(rest2)?;
    if ct_tag != 0x04 {
        return Err("SDR missing ciphertext OCTET STRING".to_owned());
    }
    let oid = der_decode_oid(oid_bytes);
    let pick_key = |want_len: usize| -> Option<&[u8]> {
        keys.iter()
            .find(|(id, k)| id.as_slice() == key_id_bytes && k.len() == want_len)
            .or_else(|| keys.iter().find(|(_, k)| k.len() == want_len))
            .map(|(_, k)| k.as_slice())
    };
    if oid == "1.2.840.113549.3.7" {
        // des-ede3-cbc (24-byte key, 8-byte IV)
        let Some(key_slice) = pick_key(24) else {
            return Err("SDR 3DES requires 24-byte key (not found in key4.db)".to_owned());
        };
        if iv_bytes.len() != 8 {
            return Err(format!("SDR 3DES invalid IV({}) length", iv_bytes.len()));
        }
        let mut k24 = [0u8; 24];
        k24.copy_from_slice(key_slice);
        let mut iv8 = [0u8; 8];
        iv8.copy_from_slice(iv_bytes);
        des3_cbc_decrypt_pkcs7(&k24, &iv8, ct_bytes)
    } else if oid == "2.16.840.1.101.3.4.1.42" {
        // aes256-cbc (32-byte key, 16-byte IV)
        let Some(key_slice) = pick_key(32) else {
            return Err("SDR AES256 requires 32-byte key (not found in key4.db)".to_owned());
        };
        if iv_bytes.len() != 16 {
            return Err(format!("SDR AES256 invalid IV({}) length", iv_bytes.len()));
        }
        let mut k32 = [0u8; 32];
        k32.copy_from_slice(key_slice);
        let mut iv16 = [0u8; 16];
        iv16.copy_from_slice(iv_bytes);
        aes256_cbc_decrypt_pkcs7(&k32, &iv16, ct_bytes)
    } else {
        Err(format!("Unsupported SDR cipher OID `{oid}`"))
    }
}

fn decrypt_nss_pbe(
    der: &[u8],
    global_salt: &[u8],
    primary_password: &[u8],
) -> Result<Vec<u8>, String> {
    // SEQUENCE { algId SEQUENCE { OID, params ... }, ciphertext OCTET STRING }
    let (outer_tag, outer_body, _) = der_read_tlv(der)?;
    if outer_tag != 0x30 {
        return Err("NSS blob outer tag not SEQUENCE".to_owned());
    }
    let (alg_tag, alg_body, rest_ct) = der_read_tlv(outer_body)?;
    if alg_tag != 0x30 {
        return Err("NSS blob algId not SEQUENCE".to_owned());
    }
    let (oid_tag, oid_bytes, params_raw) = der_read_tlv(alg_body)?;
    if oid_tag != 0x06 {
        return Err("NSS blob algId missing OID".to_owned());
    }
    let (ct_tag, ciphertext, _) = der_read_tlv(rest_ct)?;
    if ct_tag != 0x04 {
        return Err("NSS blob missing ciphertext".to_owned());
    }
    let oid = der_decode_oid(oid_bytes);

    // Pre-hash hp = SHA1(global_salt || primary_password)
    let mut hp_ctx = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
    hp_ctx.update(global_salt);
    hp_ctx.update(primary_password);
    let hp = hp_ctx.finish();

    if oid == "1.2.840.113549.1.5.13" {
        // PBES2: SEQUENCE { kdf SEQUENCE { OID, params SEQUENCE { salt, iters, keylen?, prf? } }, enc SEQUENCE { OID, iv } }
        let (p_tag, p_body, _) = der_read_tlv(params_raw)?;
        if p_tag != 0x30 {
            return Err("PBES2 params not SEQUENCE".to_owned());
        }
        let (kdf_tag, kdf_body, enc_rest) = der_read_tlv(p_body)?;
        if kdf_tag != 0x30 {
            return Err("PBES2 KDF not SEQUENCE".to_owned());
        }
        let (_, _, kdf_params_raw) = der_read_tlv(kdf_body)?; // skip PBKDF2 OID
        let (kp_tag, kp_body, _) = der_read_tlv(kdf_params_raw)?;
        if kp_tag != 0x30 {
            return Err("PBKDF2 params not SEQUENCE".to_owned());
        }
        let (salt_tag, entry_salt, kp_rest1) = der_read_tlv(kp_body)?;
        if salt_tag != 0x04 {
            return Err("PBKDF2 missing salt".to_owned());
        }
        let (iter_tag, iter_bytes, kp_rest2) = der_read_tlv(kp_rest1)?;
        if iter_tag != 0x02 {
            return Err("PBKDF2 missing iterationCount".to_owned());
        }
        let iterations = der_decode_u32(iter_bytes)?;
        if iterations > MAX_PBKDF2_ITERATIONS {
            return Err(format!(
                "PBKDF2 iterationCount {iterations} exceeds {MAX_PBKDF2_ITERATIONS} safety cap"
            ));
        }

        // Optional keyLength (INTEGER 0x02) and optional prf (SEQUENCE 0x30)
        let mut use_sha1_prf = false;
        let mut rem = kp_rest2;
        if !rem.is_empty() {
            if let Ok((t, _, next)) = der_read_tlv(rem) {
                if t == 0x02 {
                    rem = next;
                }
            }
        }
        if !rem.is_empty() {
            if let Ok((0x30, prf_body, _)) = der_read_tlv(rem) {
                if let Ok((0x06, prf_oid_bytes, _)) = der_read_tlv(prf_body) {
                    let prf_oid = der_decode_oid(prf_oid_bytes);
                    if prf_oid == "1.2.840.113549.2.7" {
                        use_sha1_prf = true;
                    }
                }
            }
        }

        let (enc_tag, enc_body, _) = der_read_tlv(enc_rest)?;
        if enc_tag != 0x30 {
            return Err("PBES2 encScheme not SEQUENCE".to_owned());
        }
        let (_, _, enc_iv_raw) = der_read_tlv(enc_body)?; // skip AES-256-CBC OID
        let (iv_tag, iv_bytes, _) = der_read_tlv(enc_iv_raw)?;
        if iv_tag != 0x04 {
            return Err("PBES2 missing IV OCTET STRING".to_owned());
        }
        // Mozilla NSS stores either 16-byte IV or 14-byte IV prefixed with 0x04 0x0e!
        let mut iv16 = [0u8; 16];
        if iv_bytes.len() == 16 {
            iv16.copy_from_slice(iv_bytes);
        } else if iv_bytes.len() == 14 {
            iv16[0] = 0x04;
            iv16[1] = 0x0e;
            iv16[2..16].copy_from_slice(iv_bytes);
        } else {
            return Err(format!("PBES2 unexpected AES IV length: {}", iv_bytes.len()));
        }

        let nz_iters = NonZeroU32::new(iterations).ok_or("PBKDF2 iterations == 0")?;
        let mut key32 = Zeroizing::new([0u8; 32]);
        let prf_alg = if use_sha1_prf {
            pbkdf2::PBKDF2_HMAC_SHA1
        } else {
            pbkdf2::PBKDF2_HMAC_SHA256
        };
        pbkdf2::derive(prf_alg, nz_iters, entry_salt, hp.as_ref(), &mut *key32);
        aes256_cbc_decrypt_pkcs7(&key32, &iv16, ciphertext)
    } else if oid == "1.2.840.113549.1.12.5.1.3" {
        // Legacy NSS pbeWithSha1AndTripleDES-CBC
        let (p_tag, p_body, _) = der_read_tlv(params_raw)?;
        if p_tag != 0x30 {
            return Err("Legacy PBE params not SEQUENCE".to_owned());
        }
        let (salt_tag, entry_salt, _) = der_read_tlv(p_body)?;
        if salt_tag != 0x04 {
            return Err("Legacy PBE missing entrySalt".to_owned());
        }
        let mut pes = [0u8; 20];
        let copy_n = entry_salt.len().min(20);
        pes[..copy_n].copy_from_slice(&entry_salt[..copy_n]);

        let mut chp_ctx = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
        chp_ctx.update(hp.as_ref());
        chp_ctx.update(entry_salt);
        let chp = chp_ctx.finish();

        let hmac_key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, chp.as_ref());
        let mut msg1 = Vec::with_capacity(20 + entry_salt.len());
        msg1.extend_from_slice(&pes);
        msg1.extend_from_slice(entry_salt);
        let k1 = hmac::sign(&hmac_key, &msg1);
        let tk = hmac::sign(&hmac_key, &pes);
        let mut msg2 = Vec::with_capacity(20 + entry_salt.len());
        msg2.extend_from_slice(tk.as_ref());
        msg2.extend_from_slice(entry_salt);
        let k2 = hmac::sign(&hmac_key, &msg2);

        let mut k = [0u8; 40];
        k[..20].copy_from_slice(k1.as_ref());
        k[20..40].copy_from_slice(k2.as_ref());
        let mut k24 = [0u8; 24];
        k24.copy_from_slice(&k[..24]);
        let mut iv8 = [0u8; 8];
        iv8.copy_from_slice(&k[32..40]);
        des3_cbc_decrypt_pkcs7(&k24, &iv8, ciphertext)
    } else {
        Err(format!("Unsupported NSS PBE OID `{oid}`"))
    }
}

// ============================================================================
// Minimal ASN.1 DER Reader
// ============================================================================

fn der_read_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), String> {
    if input.len() < 2 {
        return Err("DER truncated TLV".to_owned());
    }
    let tag = input[0];
    let len_b = input[1];
    let (len, hdr_len) = if (len_b & 0x80) == 0 {
        (len_b as usize, 2usize)
    } else {
        let count = (len_b & 0x7F) as usize;
        if count == 0 || count > 4 || 2 + count > input.len() {
            return Err("DER invalid length encoding".to_owned());
        }
        let mut l = 0usize;
        for &b in &input[2..2 + count] {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + count)
    };
    let end = hdr_len
        .checked_add(len)
        .filter(|&e| e <= input.len())
        .ok_or("DER TLV length out of bounds")?;
    Ok((tag, &input[hdr_len..end], &input[end..]))
}

fn der_decode_u32(bytes: &[u8]) -> Result<u32, String> {
    if bytes.is_empty() || bytes.len() > 5 {
        return Err("DER integer out of u32 range".to_owned());
    }
    let mut val = 0u64;
    for &b in bytes {
        val = (val << 8) | (b as u64);
    }
    u32::try_from(val).map_err(|_| "DER integer overflow".to_owned())
}

fn der_decode_oid(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let mut parts = vec![(bytes[0] / 40) as u32, (bytes[0] % 40) as u32];
    let mut val = 0u32;
    for &b in &bytes[1..] {
        val = (val << 7) | ((b & 0x7F) as u32);
        if (b & 0x80) == 0 {
            parts.push(val);
            val = 0;
        }
    }
    parts
        .into_iter()
        .map(|n| n.to_string())
        .collect::<Vec<_>>()
        .join(".")
}

fn unpad_pkcs7(mut data: Vec<u8>, block_size: usize) -> Result<Vec<u8>, String> {
    if data.is_empty() || !data.len().is_multiple_of(block_size) {
        return Err("PKCS#7 invalid padded length".to_owned());
    }
    let pad = *data.last().unwrap() as usize;
    if pad == 0 || pad > block_size || pad > data.len() {
        return Err("PKCS#7 invalid padding byte".to_owned());
    }
    if !data[data.len() - pad..].iter().all(|&b| b as usize == pad) {
        return Err("PKCS#7 padding verification failed".to_owned());
    }
    data.truncate(data.len() - pad);
    Ok(data)
}

// ============================================================================
// Pure-Rust AES-256-CBC Decryption (FIPS 197)
// ============================================================================

const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const AES_INV_SBOX: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

fn aes256_expand_key(key: &[u8; 32]) -> [u8; 240] {
    let mut rk = [0u8; 240];
    rk[..32].copy_from_slice(key);
    let rcon: [u8; 8] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80];
    let mut i = 8usize;
    while i < 60 {
        let mut t = [
            rk[(i - 1) * 4],
            rk[(i - 1) * 4 + 1],
            rk[(i - 1) * 4 + 2],
            rk[(i - 1) * 4 + 3],
        ];
        if i.is_multiple_of(8) {
            t = [
                AES_SBOX[t[1] as usize] ^ rcon[i / 8 - 1],
                AES_SBOX[t[2] as usize],
                AES_SBOX[t[3] as usize],
                AES_SBOX[t[0] as usize],
            ];
        } else if i % 8 == 4 {
            t = [
                AES_SBOX[t[0] as usize],
                AES_SBOX[t[1] as usize],
                AES_SBOX[t[2] as usize],
                AES_SBOX[t[3] as usize],
            ];
        }
        for j in 0..4 {
            rk[i * 4 + j] = rk[(i - 8) * 4 + j] ^ t[j];
        }
        i += 1;
    }
    rk
}

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let hi = (a & 0x80) != 0;
        a <<= 1;
        if hi {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

fn aes256_decrypt_block(rk: &[u8; 240], block: &[u8; 16]) -> [u8; 16] {
    let mut s = *block;
    for i in 0..16 {
        s[i] ^= rk[14 * 16 + i];
    }
    for round in (1..14).rev() {
        // InvShiftRows
        let t = s;
        s[1] = t[13];
        s[5] = t[1];
        s[9] = t[5];
        s[13] = t[9];
        s[2] = t[10];
        s[6] = t[14];
        s[10] = t[2];
        s[14] = t[6];
        s[3] = t[7];
        s[7] = t[11];
        s[11] = t[15];
        s[15] = t[3];
        // InvSubBytes + AddRoundKey
        for i in 0..16 {
            s[i] = AES_INV_SBOX[s[i] as usize] ^ rk[round * 16 + i];
        }
        // InvMixColumns
        for col in 0..4 {
            let c = col * 4;
            let (a0, a1, a2, a3) = (s[c], s[c + 1], s[c + 2], s[c + 3]);
            s[c] = gf_mul(a0, 14) ^ gf_mul(a1, 11) ^ gf_mul(a2, 13) ^ gf_mul(a3, 9);
            s[c + 1] = gf_mul(a0, 9) ^ gf_mul(a1, 14) ^ gf_mul(a2, 11) ^ gf_mul(a3, 13);
            s[c + 2] = gf_mul(a0, 13) ^ gf_mul(a1, 9) ^ gf_mul(a2, 14) ^ gf_mul(a3, 11);
            s[c + 3] = gf_mul(a0, 11) ^ gf_mul(a1, 13) ^ gf_mul(a2, 9) ^ gf_mul(a3, 14);
        }
    }
    // Final round (InvShiftRows + InvSubBytes + AddRoundKey 0)
    let t = s;
    s[1] = t[13];
    s[5] = t[1];
    s[9] = t[5];
    s[13] = t[9];
    s[2] = t[10];
    s[6] = t[14];
    s[10] = t[2];
    s[14] = t[6];
    s[3] = t[7];
    s[7] = t[11];
    s[11] = t[15];
    s[15] = t[3];
    for i in 0..16 {
        s[i] = AES_INV_SBOX[s[i] as usize] ^ rk[i];
    }
    s
}

fn aes256_cbc_decrypt_pkcs7(
    key: &[u8; 32],
    iv: &[u8; 16],
    ciphertext: &[u8],
) -> Result<Vec<u8>, String> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err("AES-CBC ciphertext not multiple of 16 bytes".to_owned());
    }
    let rk = aes256_expand_key(key);
    let mut out = Vec::with_capacity(ciphertext.len());
    let mut prev = *iv;
    for chunk in ciphertext.chunks_exact(16) {
        let mut blk = [0u8; 16];
        blk.copy_from_slice(chunk);
        let mut dec = aes256_decrypt_block(&rk, &blk);
        for i in 0..16 {
            dec[i] ^= prev[i];
        }
        out.extend_from_slice(&dec);
        prev = blk;
    }
    unpad_pkcs7(out, 16)
}

// ============================================================================
// Pure-Rust 3DES-EDE-CBC Decryption (FIPS 46-3)
// ============================================================================

const DES_IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];
const DES_FP: [u8; 64] = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
];
const DES_E: [u8; 48] = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18,
    19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
];
const DES_P: [u8; 32] = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19,
    13, 30, 6, 22, 11, 4, 25,
];
const DES_PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3,
    60, 52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37,
    29, 21, 13, 5, 28, 20, 12, 4,
];
const DES_PC2: [u8; 48] = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41,
    52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];
const DES_SHIFTS: [u32; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];
const DES_SBOX: [[u8; 64]; 8] = [
    [
        14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6,
        12, 11, 9, 5, 3, 8, 4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4,
        9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
    ],
    [
        15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1,
        10, 6, 9, 11, 5, 0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15,
        4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
    ],
    [
        10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5,
        14, 12, 11, 15, 1, 13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6,
        9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12,
    ],
    [
        7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2,
        12, 1, 10, 14, 9, 10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1,
        13, 8, 9, 4, 5, 11, 12, 7, 2, 14,
    ],
    [
        2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15,
        10, 3, 9, 8, 6, 4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14,
        2, 13, 6, 15, 0, 9, 10, 4, 5, 3,
    ],
    [
        12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13,
        14, 0, 11, 3, 8, 9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5,
        15, 10, 11, 14, 1, 7, 6, 0, 8, 13,
    ],
    [
        4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5,
        12, 2, 15, 8, 6, 1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4,
        10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
    ],
    [
        13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6,
        11, 0, 14, 9, 2, 7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10,
        8, 13, 15, 12, 9, 0, 3, 5, 6, 11,
    ],
];

fn des_permute(val: u64, in_bits: usize, table: &[u8]) -> u64 {
    let mut out = 0u64;
    for &pos in table {
        let bit = (val >> (in_bits - pos as usize)) & 1;
        out = (out << 1) | bit;
    }
    out
}

fn des_subkeys(key8: &[u8]) -> [u64; 16] {
    let mut k = 0u64;
    for &b in &key8[..8] {
        k = (k << 8) | (b as u64);
    }
    let k56 = des_permute(k, 64, &DES_PC1);
    let mut c = (k56 >> 28) & 0x0FFF_FFFF;
    let mut d = k56 & 0x0FFF_FFFF;
    let mut sk = [0u64; 16];
    for i in 0..16 {
        let s = DES_SHIFTS[i];
        c = ((c << s) | (c >> (28 - s))) & 0x0FFF_FFFF;
        d = ((d << s) | (d >> (28 - s))) & 0x0FFF_FFFF;
        sk[i] = des_permute((c << 28) | d, 56, &DES_PC2);
    }
    sk
}

fn des_crypt_u64(block: u64, subkeys: &[u64; 16], decrypt: bool) -> u64 {
    let ip = des_permute(block, 64, &DES_IP);
    let mut l = (ip >> 32) as u32;
    let mut r = ip as u32;
    for round in 0..16 {
        let k = if decrypt {
            subkeys[15 - round]
        } else {
            subkeys[round]
        };
        let exp = des_permute(r as u64, 32, &DES_E) ^ k;
        let mut s_out = 0u32;
        for (box_i, sbox) in DES_SBOX.iter().enumerate() {
            let chunk = ((exp >> (42 - box_i * 6)) & 0x3F) as usize;
            let row = ((chunk & 0x20) >> 4) | (chunk & 1);
            let col = (chunk >> 1) & 0x0F;
            s_out = (s_out << 4) | (sbox[row * 16 + col] as u32);
        }
        let f = des_permute(s_out as u64, 32, &DES_P) as u32;
        let next_r = l ^ f;
        l = r;
        r = next_r;
    }
    let pre = ((r as u64) << 32) | (l as u64);
    des_permute(pre, 64, &DES_FP)
}

fn des3_cbc_decrypt_pkcs7(
    key24: &[u8; 24],
    iv8: &[u8; 8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, String> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(8) {
        return Err("3DES-CBC ciphertext not multiple of 8 bytes".to_owned());
    }
    let sk1 = des_subkeys(&key24[0..8]);
    let sk2 = des_subkeys(&key24[8..16]);
    let sk3 = des_subkeys(&key24[16..24]);
    let mut out = Vec::with_capacity(ciphertext.len());
    let mut prev = u64::from_be_bytes(*iv8);
    for chunk in ciphertext.chunks_exact(8) {
        let mut b = [0u8; 8];
        b.copy_from_slice(chunk);
        let c = u64::from_be_bytes(b);
        // 3DES EDE decryption = D(K3) -> E(K2) -> D(K1)
        let p1 = des_crypt_u64(c, &sk3, true);
        let p2 = des_crypt_u64(p1, &sk2, false);
        let p3 = des_crypt_u64(p2, &sk1, true);
        out.extend_from_slice(&(p3 ^ prev).to_be_bytes());
        prev = c;
    }
    unpad_pkcs7(out, 8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes256_block_decrypt_matches_fips197_test_vector() {
        // FIPS 197 Appendix C.3 (AES-256)
        let key: [u8; 32] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let ct: [u8; 16] = [
            0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
            0x60, 0x89,
        ];
        let expected_pt: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let rk = aes256_expand_key(&key);
        assert_eq!(aes256_decrypt_block(&rk, &ct), expected_pt);
    }

    #[test]
    fn des_single_block_matches_nist_fips46_vector() {
        // Classic FIPS 46-3 / Menezes Handbook DES vector:
        // K = 0x133457799BBCDFF1, PT = 0x0123456789ABCDEF => CT = 0x85E813540F0AB405
        let key: [u8; 8] = [0x13, 0x34, 0x57, 0x79, 0x9B, 0xBC, 0xDF, 0xF1];
        let pt: u64 = 0x0123_4567_89AB_CDEF;
        let expected_ct: u64 = 0x85E8_1354_0F0A_B405;
        let sk = des_subkeys(&key);
        let ct = des_crypt_u64(pt, &sk, false);
        assert_eq!(ct, expected_ct, "DES encrypt mismatch");
        assert_eq!(des_crypt_u64(ct, &sk, true), pt, "DES decrypt mismatch");
    }

    #[test]
    fn des3_ede_roundtrip_verifies_3key_decryption() {
        let key24 = *b"0123456789abcdefABCDEFGH";
        let sk1 = des_subkeys(&key24[0..8]);
        let sk2 = des_subkeys(&key24[8..16]);
        let sk3 = des_subkeys(&key24[16..24]);
        let iv8 = *b"12345678";
        let pt = b"secret!\x01"; // PKCS#7 padded 8 bytes
        let p_u64 = u64::from_be_bytes(*pt) ^ u64::from_be_bytes(iv8);
        let c = des_crypt_u64(
            des_crypt_u64(des_crypt_u64(p_u64, &sk1, false), &sk2, true),
            &sk3,
            false,
        );
        let dec = des3_cbc_decrypt_pkcs7(&key24, &iv8, &c.to_be_bytes()).unwrap();
        assert_eq!(dec, b"secret!");
    }

    #[test]
    fn parses_thunderbird_prefs_js_and_matches_decrypted_logins() {
        let prefs = r#"
user_pref("mail.account.account1.identities", "id1");
user_pref("mail.account.account1.server", "server1");
user_pref("mail.account.account2.identities", "id2");
user_pref("mail.account.account2.server", "server2");
user_pref("mail.accountmanager.accounts", "account1,account2");
user_pref("mail.identity.id1.fullName", "Alice Domain");
user_pref("mail.identity.id1.smtpServer", "smtp1");
user_pref("mail.identity.id1.useremail", "alice@custom.example");
user_pref("mail.identity.id2.smtpServer", "smtp2");
user_pref("mail.identity.id2.useremail", "alice@gmail.com");
user_pref("mail.server.server1.hostname", "mail.custom.example");
user_pref("mail.server.server1.port", 993);
user_pref("mail.server.server1.socketType", 3);
user_pref("mail.server.server1.authMethod", 3);
user_pref("mail.server.server1.type", "imap");
user_pref("mail.server.server1.userName", "alice@custom.example");
user_pref("mail.server.server1.name", "Work Mail");
user_pref("mail.server.server2.hostname", "imap.gmail.com");
user_pref("mail.server.server2.port", 993);
user_pref("mail.server.server2.socketType", 3);
user_pref("mail.server.server2.authMethod", 10);
user_pref("mail.server.server2.type", "imap");
user_pref("mail.server.server2.userName", "alice@gmail.com");
user_pref("mail.smtpserver.smtp1.hostname", "mail.custom.example");
user_pref("mail.smtpserver.smtp1.port", 465);
user_pref("mail.smtpserver.smtp1.try_ssl", 3);
user_pref("mail.smtpserver.smtp2.hostname", "smtp.gmail.com");
user_pref("mail.smtpserver.smtp2.port", 587);
user_pref("mail.smtpserver.smtp2.try_ssl", 2);
"#;
        let logins = vec![DecryptedThunderbirdLogin {
            hostname: "imap://mail.custom.example".to_owned(),
            username: "alice@custom.example".to_owned(),
            password: "my-super-password".to_owned(),
        }];
        let accts = parse_thunderbird_accounts(prefs, &logins);
        assert_eq!(accts.len(), 2);
        assert_eq!(accts[0].email, "alice@custom.example");
        assert_eq!(accts[0].auth_mode, AuthMode::AppPassword);
        assert_eq!(accts[0].password.as_deref(), Some("my-super-password"));
        assert_eq!(accts[0].smtp_port, 465);
        assert_eq!(accts[1].provider_id, "gmail");
        assert_eq!(accts[1].auth_mode, AuthMode::OAuth2Pkce);
        assert_eq!(accts[1].smtp_tls, TlsMode::StartTls);
    }

    #[test]
    fn parse_js_quoted_string_handles_escaped_multibyte_utf8_without_panic() {
        let (parsed, rest) = parse_js_quoted_string("\"a\\\u{00E9}b\";").unwrap();
        assert_eq!(parsed, "a\u{00E9}b");
        assert_eq!(rest, ";");

        let (emoji, rest2) = parse_js_quoted_string("\"x\\😀y\"").unwrap();
        assert_eq!(emoji, "x😀y");
        assert_eq!(rest2, "");
    }

    #[test]
    fn sanitize_profile_relative_path_blocks_traversal_and_absolute_paths() {
        assert_eq!(sanitize_profile_relative_path("[ProfD]/../../../../etc"), None);
        assert_eq!(sanitize_profile_relative_path("ImapMail/../../secret"), None);
        assert_eq!(sanitize_profile_relative_path("C:\\Windows\\System32"), None);
        assert_eq!(sanitize_profile_relative_path("[ProfD]/ImapMail/bad\0dir"), None);
        assert_eq!(
            sanitize_profile_relative_path("[ProfD]/ImapMail/imap.example.com"),
            Some("ImapMail/imap.example.com".to_owned())
        );
    }
}
