//! Opt-in, zero-dependency rotating application logger with mandatory privacy redaction.
//!
//! Strictly **disabled by default** (`enabled = false`): zero directories or files are
//! created until the user explicitly enables logging in Settings.

use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const DEFAULT_LOG_MAX_BYTES: u64 = 10 * 1024 * 1024;
pub const DEFAULT_LOG_RETENTION_DAYS: u16 = 7;
const LOG_FILE_NAME: &str = "tmail.log";
const MAX_ROTATED_FILES: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
pub enum LogLevel {
    Error = 1,
    Warn = 2,
    #[default]
    Info = 3,
    Debug = 4,
}

impl LogLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            LogLevel::Error => "ERROR",
            LogLevel::Warn => "WARN",
            LogLevel::Info => "INFO",
            LogLevel::Debug => "DEBUG",
        }
    }

    pub fn parse_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "error" | "err" => LogLevel::Error,
            "warn" | "warning" => LogLevel::Warn,
            "debug" | "dbg" => LogLevel::Debug,
            _ => LogLevel::Info,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogConfig {
    pub enabled: bool,
    pub log_dir: PathBuf,
    pub level: LogLevel,
    pub max_file_bytes: u64,
    pub retention_days: u16,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            log_dir: PathBuf::new(),
            level: LogLevel::Info,
            max_file_bytes: DEFAULT_LOG_MAX_BYTES,
            retention_days: DEFAULT_LOG_RETENTION_DAYS,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogDirStats {
    pub file_count: usize,
    pub total_bytes: u64,
}

#[derive(Default)]
struct LoggerState {
    config: LogConfig,
    file: Option<File>,
    current_bytes: u64,
}

fn global_logger() -> &'static Mutex<LoggerState> {
    static LOGGER: OnceLock<Mutex<LoggerState>> = OnceLock::new();
    LOGGER.get_or_init(|| Mutex::new(LoggerState::default()))
}

static PANIC_HOOK_INSTALLED: OnceLock<()> = OnceLock::new();

/// Initializes or hot-reconfigures the global opt-in logger.
/// When `cfg.enabled` is `false`, any open file handle is dropped immediately
/// and zero files or directories are created.
pub fn init_or_reconfigure_logger(cfg: LogConfig) -> Result<(), String> {
    let mut state = global_logger()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    state.file = None;
    state.current_bytes = 0;

    if !cfg.enabled {
        state.config = cfg;
        return Ok(());
    }
    if cfg.log_dir.as_os_str().is_empty() {
        return Err("log directory path is empty".to_owned());
    }

    fs::create_dir_all(&cfg.log_dir)
        .map_err(|e| format!("create log dir `{}` failed: {e}", cfg.log_dir.display()))?;
    prune_expired_logs(&cfg.log_dir, cfg.retention_days);

    let log_path = cfg.log_dir.join(LOG_FILE_NAME);
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .map_err(|e| format!("open log file `{}` failed: {e}", log_path.display()))?;
    let current_bytes = file.metadata().map(|m| m.len()).unwrap_or(0);
    state.config = cfg;
    state.file = Some(file);
    state.current_bytes = current_bytes;
    Ok(())
}

/// Returns `true` only if file logging is currently enabled.
pub fn is_logging_enabled() -> bool {
    global_logger()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .config
        .enabled
}

/// Installs a panic hook that writes a redacted panic record ONLY when logging is enabled.
pub fn install_panic_hook() {
    PANIC_HOOK_INSTALLED.get_or_init(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let msg = format!("PANIC: {info}");
            write_log(LogLevel::Error, "panic", &msg);
            prev(info);
        }));
    });
}

/// Writes a redacted log line if logging is enabled and `level <= configured_level`.
pub fn write_log(level: LogLevel, target: &str, message: &str) {
    let mut state = global_logger()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if !state.config.enabled || level > state.config.level {
        return;
    }
    if state.config.log_dir.as_os_str().is_empty() {
        return;
    }

    let safe_msg = redact_log_line(message);
    let ts = format_utc_timestamp(now_epoch_secs());
    let line = format!("{ts} [{}] [{target}] {safe_msg}\n", level.as_str());
    let line_bytes = line.as_bytes();

    let max_bytes = state.config.max_file_bytes.max(1024);
    if state.current_bytes.saturating_add(line_bytes.len() as u64) > max_bytes {
        state.file = None;
        rotate_logs(&state.config.log_dir);
        prune_expired_logs(&state.config.log_dir, state.config.retention_days);
        state.current_bytes = 0;
    }

    if state.file.is_none() {
        let _ = fs::create_dir_all(&state.config.log_dir);
        let log_path = state.config.log_dir.join(LOG_FILE_NAME);
        if let Ok(f) = OpenOptions::new().create(true).append(true).open(&log_path) {
            state.current_bytes = f.metadata().map(|m| m.len()).unwrap_or(0);
            state.file = Some(f);
        }
    }

    if let Some(ref mut f) = state.file {
        if f.write_all(line_bytes).is_ok() {
            state.current_bytes = state.current_bytes.saturating_add(line_bytes.len() as u64);
        }
    }
}

pub fn log_error(target: &str, message: &str) {
    write_log(LogLevel::Error, target, message);
}

pub fn log_warn(target: &str, message: &str) {
    write_log(LogLevel::Warn, target, message);
}

pub fn log_info(target: &str, message: &str) {
    write_log(LogLevel::Info, target, message);
}

pub fn log_debug(target: &str, message: &str) {
    write_log(LogLevel::Debug, target, message);
}

/// Redacts credentials, bearer tokens, secret query/form parameters, and email addresses.
pub fn redact_log_line(raw: &str) -> String {
    let mut out = raw.replace(['\r', '\n'], " ");

    // 1) Redact `Authorization: ...` header values.
    out = redact_after_marker_ci(&out, "authorization:", " [REDACTED]");
    // 2) Redact `Bearer <token>`.
    out = redact_token_after_ci(&out, "bearer ");
    // 3) Redact key=value / key:value secrets.
    for key in [
        "password=",
        "passphrase=",
        "secret_key=",
        "secret=",
        "access_token=",
        "refresh_token=",
        "api_key=",
        "token=",
        "x-amz-security-token=",
    ] {
        out = redact_kv_value_ci(&out, key);
    }
    // 4) Mask email local-parts (`alice@example.com` -> `a***@example.com`).
    out = mask_email_addresses(&out);
    out
}

fn redact_after_marker_ci(input: &str, marker_lower: &str, replacement: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let Some(idx) = lower.find(marker_lower) else {
        return input.to_owned();
    };
    let mut out = String::with_capacity(input.len());
    out.push_str(&input[..idx + marker_lower.len()]);
    out.push_str(replacement);
    // Keep any trailing ` |` or `;` section if present.
    let tail = &input[idx + marker_lower.len()..];
    if let Some(semi) = tail.find(';') {
        out.push_str(&tail[semi..]);
    }
    out
}

fn redact_token_after_ci(input: &str, marker_lower: &str) -> String {
    let mut cur = input.to_owned();
    let mut search_from = 0usize;
    loop {
        let lower = cur.to_ascii_lowercase();
        let Some(rel) = lower[search_from..].find(marker_lower) else {
            break;
        };
        let start = search_from + rel + marker_lower.len();
        let end = cur[start..]
            .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\'' | ')'))
            .map(|r| start + r)
            .unwrap_or(cur.len());
        if end > start && &cur[start..end] != "[REDACTED]" {
            cur.replace_range(start..end, "[REDACTED]");
            search_from = start + "[REDACTED]".len();
        } else {
            search_from = end.saturating_add(1).min(cur.len());
        }
        if search_from >= cur.len() {
            break;
        }
    }
    cur
}

fn redact_kv_value_ci(input: &str, key_lower: &str) -> String {
    let mut cur = input.to_owned();
    let mut search_from = 0usize;
    loop {
        let lower = cur.to_ascii_lowercase();
        let Some(rel) = lower[search_from..].find(key_lower) else {
            break;
        };
        let start = search_from + rel + key_lower.len();
        let end = cur[start..]
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '&' | ',' | ';' | '"' | '\'' | ')' | '}')
            })
            .map(|r| start + r)
            .unwrap_or(cur.len());
        if end > start && &cur[start..end] != "[REDACTED]" {
            cur.replace_range(start..end, "[REDACTED]");
            search_from = start + "[REDACTED]".len();
        } else {
            search_from = end.saturating_add(1).min(cur.len());
        }
        if search_from >= cur.len() {
            break;
        }
    }
    cur
}

fn mask_email_addresses(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for (i, word) in input.split_inclusive(' ').enumerate() {
        let _ = i;
        let has_space = word.ends_with(' ');
        let core = if has_space {
            &word[..word.len() - 1]
        } else {
            word
        };
        if let Some(at_pos) = core.find('@') {
            let lead_trim = core
                .find(|c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
                .unwrap_or(0);
            let trail_trim = core
                .rfind(|c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
                .map(|idx| idx + 1)
                .unwrap_or(core.len());
            if lead_trim < at_pos && at_pos + 1 < trail_trim {
                let domain = &core[at_pos + 1..trail_trim];
                if domain.contains('.') && !domain.contains('/') {
                    let local = &core[lead_trim..at_pos];
                    if !local.is_empty() && !local.contains('/') {
                        let first = local.chars().next().unwrap_or('*');
                        out.push_str(&core[..lead_trim]);
                        out.push(first);
                        out.push_str("***@");
                        out.push_str(domain);
                        out.push_str(&core[trail_trim..]);
                        if has_space {
                            out.push(' ');
                        }
                        continue;
                    }
                }
            }
        }
        out.push_str(word);
    }
    out
}

fn rotate_logs(dir: &Path) {
    let oldest = dir.join(format!("{LOG_FILE_NAME}.{MAX_ROTATED_FILES}"));
    let _ = fs::remove_file(oldest);
    for idx in (1..MAX_ROTATED_FILES).rev() {
        let src = dir.join(format!("{LOG_FILE_NAME}.{idx}"));
        let dst = dir.join(format!("{LOG_FILE_NAME}.{}", idx + 1));
        if src.exists() {
            let _ = fs::rename(src, dst);
        }
    }
    let active = dir.join(LOG_FILE_NAME);
    if active.exists() {
        let _ = fs::rename(active, dir.join(format!("{LOG_FILE_NAME}.1")));
    }
}

fn is_tmail_log_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    name == LOG_FILE_NAME || name.starts_with(&format!("{LOG_FILE_NAME}."))
}

pub fn prune_expired_logs(dir: &Path, retention_days: u16) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let max_age = Duration::from_secs(u64::from(retention_days.max(1)) * 86_400);
    let now = SystemTime::now();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() || !is_tmail_log_file(&path) {
            continue;
        }
        if let Ok(meta) = entry.metadata() {
            if let Ok(modified) = meta.modified() {
                if let Ok(age) = now.duration_since(modified) {
                    if age > max_age {
                        let _ = fs::remove_file(&path);
                    }
                }
            }
        }
    }
}

pub fn compute_log_dir_stats(dir: &Path) -> LogDirStats {
    let Ok(entries) = fs::read_dir(dir) else {
        return LogDirStats::default();
    };
    let mut stats = LogDirStats::default();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() || !is_tmail_log_file(&path) {
            continue;
        }
        if let Ok(meta) = entry.metadata() {
            stats.file_count += 1;
            stats.total_bytes = stats.total_bytes.saturating_add(meta.len());
        }
    }
    stats
}

/// Closes the active handle (if pointing at `dir`), removes all `tmail.log*` files,
/// and returns `(files_removed, bytes_freed)`.
pub fn clear_log_files(dir: &Path) -> (usize, u64) {
    let mut state = global_logger()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if state.config.log_dir == dir {
        state.file = None;
        state.current_bytes = 0;
    }
    drop(state);

    let Ok(entries) = fs::read_dir(dir) else {
        return (0, 0);
    };
    let mut count = 0usize;
    let mut bytes = 0u64;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() || !is_tmail_log_file(&path) {
            continue;
        }
        let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
        if fs::remove_file(&path).is_ok() {
            count += 1;
            bytes = bytes.saturating_add(len);
        }
    }
    (count, bytes)
}

/// Concatenates existing rotated log files (re-applying redaction) into a single diagnostic bundle.
pub fn collect_redacted_diagnostics(dir: &Path, max_bytes: usize) -> Vec<u8> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file() && is_tmail_log_file(p))
        .collect();
    files.sort();
    let mut out = String::new();
    for path in files.into_iter().rev() {
        if out.len() >= max_bytes {
            break;
        }
        if let Ok(content) = fs::read_to_string(&path) {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("tmail.log");
            out.push_str(&format!("=== {name} ===\n"));
            for line in content.lines() {
                if out.len() >= max_bytes {
                    break;
                }
                out.push_str(&redact_log_line(line));
                out.push('\n');
            }
        }
    }
    if out.is_empty() {
        out.push_str("No log files present (logging is disabled by default).\n");
    }
    out.into_bytes()
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn format_utc_timestamp(epoch_secs: u64) -> String {
    let days = (epoch_secs / 86_400) as i64;
    let secs_of_day = epoch_secs % 86_400;
    let hh = secs_of_day / 3600;
    let mm = (secs_of_day % 3600) / 60;
    let ss = secs_of_day % 60;
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

/// Howard Hinnant's civil-from-days algorithm (days since 1970-01-01).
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_tokens_passwords_and_emails() {
        let raw = "auth failed Authorization: Bearer eyJhbGciOiJIUzI1NiJ9; password=supersecret token=abc123 user alice@example.com";
        let red = redact_log_line(raw);
        assert!(!red.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(!red.contains("supersecret"));
        assert!(!red.contains("abc123"));
        assert!(!red.contains("alice@example.com"));
        assert!(red.contains("a***@example.com"));
        assert!(red.contains("[REDACTED]"));
    }

    #[test]
    fn disabled_logger_creates_zero_files_and_enabled_rotates() {
        let base = std::env::temp_dir().join(format!("tmail-log-test-{}", now_epoch_secs()));
        let _ = fs::remove_dir_all(&base);

        // Disabled mode must not create the directory.
        init_or_reconfigure_logger(LogConfig {
            enabled: false,
            log_dir: base.clone(),
            level: LogLevel::Debug,
            max_file_bytes: 1024,
            retention_days: 7,
        })
        .unwrap();
        log_error("test", "should not write");
        assert!(!base.exists());

        // Enabled mode writes redacted lines and rotates cleanly.
        init_or_reconfigure_logger(LogConfig {
            enabled: true,
            log_dir: base.clone(),
            level: LogLevel::Info,
            max_file_bytes: 1024,
            retention_days: 7,
        })
        .unwrap();
        for i in 0..30 {
            log_info("sync", &format!("event {i} password=secret{i} bob@test.org"));
        }
        let stats = compute_log_dir_stats(&base);
        assert!(stats.file_count >= 2, "expected rotation, got {stats:?}");
        let bundle = String::from_utf8(collect_redacted_diagnostics(&base, 64 * 1024)).unwrap();
        assert!(!bundle.contains("secret5"));
        assert!(!bundle.contains("bob@test.org"));
        assert!(bundle.contains("b***@test.org"));

        let (removed, freed) = clear_log_files(&base);
        assert!(removed >= 2 && freed > 0);
        assert_eq!(compute_log_dir_stats(&base).file_count, 0);

        // Restore disabled default.
        init_or_reconfigure_logger(LogConfig::default()).unwrap();
        let _ = fs::remove_dir_all(&base);
    }
}
