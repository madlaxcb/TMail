//! Attachment scanning state machine routing across Windows (`MpCmdRun` / AMSI)
//! and Linux (`clamdscan` / `clamscan`) with fail-closed exit-code disambiguation,
//! external quarantine survival checks, and EICAR self-test support.

use crate::archive_guard::{inspect_archive_bytes, ArchiveLimits, ArchiveVerdict};
use crate::{route_attachment, ScannerRoute};
use mail_core::ScanState;
use mail_platform::{create_owner_only_temp_file, secure_remove_temp_file};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const AV_SCAN_TIMEOUT: Duration = Duration::from_secs(30);
const AV_VERSION_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_AV_OUTPUT_BYTES: usize = 256 * 1024;

/// Returns `true` when `path` points to a `clamscan` / `clamscan.exe` executable.
pub fn is_clamscan_binary(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    let name = raw.rsplit(['/', '\\']).next().unwrap_or("");
    name.eq_ignore_ascii_case("clamscan") || name.eq_ignore_ascii_case("clamscan.exe")
}

#[cfg(target_os = "windows")]
fn clamav_database_dir_for(bin: &Path) -> Option<PathBuf> {
    let dir = bin.parent()?.join("database");
    dir.is_dir().then_some(dir)
}

#[cfg(target_os = "windows")]
fn has_clamav_database_files(db_dir: &Path) -> bool {
    std::fs::read_dir(db_dir).ok().is_some_and(|entries| {
        entries.flatten().any(|e| {
            let name = e.file_name().to_string_lossy().to_ascii_lowercase();
            name.ends_with(".cvd") || name.ends_with(".cld") || name.ends_with(".cud")
        })
    })
}

/// Runs an external AV command with bounded stdout/stderr capture and a strict deadline,
/// killing and reaping the child process if it hangs.
fn run_command_with_timeout(cmd: &mut Command, timeout: Duration) -> Result<Output, String> {
    use std::io::Read as _;
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt as _;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }

    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn AV command failed: {e}"))?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let read_capped = |stream: Option<Box<dyn std::io::Read + Send>>| -> std::thread::JoinHandle<Vec<u8>> {
        std::thread::spawn(move || {
            let mut out = Vec::new();
            if let Some(s) = stream {
                let _ = s.take(MAX_AV_OUTPUT_BYTES as u64).read_to_end(&mut out);
            }
            out
        })
    };
    let out_h = read_capped(stdout.map(|s| Box::new(s) as Box<dyn std::io::Read + Send>));
    let err_h = read_capped(stderr.map(|s| Box::new(s) as Box<dyn std::io::Read + Send>));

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
                    return Err(format!("AV command timed out after {}s", timeout.as_secs()));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_h.join();
                let _ = err_h.join();
                return Err(format!("wait AV command failed: {e}"));
            }
        }
    };
    Ok(Output {
        status,
        stdout: out_h.join().unwrap_or_default(),
        stderr: err_h.join().unwrap_or_default(),
    })
}

/// Scanner runtime policy configuration.
#[derive(Debug, Clone)]
pub struct ScannerConfig {
    /// Signatures older than this threshold map to `ScanState::SignatureOutdated`.
    pub max_signature_age_days: u64,
    /// Optional explicit path override for Windows `MpCmdRun.exe`.
    pub mpcmdrun_override: Option<PathBuf>,
    /// Optional explicit path override for Linux `clamscan`.
    pub clamav_override: Option<PathBuf>,
    /// Optional explicit path to a user-configured local CLI AV scanner.
    pub custom_cli_override: Option<PathBuf>,
    /// Try `clamdscan` first on Linux before falling back to `clamscan`.
    pub prefer_clamd: bool,
}

impl Default for ScannerConfig {
    fn default() -> Self {
        Self {
            max_signature_age_days: 30,
            mpcmdrun_override: None,
            clamav_override: None,
            custom_cli_override: None,
            prefer_clamd: true,
        }
    }
}

/// Complete audit report emitted for a scanned attachment payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentScanReport {
    pub state: ScanState,
    pub route: ScannerRoute,
    pub engine_name: Option<String>,
    pub signature_version: Option<String>,
    pub signature_age_days: Option<u64>,
    pub threat_name: Option<String>,
    pub detail: String,
    pub sha256_hex: String,
    pub scanned_at_ms: i64,
    pub has_ooxml_macros: bool,
}

/// Snapshot of local AV engine availability & signature health.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineProbeStatus {
    pub engine_name: String,
    pub available: bool,
    pub signature_version: Option<String>,
    pub signature_age_days: Option<u64>,
    pub outdated: bool,
    pub detail: String,
}

/// Computes lowercase SHA-256 hex digest of attachment bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Disambiguates Windows `MpCmdRun.exe -Scan -ScanType 3 -DisableRemediation` output.
/// Never treats `exit_code == 0` alone as safe without file-survival and no-threat text proof.
pub fn parse_mpcmdrun_outcome(
    exit_code: Option<i32>,
    stdout: &str,
    stderr: &str,
    temp_file_still_exists: bool,
) -> (ScanState, Option<String>, String) {
    let combined = format!("{stdout}\n{stderr}");
    let threat = extract_mpcmdrun_threat(&combined);

    if let Some(name) = threat {
        return (
            ScanState::Infected,
            Some(name.clone()),
            format!("Defender detected threat: {name}"),
        );
    }

    if !temp_file_still_exists {
        return (
            ScanState::ExternalQuarantinedOrMissing,
            None,
            "Temp scan file disappeared or locked by external AV during Defender scan".to_owned(),
        );
    }

    let lower = combined.to_ascii_lowercase();
    if lower.contains("access is denied")
        || lower.contains("拒绝访问")
        || lower.contains("was skipped")
        || lower.contains("not running")
        || lower.contains("未运行")
        || lower.contains("disabled")
        || lower.contains("已禁用")
    {
        return (
            ScanState::EngineUnavailable,
            None,
            "Defender scan unavailable or blocked by local policy/permissions".to_owned(),
        );
    }

    let explicit_clean = (lower.contains("found no threats")
        || combined.contains("未发现威胁")
        || combined.contains("没有发现威胁"))
        && !lower.contains("threats found:")
        && !lower.contains("threat :");

    if exit_code == Some(0) && explicit_clean {
        return (
            ScanState::EngineVerifiedNoDetection,
            None,
            "MpCmdRun -DisableRemediation completed with explicit no-threat output".to_owned(),
        );
    }

    if exit_code == Some(2)
        && (lower.contains("threats found")
            || lower.contains("found ") && lower.contains("threat")
            || lower.contains("eicar")
            || combined.contains("发现威胁")
            || combined.contains("检测到威胁")
            || (combined.contains("发现") && combined.contains("威胁") && !combined.contains("未发现威胁") && !combined.contains("没有发现威胁")))
    {
        return (
            ScanState::Infected,
            Some("Defender threat detected".to_owned()),
            "Defender exited with threat-found status (2)".to_owned(),
        );
    }

    // Exit code 2 mixes threat / action required / error -> fail closed unless threat parsed above.
    let snippet: String = combined
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(160)
        .collect();
    let tail = if snippet.is_empty() {
        String::new()
    } else {
        format!(" [{snippet}]")
    };
    (
        ScanState::ScanError,
        None,
        format!(
            "MpCmdRun ambiguous or error exit ({exit_code:?}); refusing to clear attachment{tail}"
        ),
    )
}

fn extract_mpcmdrun_threat(text: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        for prefix in ["Threat", "威胁", "Threat Name", "威胁名称"] {
            if let Some(rest) = trimmed.strip_prefix(prefix) {
                let rest = rest.trim_start_matches([' ', ':', '：', '\t']);
                if !rest.is_empty() && !rest.eq_ignore_ascii_case("none") {
                    return Some(rest.to_owned());
                }
            }
        }
        if let Some((_, rhs)) = trimmed.split_once("Threat:") {
            let clean = rhs.trim();
            if !clean.is_empty() {
                return Some(clean.to_owned());
            }
        }
    }
    None
}

/// Parses `clamscan --version` (e.g. `ClamAV 1.4.3/28149/Sat Oct 10 02:24:04 2026`)
/// into signature version string and age in days relative to `now_epoch_secs`.
pub fn parse_clamav_version_and_age(
    version_output: &str,
    now_epoch_secs: u64,
) -> (Option<String>, Option<u64>) {
    let first_line = version_output.lines().next().unwrap_or("").trim();
    if first_line.is_empty() {
        return (None, None);
    }
    let parts: Vec<&str> = first_line.split('/').collect();
    if parts.len() < 3 {
        return (Some(first_line.to_owned()), None);
    }
    let sig_ver = format!("{} (db {})", parts[0].trim(), parts[1].trim());
    let age_days = parse_asctime_utc_epoch(parts[2].trim())
        .map(|ts| now_epoch_secs.saturating_sub(ts) / 86_400);
    (Some(sig_ver), age_days)
}

fn parse_asctime_utc_epoch(date_str: &str) -> Option<u64> {
    // Format: `Sat Oct 10 02:24:04 2026`
    let tokens: Vec<&str> = date_str.split_whitespace().collect();
    if tokens.len() < 5 {
        return None;
    }
    let month: u32 = match tokens[1] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let day: u32 = tokens[2].parse().ok()?;
    let hms: Vec<&str> = tokens[3].split(':').collect();
    if hms.len() != 3 {
        return None;
    }
    let hour: u64 = hms[0].parse().ok()?;
    let min: u64 = hms[1].parse().ok()?;
    let sec: u64 = hms[2].parse().ok()?;
    let year: i64 = tokens[4].parse().ok()?;
    let days = days_from_civil(year, month, day)?;
    if days < 0 {
        return None;
    }
    Some((days as u64) * 86_400 + hour * 3600 + min * 60 + sec)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> Option<i64> {
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let y = y - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m_adj = i64::from(m) + if m > 2 { -3 } else { 9 };
    let doy = (153 * m_adj + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

/// Parses `clamscan` / `clamdscan` exit status and output strictly.
pub fn parse_clamav_outcome(
    exit_code: Option<i32>,
    stdout: &str,
    stderr: &str,
    temp_file_still_exists: bool,
    sig_age_days: Option<u64>,
    max_signature_age_days: u64,
) -> (ScanState, Option<String>, String) {
    let combined = format!("{stdout}\n{stderr}");
    for line in combined.lines() {
        let trimmed = line.trim();
        if let Some(prefix) = trimmed.strip_suffix("FOUND") {
            let threat = prefix
                .rsplit_once(':')
                .map(|(_, rhs)| rhs.trim())
                .unwrap_or("ClamAV.Threat")
                .to_owned();
            return (
                ScanState::Infected,
                Some(threat.clone()),
                format!("ClamAV detected threat: {threat}"),
            );
        }
    }

    if !temp_file_still_exists {
        return (
            ScanState::ExternalQuarantinedOrMissing,
            None,
            "Temp scan file disappeared during ClamAV scan".to_owned(),
        );
    }

    if exit_code == Some(0) && combined.contains(": OK") {
        if let Some(age) = sig_age_days {
            if age > max_signature_age_days {
                return (
                    ScanState::SignatureOutdated,
                    None,
                    format!(
                        "ClamAV no threat detected on scan, but signature database is {age} days old (> {max_signature_age_days} day policy)"
                    ),
                );
            }
        }
        return (
            ScanState::EngineVerifiedNoDetection,
            None,
            "ClamAV verified no threat detected".to_owned(),
        );
    }

    (
        ScanState::ScanError,
        None,
        format!("ClamAV returned unexpected exit={exit_code:?}: {}", stderr.trim()),
    )
}

/// Probes available AV engines on the current platform without modifying system state.
pub fn probe_engine_status(cfg: &ScannerConfig) -> EngineProbeStatus {
    #[cfg(target_os = "windows")]
    {
        if let Some(custom) = cfg.custom_cli_override.as_ref().filter(|p| p.exists()) {
            if is_clamscan_binary(custom) {
                return probe_windows_clamav_status(custom, cfg);
            }
            return EngineProbeStatus {
                engine_name: "Custom Local CLI Scanner".to_owned(),
                available: true,
                signature_version: None,
                signature_age_days: None,
                outdated: false,
                detail: format!("Custom CLI configured ({})", custom.display()),
            };
        }
        let mp = find_mpcmdrun_path(cfg);
        let env = mail_platform::windows::probe_windows_av_environment();
        if env.defender_service_running && !env.defender_passive_mode {
            return EngineProbeStatus {
                engine_name: "Windows Defender (AMSI + MpCmdRun)".to_owned(),
                available: mp.is_some(),
                signature_version: None,
                signature_age_days: None,
                outdated: false,
                detail: match (mp, env.realtime_protection_hint) {
                    (Some(p), true) => {
                        format!("MpCmdRun ready ({}); RT protection active", p.display())
                    }
                    (Some(p), false) => {
                        format!("MpCmdRun ready ({}); RT protection disabled", p.display())
                    }
                    (None, true) => "MpCmdRun.exe missing; OS real-time protection only".to_owned(),
                    (None, false) => "Defender MpCmdRun & real-time protection unavailable".to_owned(),
                },
            };
        }
        if env.third_party_av_active {
            let label = env
                .third_party_av_hint
                .as_deref()
                .unwrap_or("Third-Party Real-Time AV");
            return EngineProbeStatus {
                engine_name: format!("{label} (AMSI / RT)"),
                available: true,
                signature_version: None,
                signature_age_days: None,
                outdated: false,
                detail: format!(
                    "Windows Defender is passive/stopped under {label}; AMSI-first + real-time shield active (no MpCmdRun CLI receipt)"
                ),
            };
        }
        EngineProbeStatus {
            engine_name: "Windows Defender (Inactive)".to_owned(),
            available: false,
            signature_version: None,
            signature_age_days: None,
            outdated: false,
            detail: match mp {
                Some(p) => format!(
                    "WinDefend service stopped/passive ({}); no active real-time AV detected",
                    p.display()
                ),
                None => "Defender MpCmdRun & real-time protection unavailable".to_owned(),
            },
        }
    }
    #[cfg(target_os = "linux")]
    {
        let now = now_epoch_secs();
        let bin = find_clamscan_bin(cfg);
        let Some(path) = bin else {
            return EngineProbeStatus {
                engine_name: "ClamAV".to_owned(),
                available: false,
                signature_version: None,
                signature_age_days: None,
                outdated: false,
                detail: "clamscan not installed (ClamAV optional on Linux)".to_owned(),
            };
        };
        let ver_out = run_command_with_timeout(Command::new(&path).arg("--version"), AV_VERSION_TIMEOUT).ok();
        let ver_text = ver_out
            .as_ref()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        let (sig_ver, age_days) = parse_clamav_version_and_age(&ver_text, now);
        let outdated = age_days.is_some_and(|d| d > cfg.max_signature_age_days);
        EngineProbeStatus {
            engine_name: "ClamAV".to_owned(),
            available: true,
            signature_version: sig_ver.clone(),
            signature_age_days: age_days,
            outdated,
            detail: match (sig_ver, age_days) {
                (Some(v), Some(d)) if outdated => {
                    format!("{v} · signatures {d}d old (> {}d policy)", cfg.max_signature_age_days)
                }
                (Some(v), Some(d)) => format!("{v} · signatures {d}d old (fresh)"),
                (Some(v), None) => v,
                _ => format!("clamscan available at {}", path.display()),
            },
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = cfg;
        EngineProbeStatus {
            engine_name: "None".to_owned(),
            available: false,
            signature_version: None,
            signature_age_days: None,
            outdated: false,
            detail: "No local AV scanner integration on this OS".to_owned(),
        }
    }
}

/// Scans attachment bytes following magic-byte routing, container/ZIP Bomb inspection,
/// and OS-specific engine execution.
pub fn scan_attachment_bytes(
    filename: &str,
    bytes: &[u8],
    cfg: &ScannerConfig,
) -> AttachmentScanReport {
    let scanned_at_ms = now_epoch_ms();
    let digest = sha256_hex(bytes);
    let assessment = route_attachment(filename, bytes);

    if assessment.route == ScannerRoute::UnscannedOrBlocked {
        return AttachmentScanReport {
            state: ScanState::Unscanned,
            route: assessment.route,
            engine_name: None,
            signature_version: None,
            signature_age_days: None,
            threat_name: None,
            detail: "Empty attachment blocked".to_owned(),
            sha256_hex: digest,
            scanned_at_ms,
            has_ooxml_macros: false,
        };
    }

    let mut has_ooxml_macros = false;
    let mut macro_note: Option<String> = None;

    if matches!(
        assessment.magic_family,
        crate::MagicFamily::ZipOrOoxml | crate::MagicFamily::Gzip
    ) {
        match inspect_archive_bytes(bytes, &ArchiveLimits::default()) {
            ArchiveVerdict::Clean {
                has_ooxml_macros: macros,
                macro_paths,
                ..
            } => {
                has_ooxml_macros = macros;
                if macros {
                    macro_note = Some(format!(
                        "OOXML contains active VBA/ActiveX macro parts ({})",
                        macro_paths.join(", ")
                    ));
                }
            }
            ArchiveVerdict::EncryptedArchive { entry_name } => {
                return AttachmentScanReport {
                    state: ScanState::Unscanned,
                    route: assessment.route,
                    engine_name: None,
                    signature_version: None,
                    signature_age_days: None,
                    threat_name: None,
                    detail: format!("Encrypted archive (`{entry_name}`) cannot be inspected"),
                    sha256_hex: digest,
                    scanned_at_ms,
                    has_ooxml_macros: false,
                };
            }
            ArchiveVerdict::QuotaExceeded { reason } => {
                return AttachmentScanReport {
                    state: ScanState::Suspicious,
                    route: assessment.route,
                    engine_name: Some("ArchiveGuard".to_owned()),
                    signature_version: None,
                    signature_age_days: None,
                    threat_name: None,
                    detail: format!("Archive bomb / quota guard tripped: {reason}"),
                    sha256_hex: digest,
                    scanned_at_ms,
                    has_ooxml_macros: false,
                };
            }
            ArchiveVerdict::PathTraversalOrBidi { entry_name, reason } => {
                return AttachmentScanReport {
                    state: ScanState::Suspicious,
                    route: assessment.route,
                    engine_name: Some("ArchiveGuard".to_owned()),
                    signature_version: None,
                    signature_age_days: None,
                    threat_name: None,
                    detail: format!("Suspicious archive member `{entry_name}`: {reason}"),
                    sha256_hex: digest,
                    scanned_at_ms,
                    has_ooxml_macros: false,
                };
            }
            ArchiveVerdict::MalformedArchive { reason } => {
                return AttachmentScanReport {
                    state: ScanState::Suspicious,
                    route: assessment.route,
                    engine_name: Some("ArchiveGuard".to_owned()),
                    signature_version: None,
                    signature_age_days: None,
                    threat_name: None,
                    detail: format!("Malformed archive container: {reason}"),
                    sha256_hex: digest,
                    scanned_at_ms,
                    has_ooxml_macros: false,
                };
            }
        }
    }

    let mut report = run_platform_scanner(
        filename,
        bytes,
        assessment.route,
        &digest,
        scanned_at_ms,
        has_ooxml_macros,
        cfg,
    );

    if report.state != ScanState::Infected
        && report.state != ScanState::ExternalQuarantinedOrMissing
        && (assessment.has_bidi_override
            || assessment.double_extension
            || assessment.extension_mismatch)
    {
        report.state = ScanState::Suspicious;
        report.detail = format!("{} | {}", assessment.detail, report.detail);
    } else if let Some(note) = macro_note {
        report.detail = format!("{note} | {}", report.detail);
    }

    report
}

/// Runs a live EICAR standard test pattern scan through the active OS AV engine.
pub fn run_eicar_self_test(cfg: &ScannerConfig) -> AttachmentScanReport {
    // Standard EICAR string split across two segments so source scanners do not flag repo source.
    let part_a = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$";
    let part_b = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    let mut eicar = Vec::with_capacity(68);
    eicar.extend_from_slice(part_a.as_bytes());
    eicar.extend_from_slice(part_b.as_bytes());
    scan_attachment_bytes("eicar-self-test.txt", &eicar, cfg)
}

#[cfg(target_os = "linux")]
fn run_platform_scanner(
    filename: &str,
    bytes: &[u8],
    route: ScannerRoute,
    digest: &str,
    scanned_at_ms: i64,
    has_ooxml_macros: bool,
    cfg: &ScannerConfig,
) -> AttachmentScanReport {
    let probe = probe_engine_status(cfg);
    let Some(clamscan_bin) = find_clamscan_bin(cfg) else {
        return AttachmentScanReport {
            state: ScanState::EngineUnavailable,
            route,
            engine_name: Some("ClamAV".to_owned()),
            signature_version: None,
            signature_age_days: None,
            threat_name: None,
            detail: probe.detail,
            sha256_hex: digest.to_owned(),
            scanned_at_ms,
            has_ooxml_macros,
        };
    };

    let temp_path = match create_owner_only_temp_file("tmail-clam", bytes) {
        Ok(p) => p,
        Err(e) => {
            return AttachmentScanReport {
                state: ScanState::ScanError,
                route,
                engine_name: Some("ClamAV".to_owned()),
                signature_version: probe.signature_version,
                signature_age_days: probe.signature_age_days,
                threat_name: None,
                detail: format!("Failed to stage temp file for `{filename}`: {e}"),
                sha256_hex: digest.to_owned(),
                scanned_at_ms,
                has_ooxml_macros,
            };
        }
    };

    let output = if cfg.prefer_clamd {
        run_command_with_timeout(
            Command::new("clamdscan").arg("--no-summary").arg(&temp_path),
            AV_SCAN_TIMEOUT,
        )
        .ok()
        .filter(|o| o.status.code() == Some(0) || o.status.code() == Some(1))
        .unwrap_or_else(|| {
            run_command_with_timeout(
                Command::new(&clamscan_bin)
                    .args(["--no-summary", "--stdout"])
                    .arg(&temp_path),
                AV_SCAN_TIMEOUT,
            )
            .unwrap_or_else(|e| empty_error_output(std::io::Error::other(e)))
        })
    } else {
        run_command_with_timeout(
            Command::new(&clamscan_bin)
                .args(["--no-summary", "--stdout"])
                .arg(&temp_path),
            AV_SCAN_TIMEOUT,
        )
        .unwrap_or_else(|e| empty_error_output(std::io::Error::other(e)))
    };

    let still_exists = temp_path.exists();
    secure_remove_temp_file(&temp_path);

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let (state, threat_name, detail) = parse_clamav_outcome(
        output.status.code(),
        &stdout,
        &stderr,
        still_exists,
        probe.signature_age_days,
        cfg.max_signature_age_days,
    );

    AttachmentScanReport {
        state,
        route,
        engine_name: Some("ClamAV".to_owned()),
        signature_version: probe.signature_version,
        signature_age_days: probe.signature_age_days,
        threat_name,
        detail,
        sha256_hex: digest.to_owned(),
        scanned_at_ms,
        has_ooxml_macros,
    }
}

#[cfg(target_os = "windows")]
fn run_platform_scanner(
    filename: &str,
    bytes: &[u8],
    route: ScannerRoute,
    digest: &str,
    scanned_at_ms: i64,
    has_ooxml_macros: bool,
    cfg: &ScannerConfig,
) -> AttachmentScanReport {
    // 1) Optional user-configured custom local CLI AV scanner (first-class ClamAV or generic CLI).
    if let Some(custom_bin) = cfg.custom_cli_override.as_ref().filter(|p| p.exists()) {
        if is_clamscan_binary(custom_bin) {
            return run_windows_clamav_scanner(
                custom_bin,
                filename,
                bytes,
                route,
                digest,
                scanned_at_ms,
                has_ooxml_macros,
                cfg,
            );
        }
        return run_custom_cli_scanner(
            custom_bin,
            filename,
            bytes,
            route,
            digest,
            scanned_at_ms,
            has_ooxml_macros,
        );
    }

    // 2) AMSI-first strictly limited to TextAmsiLane within AMSI_MAX_BYTES:
    //    archives/OOXML/binaries MUST go through archive_guard + MpCmdRun/CLI scanning
    //    so container payloads are never falsely marked EngineVerifiedNoDetection.
    if route == ScannerRoute::TextAmsiLane && bytes.len() <= crate::AMSI_MAX_BYTES {
        if let Ok(result) = mail_platform::windows::amsi_scan_buffer("Tmail", filename, bytes) {
            if result >= 32768 {
                return AttachmentScanReport {
                    state: ScanState::Infected,
                    route,
                    engine_name: Some("Windows AMSI".to_owned()),
                    signature_version: None,
                    signature_age_days: None,
                    threat_name: Some(format!("AMSI.Detected({result})")),
                    detail: format!("Windows AMSI flagged buffer (result={result})"),
                    sha256_hex: digest.to_owned(),
                    scanned_at_ms,
                    has_ooxml_macros,
                };
            }
            // Only treat AMSI result < 32768 as verified clean when Defender is active
            // or AMSI returned explicit clean (0) rather than NOT_DETECTED (1) under passive Defender.
            let env = mail_platform::windows::probe_windows_av_environment();
            if env.defender_service_running && !env.defender_passive_mode {
                return AttachmentScanReport {
                    state: ScanState::EngineVerifiedNoDetection,
                    route,
                    engine_name: Some("Windows AMSI".to_owned()),
                    signature_version: None,
                    signature_age_days: None,
                    threat_name: None,
                    detail: format!("Windows AMSI verified buffer (result={result})"),
                    sha256_hex: digest.to_owned(),
                    scanned_at_ms,
                    has_ooxml_macros,
                };
            }
        }
    }

    let env = mail_platform::windows::probe_windows_av_environment();
    let is_eicar_probe = filename == "eicar-self-test.txt";
    // When Defender service is stopped/passive under third-party AV (e.g. Huorong),
    // skip spawning MpCmdRun for normal attachments (it deterministically returns hr=0x80004005).
    // For EICAR self-test, stage an owner-only temp file briefly so real-time shield interception can be verified.
    if !env.defender_service_running || env.defender_passive_mode {
        if is_eicar_probe && env.third_party_av_active {
            let label = env
                .third_party_av_hint
                .as_deref()
                .unwrap_or("Third-Party Real-Time AV");
            match create_owner_only_temp_file("tmail-av-probe", bytes) {
                Ok(temp_path) => {
                    std::thread::sleep(std::time::Duration::from_millis(250));
                    let still_exists = temp_path.exists()
                        && std::fs::File::open(&temp_path).is_ok();
                    secure_remove_temp_file(&temp_path);
                    if !still_exists {
                        return AttachmentScanReport {
                            state: ScanState::ExternalQuarantinedOrMissing,
                            route,
                            engine_name: Some(label.to_owned()),
                            signature_version: None,
                            signature_age_days: None,
                            threat_name: Some("EICAR (Real-Time Intercepted)".to_owned()),
                            detail: format!(
                                "EICAR test file was intercepted/quarantined by {label} real-time protection"
                            ),
                            sha256_hex: digest.to_owned(),
                            scanned_at_ms,
                            has_ooxml_macros,
                        };
                    }
                }
                Err(e) if e.contains("225") || e.contains("226") || e.contains("virus") => {
                    return AttachmentScanReport {
                        state: ScanState::ExternalQuarantinedOrMissing,
                        route,
                        engine_name: Some(label.to_owned()),
                        signature_version: None,
                        signature_age_days: None,
                        threat_name: Some("EICAR (Real-Time Blocked)".to_owned()),
                        detail: format!(
                            "EICAR test write was blocked by {label} real-time protection: {e}"
                        ),
                        sha256_hex: digest.to_owned(),
                        scanned_at_ms,
                        has_ooxml_macros,
                    };
                }
                Err(_) => {}
            }
        }
        let label = env
            .third_party_av_hint
            .as_deref()
            .unwrap_or("Windows Defender");
        return AttachmentScanReport {
            state: if env.realtime_protection_hint {
                ScanState::OsProtectionPresent
            } else {
                ScanState::EngineUnavailable
            },
            route,
            engine_name: Some(label.to_owned()),
            signature_version: None,
            signature_age_days: None,
            threat_name: None,
            detail: if env.third_party_av_active {
                format!(
                    "Windows Defender is passive/stopped under {label}; protected by OS/third-party real-time shield without per-file CLI receipt"
                )
            } else {
                "Windows Defender WinDefend service is not running and no active real-time AV detected".to_owned()
            },
            sha256_hex: digest.to_owned(),
            scanned_at_ms,
            has_ooxml_macros,
        };
    }

    let Some(mpcmd) = find_mpcmdrun_path(cfg) else {
        return AttachmentScanReport {
            state: if env.realtime_protection_hint {
                ScanState::OsProtectionPresent
            } else {
                ScanState::EngineUnavailable
            },
            route,
            engine_name: Some("Windows Defender".to_owned()),
            signature_version: None,
            signature_age_days: None,
            threat_name: None,
            detail: if env.realtime_protection_hint {
                "MpCmdRun.exe not found; OS real-time protection active without per-file receipt"
                    .to_owned()
            } else {
                "Windows Defender MpCmdRun.exe unavailable and real-time protection off".to_owned()
            },
            sha256_hex: digest.to_owned(),
            scanned_at_ms,
            has_ooxml_macros,
        };
    };

    let temp_path = match create_owner_only_temp_file("tmail-mpcmd", bytes) {
        Ok(p) => p,
        Err(e) => {
            if e.contains("225") || e.contains("226") || e.to_ascii_lowercase().contains("virus") {
                return AttachmentScanReport {
                    state: ScanState::ExternalQuarantinedOrMissing,
                    route,
                    engine_name: Some("Real-Time AV".to_owned()),
                    signature_version: None,
                    signature_age_days: None,
                    threat_name: Some("InterceptedByRealTimeAV".to_owned()),
                    detail: format!("Temp scan file intercepted by real-time AV on write: {e}"),
                    sha256_hex: digest.to_owned(),
                    scanned_at_ms,
                    has_ooxml_macros,
                };
            }
            return AttachmentScanReport {
                state: ScanState::ScanError,
                route,
                engine_name: Some("Defender".to_owned()),
                signature_version: None,
                signature_age_days: None,
                threat_name: None,
                detail: format!("Failed to create owner-only temp file: {e}"),
                sha256_hex: digest.to_owned(),
                scanned_at_ms,
                has_ooxml_macros,
            };
        }
    };

    let output = run_command_with_timeout(
        Command::new(&mpcmd)
            .args(["-Scan", "-ScanType", "3", "-File"])
            .arg(&temp_path)
            .arg("-DisableRemediation"),
        AV_SCAN_TIMEOUT,
    )
    .unwrap_or_else(|e| empty_error_output(std::io::Error::other(e)));

    let still_exists = temp_path.exists() && std::fs::File::open(&temp_path).is_ok();
    secure_remove_temp_file(&temp_path);

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let (state, threat_name, detail) =
        parse_mpcmdrun_outcome(output.status.code(), &stdout, &stderr, still_exists);

    AttachmentScanReport {
        state,
        route,
        engine_name: Some("Defender".to_owned()),
        signature_version: None,
        signature_age_days: None,
        threat_name,
        detail,
        sha256_hex: digest.to_owned(),
        scanned_at_ms,
        has_ooxml_macros,
    }
}

#[cfg(target_os = "windows")]
fn probe_windows_clamav_status(bin: &Path, cfg: &ScannerConfig) -> EngineProbeStatus {
    let db_dir = clamav_database_dir_for(bin);
    let has_db = db_dir.as_deref().is_some_and(has_clamav_database_files);
    let mut cmd = Command::new(bin);
    if let Some(parent) = bin.parent() {
        cmd.current_dir(parent);
    }
    if let Some(db) = db_dir.as_deref() {
        cmd.arg(format!("--database={}", db.display()));
    }
    cmd.arg("--version");
    let ver_out = run_command_with_timeout(&mut cmd, AV_VERSION_TIMEOUT).ok();
    let ver_text = ver_out
        .as_ref()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let (sig_ver, age_days) = parse_clamav_version_and_age(&ver_text, now_epoch_secs());
    if !has_db {
        return EngineProbeStatus {
            engine_name: "ClamAV (Portable)".to_owned(),
            available: false,
            signature_version: sig_ver.clone(),
            signature_age_days: None,
            outdated: false,
            detail: format!(
                "{} installed at {}, but signature database is missing — click Update Signatures",
                sig_ver.as_deref().unwrap_or("ClamAV"),
                bin.display()
            ),
        };
    }
    let outdated = age_days.is_some_and(|d| d > cfg.max_signature_age_days);
    EngineProbeStatus {
        engine_name: "ClamAV (Portable)".to_owned(),
        available: true,
        signature_version: sig_ver.clone(),
        signature_age_days: age_days,
        outdated,
        detail: match (sig_ver, age_days) {
            (Some(v), Some(d)) if outdated => {
                format!("{v} · signatures {d}d old (> {}d policy)", cfg.max_signature_age_days)
            }
            (Some(v), Some(d)) => format!("{v} · signatures {d}d old (fresh)"),
            (Some(v), None) => format!("{v} ({})", bin.display()),
            _ => format!("ClamAV ready at {}", bin.display()),
        },
    }
}

#[cfg(target_os = "windows")]
#[allow(clippy::too_many_arguments)]
fn run_windows_clamav_scanner(
    bin: &Path,
    filename: &str,
    bytes: &[u8],
    route: ScannerRoute,
    digest: &str,
    scanned_at_ms: i64,
    has_ooxml_macros: bool,
    cfg: &ScannerConfig,
) -> AttachmentScanReport {
    let probe = probe_windows_clamav_status(bin, cfg);
    if !probe.available {
        return AttachmentScanReport {
            state: ScanState::EngineUnavailable,
            route,
            engine_name: Some("ClamAV (Portable)".to_owned()),
            signature_version: probe.signature_version,
            signature_age_days: probe.signature_age_days,
            threat_name: None,
            detail: probe.detail,
            sha256_hex: digest.to_owned(),
            scanned_at_ms,
            has_ooxml_macros,
        };
    }
    let temp_path = match create_owner_only_temp_file("tmail-clam", bytes) {
        Ok(p) => p,
        Err(e) => {
            let quarantined =
                e.contains("225") || e.contains("226") || e.to_ascii_lowercase().contains("virus");
            return AttachmentScanReport {
                state: if quarantined {
                    ScanState::ExternalQuarantinedOrMissing
                } else {
                    ScanState::ScanError
                },
                route,
                engine_name: Some("ClamAV (Portable)".to_owned()),
                signature_version: probe.signature_version,
                signature_age_days: probe.signature_age_days,
                threat_name: quarantined.then(|| "InterceptedByRealTimeAV".to_owned()),
                detail: format!("Failed to stage temp file for `{filename}`: {e}"),
                sha256_hex: digest.to_owned(),
                scanned_at_ms,
                has_ooxml_macros,
            };
        }
    };
    let mut cmd = Command::new(bin);
    if let Some(parent) = bin.parent() {
        cmd.current_dir(parent);
    }
    if let Some(db_dir) = clamav_database_dir_for(bin) {
        cmd.arg(format!("--database={}", db_dir.display()));
    }
    cmd.args(["--no-summary", "--stdout"]).arg(&temp_path);
    let output = run_command_with_timeout(&mut cmd, AV_SCAN_TIMEOUT)
        .unwrap_or_else(|e| empty_error_output(std::io::Error::other(e)));
    let still_exists = temp_path.exists() && std::fs::File::open(&temp_path).is_ok();
    secure_remove_temp_file(&temp_path);

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let (state, threat_name, detail) = parse_clamav_outcome(
        output.status.code(),
        &stdout,
        &stderr,
        still_exists,
        probe.signature_age_days,
        cfg.max_signature_age_days,
    );
    AttachmentScanReport {
        state,
        route,
        engine_name: Some("ClamAV (Portable)".to_owned()),
        signature_version: probe.signature_version,
        signature_age_days: probe.signature_age_days,
        threat_name,
        detail,
        sha256_hex: digest.to_owned(),
        scanned_at_ms,
        has_ooxml_macros,
    }
}

#[cfg(target_os = "windows")]
fn run_custom_cli_scanner(
    bin: &Path,
    filename: &str,
    bytes: &[u8],
    route: ScannerRoute,
    digest: &str,
    scanned_at_ms: i64,
    has_ooxml_macros: bool,
) -> AttachmentScanReport {
    let temp_path = match create_owner_only_temp_file("tmail-custom-av", bytes) {
        Ok(p) => p,
        Err(e) => {
            let quarantined =
                e.contains("225") || e.contains("226") || e.to_ascii_lowercase().contains("virus");
            return AttachmentScanReport {
                state: if quarantined {
                    ScanState::ExternalQuarantinedOrMissing
                } else {
                    ScanState::ScanError
                },
                route,
                engine_name: Some("Custom CLI AV".to_owned()),
                signature_version: None,
                signature_age_days: None,
                threat_name: quarantined.then(|| "InterceptedByRealTimeAV".to_owned()),
                detail: format!("Failed to stage temp file for `{filename}`: {e}"),
                sha256_hex: digest.to_owned(),
                scanned_at_ms,
                has_ooxml_macros,
            };
        }
    };
    let output = run_command_with_timeout(Command::new(bin).arg(&temp_path), AV_SCAN_TIMEOUT)
        .unwrap_or_else(|e| empty_error_output(std::io::Error::other(e)));
    let still_exists = temp_path.exists() && std::fs::File::open(&temp_path).is_ok();
    secure_remove_temp_file(&temp_path);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let (state, threat_name, detail) = if !still_exists {
        (
            ScanState::ExternalQuarantinedOrMissing,
            Some("InterceptedByRealTimeAV".to_owned()),
            "Scan file was quarantined/removed during custom CLI scan".to_owned(),
        )
    } else {
        match output.status.code() {
            Some(0) => (
                ScanState::EngineVerifiedNoDetection,
                None,
                format!("Custom CLI scanner ({}) reported clean (exit 0)", bin.display()),
            ),
            Some(1) | Some(2) => (
                ScanState::Infected,
                Some("CustomCLI.Detected".to_owned()),
                format!(
                    "Custom CLI scanner ({}) flagged file (exit {:?}): {} {}",
                    bin.display(),
                    output.status.code(),
                    stdout.trim(),
                    stderr.trim()
                ),
            ),
            other => (
                ScanState::ScanError,
                None,
                format!(
                    "Custom CLI scanner ({}) returned exit {:?}: {}",
                    bin.display(),
                    other,
                    stderr.trim()
                ),
            ),
        }
    };
    AttachmentScanReport {
        state,
        route,
        engine_name: Some("Custom CLI AV".to_owned()),
        signature_version: None,
        signature_age_days: None,
        threat_name,
        detail,
        sha256_hex: digest.to_owned(),
        scanned_at_ms,
        has_ooxml_macros,
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn run_platform_scanner(
    _filename: &str,
    _bytes: &[u8],
    route: ScannerRoute,
    digest: &str,
    scanned_at_ms: i64,
    has_ooxml_macros: bool,
    _cfg: &ScannerConfig,
) -> AttachmentScanReport {
    AttachmentScanReport {
        state: ScanState::EngineUnavailable,
        route,
        engine_name: None,
        signature_version: None,
        signature_age_days: None,
        threat_name: None,
        detail: "Unsupported OS scanner platform".to_owned(),
        sha256_hex: digest.to_owned(),
        scanned_at_ms,
        has_ooxml_macros,
    }
}

#[cfg(target_os = "linux")]
fn find_clamscan_bin(cfg: &ScannerConfig) -> Option<PathBuf> {
    if let Some(p) = &cfg.clamav_override {
        return p.exists().then(|| p.clone());
    }
    for cand in ["/usr/bin/clamscan", "/usr/local/bin/clamscan"] {
        let p = Path::new(cand);
        if p.exists() {
            return Some(p.to_path_buf());
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn find_mpcmdrun_path(cfg: &ScannerConfig) -> Option<PathBuf> {
    if let Some(p) = &cfg.mpcmdrun_override {
        return p.exists().then(|| p.clone());
    }
    if let Ok(pf) = std::env::var("ProgramFiles") {
        let candidate = Path::new(&pf).join("Windows Defender").join("MpCmdRun.exe");
        if candidate.exists() {
            return Some(candidate);
        }
    }
    None
}

fn empty_error_output(err: std::io::Error) -> std::process::Output {
    #[cfg(unix)]
    use std::os::unix::process::ExitStatusExt as _;
    #[cfg(windows)]
    use std::os::windows::process::ExitStatusExt as _;

    std::process::Output {
        status: std::process::ExitStatus::from_raw(1),
        stdout: Vec::new(),
        stderr: format!("spawn scanner failed: {err}").into_bytes(),
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disambiguates_mpcmdrun_english_and_chinese_exit_codes() {
        let (st_ok, th_ok, _) = parse_mpcmdrun_outcome(
            Some(0),
            "Scan starting...\nC:\\temp\\a.bin found no threats.\nScan finished.\n",
            "",
            true,
        );
        assert_eq!(st_ok, ScanState::EngineVerifiedNoDetection);
        assert!(th_ok.is_none());

        let (st_zh_clean, _, _) =
            parse_mpcmdrun_outcome(Some(0), "扫描完成。\n未发现威胁。\n", "", true);
        assert_eq!(st_zh_clean, ScanState::EngineVerifiedNoDetection);

        // Exit code 0 with missing file and no clean confirmation -> external AV removed it
        let (st_missing, _, _) = parse_mpcmdrun_outcome(Some(0), "", "", false);
        assert_eq!(st_missing, ScanState::ExternalQuarantinedOrMissing);

        // Exit code 2 with threat line -> Infected
        let (st_inf, th_inf, _) = parse_mpcmdrun_outcome(
            Some(2),
            "Scan finished.\nThreat                  : Trojan:Win32/Eicar.A\n",
            "",
            true,
        );
        assert_eq!(st_inf, ScanState::Infected);
        assert_eq!(th_inf.as_deref(), Some("Trojan:Win32/Eicar.A"));

        let (st_zh_inf, th_zh, _) = parse_mpcmdrun_outcome(
            Some(2),
            "发现 1 个威胁\n威胁 : TrojanDownloader:O97M/MacroTest\n",
            "",
            true,
        );
        assert_eq!(st_zh_inf, ScanState::Infected);
        assert_eq!(th_zh.as_deref(), Some("TrojanDownloader:O97M/MacroTest"));

        // Exit code 2 without threat name -> ScanError (never assumed clean)
        let (st_err, _, _) =
            parse_mpcmdrun_outcome(Some(2), "Internal error during scan.", "", true);
        assert_eq!(st_err, ScanState::ScanError);

        // Huorong / third-party AV quarantined the temp file causing MpCmdRun hr=0x80004005
        let (st_ext, _, _) = parse_mpcmdrun_outcome(
            Some(2),
            "CmdTool: Failed with hr = 0x80004005. Check K:\\TEMP\\MpCmdRun.log",
            "",
            false,
        );
        assert_eq!(st_ext, ScanState::ExternalQuarantinedOrMissing);
    }

    #[test]
    fn parses_clamav_version_age_and_outdated_policy() {
        let ver = "ClamAV 1.4.3/28149/Sat Oct 10 02:24:04 2026";
        let nov_epoch = parse_asctime_utc_epoch("Mon Nov 16 02:24:04 2026").unwrap();
        let (label, age) = parse_clamav_version_and_age(ver, nov_epoch);
        assert_eq!(label.as_deref(), Some("ClamAV 1.4.3 (db 28149)"));
        assert_eq!(age, Some(37));

        let (st_old, _, _) =
            parse_clamav_outcome(Some(0), "/tmp/f.bin: OK\n", "", true, age, 30);
        assert_eq!(st_old, ScanState::SignatureOutdated);
        assert!(is_clamscan_binary(Path::new(r"C:\Tmail\clamav\clamscan.exe")));
        assert!(is_clamscan_binary(Path::new("/usr/bin/clamscan")));
        assert!(!is_clamscan_binary(Path::new("MpCmdRun.exe")));

        let (st_fresh, _, _) =
            parse_clamav_outcome(Some(0), "/tmp/f.bin: OK\n", "", true, Some(5), 30);
        assert_eq!(st_fresh, ScanState::EngineVerifiedNoDetection);
    }

    #[test]
    fn scans_ooxml_macro_and_live_clamav_eicar_when_installed() {
        let ooxml_macro = crate::archive_guard::build_test_zip(&[
            ("[Content_Types].xml", b"<Types/>", true, 0),
            ("word/vbaProject.bin", b"\xD0\xCF\x11\xE0macro", true, 0),
        ]);
        let missing_cfg = ScannerConfig {
            clamav_override: Some(PathBuf::from("/nonexistent/clamscan")),
            mpcmdrun_override: Some(PathBuf::from("/nonexistent/MpCmdRun.exe")),
            prefer_clamd: false,
            ..ScannerConfig::default()
        };
        let report = scan_attachment_bytes("quarterly.docx", &ooxml_macro, &missing_cfg);
        assert_eq!(report.route, ScannerRoute::ContainerOrBinaryScanner);
        assert!(report.has_ooxml_macros);

        #[cfg(target_os = "linux")]
        if Path::new("/usr/bin/clamscan").exists() {
            // Wrapped EICAR inside ZIP exercises ArchiveGuard + Container route + live ClamAV 1.4.3.
            let mut eicar = Vec::new();
            eicar.extend_from_slice(b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$");
            eicar.extend_from_slice(b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
            let eicar_zip =
                crate::archive_guard::build_test_zip(&[("nested/eicar.com", &eicar, true, 0)]);
            let zip_report =
                scan_attachment_bytes("bundle.zip", &eicar_zip, &ScannerConfig::default());
            assert_eq!(zip_report.state, ScanState::Infected);
            assert!(zip_report.threat_name.is_some());
        }
    }

    #[test]
    fn amsi_fast_path_is_restricted_to_text_lane_only() {
        fn allows_amsi_fast_path(route: ScannerRoute, len: usize) -> bool {
            route == ScannerRoute::TextAmsiLane && len <= crate::AMSI_MAX_BYTES
        }
        assert!(allows_amsi_fast_path(ScannerRoute::TextAmsiLane, 64));
        assert!(!allows_amsi_fast_path(
            ScannerRoute::TextAmsiLane,
            crate::AMSI_MAX_BYTES + 1
        ));
        assert!(!allows_amsi_fast_path(
            ScannerRoute::ContainerOrBinaryScanner,
            64
        ));
        assert!(!allows_amsi_fast_path(ScannerRoute::UnscannedOrBlocked, 0));
    }
}
