//! Signed auto-updater with strict-TLS HTTPS manifest retrieval,
//! `minisign` Ed25519 + SHA-256 verification, anti-downgrade (`release_seq` + SemVer),
//! `ManualUpdateCheck` ledger auditing, and atomic binary swap with automatic rollback.

use crate::http_wire::{HttpReadLimits, read_http_response};
use crate::minisign::verify_minisig_bytes;
use crate::tls::StrictTlsConnector;
use mail_core::EgressCategory;
use mail_core::ledger::OutboundLedgerEntry;
use mail_storage::db::MailDatabase;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cmp::Ordering as CmpOrdering;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;
use url::Url;

/// Current client release version & strictly monotonic anti-downgrade sequence.
pub const CURRENT_APP_VERSION: &str = "3.0.5";
pub const CURRENT_RELEASE_SEQ: u64 = 59;

const MAX_MANIFEST_BYTES: usize = 256 * 1024;
const MAX_SIG_BYTES: usize = 16 * 1024;
const MAX_ARTIFACT_BYTES: usize = 128 * 1024 * 1024;

/// Selects the recommended installer/package artifact for the current target OS.
pub fn select_platform_artifact(manifest: &UpdateManifestV1) -> Option<&UpdateArtifactEntry> {
    if cfg!(target_os = "windows") {
        manifest
            .artifacts
            .iter()
            .find(|a| a.platform == "windows-amd64" && a.filename.ends_with("setup.exe"))
            .or_else(|| {
                manifest
                    .artifacts
                    .iter()
                    .find(|a| a.platform.starts_with("windows"))
            })
    } else if cfg!(target_os = "linux") {
        manifest
            .artifacts
            .iter()
            .find(|a| a.platform == "linux-amd64" && a.filename.ends_with(".deb"))
            .or_else(|| {
                manifest
                    .artifacts
                    .iter()
                    .find(|a| a.platform.starts_with("linux"))
            })
    } else {
        None
    }
    .or_else(|| manifest.artifacts.first())
}

/// Signed update manifest schema (`tmail-v<ver>-manifest.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateManifestV1 {
    pub schema_version: u32,
    pub version: String,
    pub release_seq: u64,
    pub published_at_ms: i64,
    pub notes_summary: String,
    pub artifacts: Vec<UpdateArtifactEntry>,
}

/// Platform artifact descriptor inside [`UpdateManifestV1`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateArtifactEntry {
    pub platform: String,
    pub filename: String,
    pub download_url: String,
    pub signature_url: String,
    pub sha256_hex: String,
    pub size_bytes: u64,
}

/// Outcome of verifying a signed remote update manifest against the installed build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateCheckVerdict {
    UpToDate {
        current_version: String,
        current_seq: u64,
    },
    UpdateAvailable {
        manifest: UpdateManifestV1,
        trusted_comment: String,
    },
}

/// Receipt emitted after attempting an atomic binary swap + post-swap health check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateApplyReceipt {
    pub target_path: PathBuf,
    pub rolled_back: bool,
}

/// Verifies `manifest_bytes` against `sig_text` + `pub_key_text` and enforces
/// `schema_version == 1` plus strict `release_seq` & SemVer anti-downgrade checks.
pub fn parse_and_verify_manifest(
    pub_key_text: &str,
    manifest_bytes: &[u8],
    sig_text: &str,
    current_version: &str,
    current_seq: u64,
) -> Result<UpdateCheckVerdict, String> {
    let trusted_comment = verify_minisig_bytes(pub_key_text, sig_text, manifest_bytes)?;
    let manifest: UpdateManifestV1 = serde_json::from_slice(manifest_bytes)
        .map_err(|e| format!("parse update manifest JSON failed: {e}"))?;

    if manifest.schema_version != 1 {
        return Err(format!(
            "unsupported update manifest schema_version {}",
            manifest.schema_version
        ));
    }
    if manifest.version.trim().is_empty() {
        return Err("update manifest missing version".to_owned());
    }

    let semver_cmp = compare_semver(&manifest.version, current_version)?;
    if manifest.release_seq < current_seq {
        return Err(format!(
            "anti-downgrade blocked manifest release_seq {} (< current {})",
            manifest.release_seq, current_seq
        ));
    }
    if manifest.release_seq == current_seq {
        if semver_cmp == CmpOrdering::Less {
            return Err(format!(
                "anti-downgrade blocked version {} (< current {})",
                manifest.version, current_version
            ));
        }
        return Ok(UpdateCheckVerdict::UpToDate {
            current_version: current_version.to_owned(),
            current_seq,
        });
    }

    if semver_cmp != CmpOrdering::Greater {
        return Err(format!(
            "anti-downgrade blocked non-newer version `{}` (current `{current_version}`) despite release_seq {}",
            manifest.version, manifest.release_seq
        ));
    }

    Ok(UpdateCheckVerdict::UpdateAvailable {
        manifest,
        trusted_comment,
    })
}

/// Fetches a signed manifest (`<manifest_url>` and `<manifest_url>.minisig`) over strict TLS,
/// logs an explicit [`EgressCategory::ManualUpdateCheck`] ledger entry, and verifies anti-downgrade.
#[allow(clippy::too_many_arguments)]
pub fn check_for_updates_https(
    db: &MailDatabase,
    connector: &StrictTlsConnector,
    manifest_url: &str,
    pub_key_text: &str,
    current_version: &str,
    current_seq: u64,
    timeout: Duration,
    now_ms: i64,
) -> Result<UpdateCheckVerdict, String> {
    let trimmed = manifest_url.trim();
    if trimmed.is_empty() {
        return Err("Update manifest URL is empty".to_owned());
    }
    let sig_url = format!("{trimmed}.minisig");

    let (host, manifest_bytes, sent1) =
        match fetch_https_bytes(connector, trimmed, MAX_MANIFEST_BYTES, timeout) {
            Ok(v) => v,
            Err(e) => {
                let _ = db.record_ledger_entry(&OutboundLedgerEntry {
                    id: 0,
                    timestamp_ms: now_ms,
                    category: EgressCategory::ManualUpdateCheck,
                    target_host: e.host,
                    reason: format!("Update manifest check failed: {}", e.message),
                    bytes_sent: e.bytes_sent,
                    allowed: false,
                });
                return Err(e.message);
            }
        };
    let (_, sig_bytes, sent2) =
        match fetch_https_bytes(connector, &sig_url, MAX_SIG_BYTES, timeout) {
            Ok(v) => v,
            Err(e) => {
                let _ = db.record_ledger_entry(&OutboundLedgerEntry {
                    id: 0,
                    timestamp_ms: now_ms,
                    category: EgressCategory::ManualUpdateCheck,
                    target_host: host,
                    reason: format!("Update manifest signature fetch failed: {}", e.message),
                    bytes_sent: sent1 + e.bytes_sent,
                    allowed: false,
                });
                return Err(e.message);
            }
        };
    let _ = db.record_ledger_entry(&OutboundLedgerEntry {
        id: 0,
        timestamp_ms: now_ms,
        category: EgressCategory::ManualUpdateCheck,
        target_host: host,
        reason: format!("Signed update manifest check ({trimmed})"),
        bytes_sent: sent1 + sent2,
        allowed: true,
    });
    let sig_text = String::from_utf8(sig_bytes)
        .map_err(|_| "update manifest signature is not valid UTF-8".to_owned())?;

    parse_and_verify_manifest(
        pub_key_text,
        &manifest_bytes,
        &sig_text,
        current_version,
        current_seq,
    )
}

/// Verifies both SHA-256 digest and Ed25519 `.minisig` signature of a downloaded update payload.
pub fn verify_downloaded_artifact(
    pub_key_text: &str,
    expected_sha256_hex: &str,
    payload: &[u8],
    sig_text: &str,
) -> Result<String, String> {
    let actual_hex: String = Sha256::digest(payload)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let expected_norm = expected_sha256_hex.trim().to_ascii_lowercase();
    if actual_hex != expected_norm {
        return Err(format!(
            "update artifact SHA-256 mismatch: expected {expected_norm}, got {actual_hex}"
        ));
    }
    verify_minisig_bytes(pub_key_text, sig_text, payload)
}

/// Downloads an update artifact and its `.minisig` signature over strict TLS, logs an explicit
/// `ManualUpdateCheck` ledger entry, and writes to `dest_dir` only after SHA-256 + Ed25519 pass.
pub fn download_and_verify_artifact_https(
    db: &MailDatabase,
    connector: &StrictTlsConnector,
    artifact: &UpdateArtifactEntry,
    pub_key_text: &str,
    dest_dir: &Path,
    timeout: Duration,
    now_ms: i64,
) -> Result<PathBuf, String> {
    let safe_name = mail_core::presentation::sanitize_suggested_filename(&artifact.filename);
    let (host, payload_bytes, sent1) = match fetch_https_bytes(
        connector,
        artifact.download_url.trim(),
        MAX_ARTIFACT_BYTES,
        timeout,
    ) {
        Ok(v) => v,
        Err(e) => {
            let _ = db.record_ledger_entry(&OutboundLedgerEntry {
                id: 0,
                timestamp_ms: now_ms,
                category: EgressCategory::ManualUpdateCheck,
                target_host: e.host,
                reason: format!("Update artifact download failed ({safe_name}): {}", e.message),
                bytes_sent: e.bytes_sent,
                allowed: false,
            });
            return Err(e.message);
        }
    };
    let (_, sig_bytes, sent2) = match fetch_https_bytes(
        connector,
        artifact.signature_url.trim(),
        MAX_SIG_BYTES,
        timeout,
    ) {
        Ok(v) => v,
        Err(e) => {
            let _ = db.record_ledger_entry(&OutboundLedgerEntry {
                id: 0,
                timestamp_ms: now_ms,
                category: EgressCategory::ManualUpdateCheck,
                target_host: host,
                reason: format!("Update artifact signature fetch failed ({safe_name}): {}", e.message),
                bytes_sent: sent1 + e.bytes_sent,
                allowed: false,
            });
            return Err(e.message);
        }
    };
    let _ = db.record_ledger_entry(&OutboundLedgerEntry {
        id: 0,
        timestamp_ms: now_ms,
        category: EgressCategory::ManualUpdateCheck,
        target_host: host,
        reason: format!("Download & verify update artifact ({safe_name})"),
        bytes_sent: sent1 + sent2,
        allowed: true,
    });
    let sig_text = String::from_utf8(sig_bytes)
        .map_err(|_| "update artifact signature is not valid UTF-8".to_owned())?;

    verify_downloaded_artifact(pub_key_text, &artifact.sha256_hex, &payload_bytes, &sig_text)?;

    fs::create_dir_all(dest_dir)
        .map_err(|e| format!("create update target dir {} failed: {e}", dest_dir.display()))?;
    let artifact_path = dest_dir.join(&safe_name);
    let sig_path = dest_dir.join(format!("{safe_name}.minisig"));
    fs::write(&artifact_path, &payload_bytes)
        .map_err(|e| format!("write verified update artifact failed: {e}"))?;
    fs::write(&sig_path, sig_text.as_bytes())
        .map_err(|e| format!("write verified update signature failed: {e}"))?;
    Ok(artifact_path)
}

/// Atomically swaps `target_bin` with `staged_new_bin`, runs `health_check(target_bin)`,
/// and rolls back to the preserved `.bak` binary if `health_check` fails.
pub fn apply_binary_update_with_rollback<F>(
    target_bin: &Path,
    staged_new_bin: &Path,
    health_check: F,
) -> Result<UpdateApplyReceipt, String>
where
    F: FnOnce(&Path) -> Result<(), String>,
{
    if !target_bin.exists() {
        return Err(format!(
            "target executable does not exist: {}",
            target_bin.display()
        ));
    }
    if !staged_new_bin.exists() {
        return Err(format!(
            "staged update binary does not exist: {}",
            staged_new_bin.display()
        ));
    }

    let backup_path = backup_path_for(target_bin);
    if backup_path.exists() {
        let _ = fs::remove_file(&backup_path);
    }

    fs::rename(target_bin, &backup_path)
        .map_err(|e| format!("backup current binary failed: {e}"))?;

    if let Err(copy_err) = install_staged_binary(staged_new_bin, target_bin) {
        let _ = fs::rename(&backup_path, target_bin);
        return Err(format!(
            "install staged binary failed (restored backup): {copy_err}"
        ));
    }

    match health_check(target_bin) {
        Ok(()) => {
            let _ = fs::remove_file(&backup_path);
            Ok(UpdateApplyReceipt {
                target_path: target_bin.to_path_buf(),
                rolled_back: false,
            })
        }
        Err(hc_err) => {
            let _ = fs::remove_file(target_bin);
            if let Err(rb_err) = fs::rename(&backup_path, target_bin) {
                return Err(format!(
                    "health check failed ({hc_err}) AND rollback failed ({rb_err}); backup remains at {}",
                    backup_path.display()
                ));
            }
            Err(format!(
                "update health check failed (rolled back cleanly): {hc_err}"
            ))
        }
    }
}

fn backup_path_for(target_bin: &Path) -> PathBuf {
    let mut os = target_bin.as_os_str().to_os_string();
    os.push(".bak");
    PathBuf::from(os)
}

fn install_staged_binary(staged: &Path, target: &Path) -> Result<(), String> {
    if fs::rename(staged, target).is_err() {
        fs::copy(staged, target).map_err(|e| format!("copy staged binary failed: {e}"))?;
        let _ = fs::remove_file(staged);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(target, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod 0755 updated binary failed: {e}"))?;
    }
    Ok(())
}

struct UpdateHttpErr {
    host: String,
    bytes_sent: u64,
    message: String,
}

fn fetch_https_bytes(
    connector: &StrictTlsConnector,
    raw_url: &str,
    max_bytes: usize,
    timeout: Duration,
) -> Result<(String, Vec<u8>, u64), UpdateHttpErr> {
    let url = Url::parse(raw_url).map_err(|e| UpdateHttpErr {
        host: "invalid-update-url".to_owned(),
        bytes_sent: 0,
        message: format!("invalid update URL `{raw_url}`: {e}"),
    })?;
    let host = url
        .host_str()
        .ok_or_else(|| UpdateHttpErr {
            host: "invalid-update-url".to_owned(),
            bytes_sent: 0,
            message: "update URL missing host".to_owned(),
        })?
        .to_owned();
    if url.scheme() != "https" {
        return Err(UpdateHttpErr {
            host,
            bytes_sent: 0,
            message: "update URLs must strictly use https://".to_owned(),
        });
    }
    let port = url.port_or_known_default().unwrap_or(443);
    let mut path = if url.path().is_empty() {
        "/".to_owned()
    } else {
        url.path().to_owned()
    };
    if let Some(q) = url.query() {
        path.push('?');
        path.push_str(q);
    }

    let mut tls = connector
        .connect_implicit_tls(&host, port, timeout)
        .map_err(|message| UpdateHttpErr {
            host: host.clone(),
            bytes_sent: 0,
            message,
        })?;
    let host_hdr = if port == 443 {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nAccept: application/json, text/plain, */*\r\nConnection: close\r\n\r\n"
    );
    if let Err(e) = tls.write_all(req.as_bytes()).and_then(|_| tls.flush()) {
        return Err(UpdateHttpErr {
            host,
            bytes_sent: 0,
            message: format!("write HTTPS update request failed: {e}"),
        });
    }
    let bytes_sent = req.len() as u64;
    let limits = HttpReadLimits::new(max_bytes, timeout);
    let resp = read_http_response(&mut tls, &limits).map_err(|e| UpdateHttpErr {
        host: host.clone(),
        bytes_sent,
        message: format!("read HTTPS update response failed: {e}"),
    })?;
    if resp.status != 200 {
        return Err(UpdateHttpErr {
            host,
            bytes_sent,
            message: format!("HTTPS update endpoint returned HTTP {}", resp.status),
        });
    }
    if resp.body.len() > max_bytes {
        return Err(UpdateHttpErr {
            host,
            bytes_sent,
            message: "update payload exceeded maximum allowed byte limit".to_owned(),
        });
    }
    Ok((host, resp.body, bytes_sent))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedSemver {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Vec<PreId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PreId {
    Num(u64),
    Alpha(String),
}

fn parse_semver(raw: &str) -> Result<ParsedSemver, String> {
    let trimmed = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
    let no_build = trimmed.split('+').next().unwrap_or(trimmed);
    let (core, pre_str) = match no_build.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (no_build, None),
    };
    let nums: Vec<&str> = core.split('.').collect();
    if nums.len() != 3 {
        return Err(format!("invalid SemVer `{raw}`"));
    }
    let major = nums[0]
        .parse::<u64>()
        .map_err(|_| format!("invalid SemVer major `{raw}`"))?;
    let minor = nums[1]
        .parse::<u64>()
        .map_err(|_| format!("invalid SemVer minor `{raw}`"))?;
    let patch = nums[2]
        .parse::<u64>()
        .map_err(|_| format!("invalid SemVer patch `{raw}`"))?;

    let mut pre = Vec::new();
    if let Some(p) = pre_str {
        if p.is_empty() {
            return Err(format!("empty SemVer pre-release `{raw}`"));
        }
        for part in p.split('.') {
            if part.is_empty() {
                return Err(format!("empty SemVer pre-release segment `{raw}`"));
            }
            if part.chars().all(|c| c.is_ascii_digit()) {
                pre.push(PreId::Num(
                    part.parse::<u64>()
                        .map_err(|_| format!("invalid pre-release number `{raw}`"))?,
                ));
            } else {
                pre.push(PreId::Alpha(part.to_owned()));
            }
        }
    }
    Ok(ParsedSemver {
        major,
        minor,
        patch,
        pre,
    })
}

fn compare_semver(candidate: &str, current: &str) -> Result<CmpOrdering, String> {
    let a = parse_semver(candidate)?;
    let b = parse_semver(current)?;
    let core_cmp = (a.major, a.minor, a.patch).cmp(&(b.major, b.minor, b.patch));
    if core_cmp != CmpOrdering::Equal {
        return Ok(core_cmp);
    }
    match (a.pre.is_empty(), b.pre.is_empty()) {
        (true, true) => Ok(CmpOrdering::Equal),
        (true, false) => Ok(CmpOrdering::Greater),
        (false, true) => Ok(CmpOrdering::Less),
        (false, false) => {
            for (pa, pb) in a.pre.iter().zip(b.pre.iter()) {
                let ord = match (pa, pb) {
                    (PreId::Num(x), PreId::Num(y)) => x.cmp(y),
                    (PreId::Num(_), PreId::Alpha(_)) => CmpOrdering::Less,
                    (PreId::Alpha(_), PreId::Num(_)) => CmpOrdering::Greater,
                    (PreId::Alpha(x), PreId::Alpha(y)) => x.cmp(y),
                };
                if ord != CmpOrdering::Equal {
                    return Ok(ord);
                }
            }
            Ok(a.pre.len().cmp(&b.pre.len()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::minisign::SIG_ALG_ED;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64;
    use mail_storage::crypto::SecretKey;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};
    use std::io::Read;
    use std::net::TcpListener;
    use std::sync::Arc;

    fn test_keypair() -> (String, [u8; 8], Ed25519KeyPair) {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let key_id = [0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44];
        let mut pub_payload = Vec::with_capacity(42);
        pub_payload.extend_from_slice(&SIG_ALG_ED);
        pub_payload.extend_from_slice(&key_id);
        pub_payload.extend_from_slice(pair.public_key().as_ref());
        let pub_text = format!(
            "untrusted comment: test minisign key\n{}\n",
            B64.encode(&pub_payload)
        );
        (pub_text, key_id, pair)
    }

    fn sign_bytes(key_id: &[u8; 8], pair: &Ed25519KeyPair, data: &[u8], file_label: &str) -> String {
        let sig = pair.sign(data);
        let mut sig_payload = Vec::with_capacity(74);
        sig_payload.extend_from_slice(&SIG_ALG_ED);
        sig_payload.extend_from_slice(key_id);
        sig_payload.extend_from_slice(sig.as_ref());
        let trusted = format!("timestamp:1797487000\tfile:{file_label}");
        let mut gmsg = Vec::with_capacity(64 + trusted.len());
        gmsg.extend_from_slice(sig.as_ref());
        gmsg.extend_from_slice(trusted.as_bytes());
        let gsig = pair.sign(&gmsg);
        format!(
            "untrusted comment: test sig\n{}\ntrusted comment: {trusted}\n{}\n",
            B64.encode(&sig_payload),
            B64.encode(gsig.as_ref())
        )
    }

    #[test]
    fn verifies_signed_manifest_enforces_antidowngrade_and_checks_artifact_sha_and_sig() {
        let (pub_text, key_id, pair) = test_keypair();
        let artifact_bytes = b"tmail-binary-payload-v1.0.1";
        let artifact_sig = sign_bytes(&key_id, &pair, artifact_bytes, "tmail-desktop");
        let sha: String = Sha256::digest(artifact_bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        let manifest = UpdateManifestV1 {
            schema_version: 1,
            version: "1.0.1".to_owned(),
            release_seq: 10,
            published_at_ms: 1_797_487_000_000,
            notes_summary: "Security & perf update".to_owned(),
            artifacts: vec![UpdateArtifactEntry {
                platform: "linux-amd64".to_owned(),
                filename: "tmail-desktop".to_owned(),
                download_url: "https://updates.example.invalid/tmail".to_owned(),
                signature_url: "https://updates.example.invalid/tmail.minisig".to_owned(),
                sha256_hex: sha.clone(),
                size_bytes: artifact_bytes.len() as u64,
            }],
        };
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
        let manifest_sig = sign_bytes(&key_id, &pair, &manifest_bytes, "manifest.json");

        // 1. Valid upgrade accepted
        let verdict = parse_and_verify_manifest(
            &pub_text,
            &manifest_bytes,
            &manifest_sig,
            "0.1.0-rc3",
            3,
        )
        .expect("valid upgrade");
        assert!(matches!(verdict, UpdateCheckVerdict::UpdateAvailable { .. }));

        // 2. Tampered manifest rejected
        let mut tampered = manifest_bytes.clone();
        tampered[0] = b' ';
        assert!(
            parse_and_verify_manifest(&pub_text, &tampered, &manifest_sig, "0.1.0-rc3", 3).is_err()
        );

        // 3. Anti-downgrade blocks lower release_seq or lower SemVer even with higher seq
        assert!(
            parse_and_verify_manifest(&pub_text, &manifest_bytes, &manifest_sig, "1.0.2", 12)
                .is_err()
        );
        assert!(
            parse_and_verify_manifest(&pub_text, &manifest_bytes, &manifest_sig, "1.0.2", 9)
                .is_err()
        );

        // 4. Artifact verification validates both SHA-256 and Ed25519 signature
        assert!(verify_downloaded_artifact(&pub_text, &sha, artifact_bytes, &artifact_sig).is_ok());
        assert!(
            verify_downloaded_artifact(&pub_text, &"00".repeat(32), artifact_bytes, &artifact_sig)
                .is_err()
        );
    }

    #[test]
    fn https_update_check_logs_manual_update_check_ledger_and_rolls_back_failed_swap() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let mut roots = RootCertStore::empty();
        roots.add(cert_der.clone()).unwrap();
        #[allow(deprecated)]
        let prov = Arc::new(rustls::crypto::ring::default_provider());
        let srv_cfg = Arc::new(
            ServerConfig::builder_with_provider(prov)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der], key_der.into())
                .unwrap(),
        );

        let (pub_text, key_id, pair) = test_keypair();
        let manifest = UpdateManifestV1 {
            schema_version: 1,
            version: "0.1.0-rc4".to_owned(),
            release_seq: 4,
            published_at_ms: 1_797_487_100_000,
            notes_summary: "RC4 fixes".to_owned(),
            artifacts: Vec::new(),
        };
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
        let manifest_sig = sign_bytes(&key_id, &pair, &manifest_bytes, "manifest.json");

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let m_bytes = manifest_bytes.clone();
        let s_bytes = manifest_sig.into_bytes();
        let srv1_cfg = Arc::clone(&srv_cfg);
        let srv_handle = std::thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((sock, _)) = listener.accept() {
                    let conn = ServerConnection::new(Arc::clone(&srv1_cfg)).unwrap();
                    let mut tls = StreamOwned::new(conn, sock);
                    let mut buf = [0u8; 2048];
                    let n = tls.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = if req.contains(".minisig") {
                        &s_bytes
                    } else {
                        &m_bytes
                    };
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = tls.write_all(head.as_bytes());
                    let _ = tls.write_all(body);
                    let _ = tls.flush();
                }
            }
        });

        let dir = std::env::temp_dir().join(format!("tmail-upd-test-{}", uuid::Uuid::new_v4()));
        let db = MailDatabase::open_encrypted(&dir.join("upd.db"), &SecretKey::random().unwrap())
            .unwrap();
        let connector = StrictTlsConnector::with_custom_root_store(Arc::new(roots)).unwrap();
        let url = format!("https://localhost:{port}/tmail-manifest.json");

        let verdict = check_for_updates_https(
            &db,
            &connector,
            &url,
            &pub_text,
            "0.1.0-rc3",
            3,
            Duration::from_secs(3),
            50_000,
        )
        .expect("https update check");
        assert!(matches!(
            verdict,
            UpdateCheckVerdict::UpdateAvailable {
                manifest: UpdateManifestV1 { release_seq: 4, .. },
                ..
            }
        ));
        let ledger = db.recent_ledger_entries(10).unwrap();
        assert_eq!(ledger.len(), 1);
        assert_eq!(ledger[0].category, EgressCategory::ManualUpdateCheck);
        let _ = srv_handle.join();

        // Atomic swap + automatic rollback on health-check failure
        let target_bin = dir.join("tmail-desktop");
        let staged_bad = dir.join("tmail-desktop.new");
        let staged_good = dir.join("tmail-desktop.good");
        fs::write(&target_bin, b"old-working-binary").unwrap();
        fs::write(&staged_bad, b"broken-new-binary").unwrap();
        fs::write(&staged_good, b"healthy-new-binary").unwrap();

        let err = apply_binary_update_with_rollback(&target_bin, &staged_bad, |p| {
            assert_eq!(fs::read(p).unwrap(), b"broken-new-binary");
            Err("simulated --self-check exit 1".to_owned())
        })
        .expect_err("failed health check must roll back");
        assert!(err.contains("rolled back cleanly"));
        assert_eq!(fs::read(&target_bin).unwrap(), b"old-working-binary");

        let ok = apply_binary_update_with_rollback(&target_bin, &staged_good, |p| {
            assert_eq!(fs::read(p).unwrap(), b"healthy-new-binary");
            Ok(())
        })
        .expect("healthy swap succeeds");
        assert!(!ok.rolled_back);
        assert_eq!(fs::read(&target_bin).unwrap(), b"healthy-new-binary");
        assert!(!backup_path_for(&target_bin).exists());

        // Download + SHA-256 + Ed25519 end-to-end HTTPS verification (and tamper rejection)
        let good_payload = b"tmail-v2.3.0-signed-installer-payload";
        let good_sig = sign_bytes(&key_id, &pair, good_payload, "tmail-setup.exe");
        let good_sha: String = Sha256::digest(good_payload)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let bad_payload = b"tmail-v2.3.0-tampered-payload";
        let srv2_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port2 = srv2_listener.local_addr().unwrap().port();
        let srv2_handle = std::thread::spawn(move || {
            for i in 0..4 {
                if let Ok((sock, _)) = srv2_listener.accept() {
                    let conn = ServerConnection::new(Arc::clone(&srv_cfg)).unwrap();
                    let mut tls = StreamOwned::new(conn, sock);
                    let mut buf = [0u8; 2048];
                    let n = tls.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body: &[u8] = if req.contains(".minisig") {
                        good_sig.as_bytes()
                    } else if i >= 2 {
                        bad_payload
                    } else {
                        good_payload
                    };
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = tls.write_all(head.as_bytes());
                    let _ = tls.write_all(body);
                    let _ = tls.flush();
                }
            }
        });
        let art = UpdateArtifactEntry {
            platform: "windows-amd64".to_owned(),
            filename: "../evil/tmail-setup.exe".to_owned(),
            download_url: format!("https://localhost:{port2}/tmail-setup.exe"),
            signature_url: format!("https://localhost:{port2}/tmail-setup.exe.minisig"),
            sha256_hex: good_sha,
            size_bytes: good_payload.len() as u64,
        };
        let dl_dir = dir.join("downloads");
        let saved = download_and_verify_artifact_https(
            &db,
            &connector,
            &art,
            &pub_text,
            &dl_dir,
            Duration::from_secs(3),
            1234,
        )
        .expect("verified update download succeeds");
        assert_eq!(saved, dl_dir.join("eviltmail-setup.exe"));
        assert_eq!(fs::read(&saved).unwrap(), good_payload);

        let tamper_dir = dir.join("tamper-out");
        assert!(
            download_and_verify_artifact_https(
                &db,
                &connector,
                &art,
                &pub_text,
                &tamper_dir,
                Duration::from_secs(3),
                1235,
            )
            .is_err()
        );
        assert!(!tamper_dir.exists(), "tampered payload must never write to disk");
        let _ = srv2_handle.join();

        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }
}
