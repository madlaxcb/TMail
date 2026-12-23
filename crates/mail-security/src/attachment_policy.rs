//! Attachment execution, quarantine forensic export, HTML/SVG browser-block,
//! and forwarding security redlines (`rust_mail_client_plan_v1.5.md` §6.3).

use crate::scanner::sha256_hex;
use crate::{route_attachment, MagicFamily};
use mail_core::ScanState;
use std::path::{Path, PathBuf};

/// Permitted opening / saving decision for an email attachment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenPolicyDecision {
    /// `Infected` attachments cannot be opened or saved normally.
    BlockedInfected { reason: String },
    /// `.html` / `.htm` / `.svg` attachments must NEVER open in the system browser.
    SanitizedWorkerOrTextOnly { reason: String },
    /// Executables / installers / scripts cannot be auto-opened; require confirmation to save.
    SaveOnlyWithConfirmation { reason: String },
    /// Safe to save to disk or open after user intent.
    Allowed { caution: Option<String> },
}

/// Forwarding rule applied to existing attachments (`v1.5` §6.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardAttachmentDecision {
    /// `Infected` payloads are blocked from forwarding by default.
    BlockedInfected { reason: String },
    /// `EngineVerifiedNoDetection` may be forwarded normally.
    Allowed,
    /// `Suspicious` / `Unscanned` / degraded scans require explicit user confirmation.
    RequireConfirmation { state: ScanState, reason: String },
}

/// Receipt emitted after a gated forensic export from quarantine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForensicExportReceipt {
    pub exported_path: PathBuf,
    pub sha256_hex: String,
    pub byte_len: usize,
    pub display_filename: String,
}

const EXECUTABLE_EXTENSIONS: &[&str] = &[
    "exe", "msi", "msp", "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "wsh",
    "scr", "com", "pif", "cpl", "hta", "lnk", "reg", "sh", "bash", "zsh", "run", "appimage",
    "deb", "rpm", "dll", "sys", "drv",
];

/// Evaluates how an attachment may be opened or saved under §6.3 redlines.
pub fn evaluate_open_policy(
    filename: &str,
    bytes: &[u8],
    scan_state: ScanState,
) -> OpenPolicyDecision {
    if scan_state == ScanState::Infected {
        return OpenPolicyDecision::BlockedInfected {
            reason: "Infected attachment is quarantined; inspect in Security Center only"
                .to_owned(),
        };
    }

    let assessment = route_attachment(filename, bytes);
    let lower = filename.trim().to_ascii_lowercase();
    let ext = lower.rsplit_once('.').map(|(_, e)| e).unwrap_or("");

    if matches!(ext, "html" | "htm" | "xhtml" | "svg" | "svgz")
        || assessment.magic_family == MagicFamily::HtmlOrSvg
    {
        return OpenPolicyDecision::SanitizedWorkerOrTextOnly {
            reason: "HTML/SVG attachments are blocked from launching in external browsers; use Plain Text or sandboxed Worker preview".to_owned(),
        };
    }

    if matches!(
        assessment.magic_family,
        MagicFamily::PeExecutable | MagicFamily::ElfExecutable | MagicFamily::MachOExecutable
    ) || EXECUTABLE_EXTENSIONS.contains(&ext)
        || assessment.double_extension
    {
        return OpenPolicyDecision::SaveOnlyWithConfirmation {
            reason: format!(
                "Executable or script `{}` cannot be opened directly inside Tmail",
                filename
            ),
        };
    }

    if scan_state != ScanState::EngineVerifiedNoDetection {
        return OpenPolicyDecision::Allowed {
            caution: Some(format!(
                "Attachment status is {:?} (not engine-verified)",
                scan_state
            )),
        };
    }

    OpenPolicyDecision::Allowed { caution: None }
}

/// Evaluates whether an existing attachment may be forwarded in a new outbound mail.
pub fn evaluate_forward_policy(scan_state: ScanState) -> ForwardAttachmentDecision {
    match scan_state {
        ScanState::Infected => ForwardAttachmentDecision::BlockedInfected {
            reason: "Infected attachment is quarantined and blocked from forwarding".to_owned(),
        },
        ScanState::EngineVerifiedNoDetection => ForwardAttachmentDecision::Allowed,
        other => ForwardAttachmentDecision::RequireConfirmation {
            state: other,
            reason: format!(
                "Attachment scan state is `{other:?}` — confirm before forwarding"
            ),
        },
    }
}

/// Exports a quarantined object strictly in Forensic Mode with secondary confirmation,
/// verifying SHA-256 integrity, neutralizing executable extensions, stripping Bidi overrides,
/// appending `.quarantine`, and setting read-only permissions.
pub fn export_quarantined_forensic(
    dest_dir: &Path,
    original_filename: &str,
    plaintext_bytes: &[u8],
    expected_sha256_hex: &str,
    forensic_mode_unlocked: bool,
    secondary_confirmed: bool,
) -> Result<ForensicExportReceipt, String> {
    if !forensic_mode_unlocked || !secondary_confirmed {
        return Err(
            "Quarantine export blocked: Forensic Mode must be unlocked and confirmed twice"
                .to_owned(),
        );
    }
    if expected_sha256_hex.trim().is_empty() {
        return Err("Missing expected SHA-256 for quarantine integrity check".to_owned());
    }
    let actual_sha256 = sha256_hex(plaintext_bytes);
    if !actual_sha256.eq_ignore_ascii_case(expected_sha256_hex.trim()) {
        return Err(format!(
            "Quarantine SHA-256 mismatch before export (expected {expected_sha256_hex}, actual {actual_sha256})"
        ));
    }

    std::fs::create_dir_all(dest_dir)
        .map_err(|e| format!("create forensic export directory failed: {e}"))?;

    let safe_base = sanitize_forensic_filename(original_filename);
    let export_name = format!("{safe_base}.quarantine");
    let target_path = unique_dest_path(dest_dir, &export_name);

    std::fs::write(&target_path, plaintext_bytes)
        .map_err(|e| format!("write forensic export failed: {e}"))?;

    // Set strictly read-only permissions on the exported forensic artifact.
    let mut perms = std::fs::metadata(&target_path)
        .map_err(|e| format!("stat exported quarantine file failed: {e}"))?
        .permissions();
    perms.set_readonly(true);
    std::fs::set_permissions(&target_path, perms)
        .map_err(|e| format!("set read-only permissions failed: {e}"))?;

    Ok(ForensicExportReceipt {
        exported_path: target_path,
        sha256_hex: actual_sha256,
        byte_len: plaintext_bytes.len(),
        display_filename: export_name,
    })
}

fn sanitize_forensic_filename(raw: &str) -> String {
    let basename = raw.rsplit(['/', '\\']).next().unwrap_or("payload");
    let mut cleaned = String::with_capacity(basename.len());
    for ch in basename.chars() {
        if contains_bidi_control_char(ch) || ch.is_control() {
            continue;
        }
        // Defang all dots in executable extensions by converting `.` -> `_`
        match ch {
            '.' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => cleaned.push('_'),
            other => cleaned.push(other),
        }
    }
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() {
        "quarantined_artifact".to_owned()
    } else {
        trimmed.chars().take(80).collect()
    }
}

fn contains_bidi_control_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{061C}'
    )
}

fn unique_dest_path(dir: &Path, filename: &str) -> PathBuf {
    let first = dir.join(filename);
    if !first.exists() {
        return first;
    }
    for idx in 1..=999 {
        let candidate = dir.join(format!("{filename}.{idx}"));
        if !candidate.exists() {
            return candidate;
        }
    }
    dir.join(format!("{filename}.{}", uuid::Uuid::new_v4()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_and_svg_are_blocked_from_system_browser_and_infected_blocks_forward() {
        assert!(matches!(
            evaluate_open_policy(
                "invoice.html",
                b"<html><script>alert(1)</script></html>",
                ScanState::EngineVerifiedNoDetection
            ),
            OpenPolicyDecision::SanitizedWorkerOrTextOnly { .. }
        ));
        assert!(matches!(
            evaluate_open_policy(
                "diagram.svg",
                b"<svg onload='x()'></svg>",
                ScanState::EngineVerifiedNoDetection
            ),
            OpenPolicyDecision::SanitizedWorkerOrTextOnly { .. }
        ));
        assert!(matches!(
            evaluate_open_policy("setup.exe", b"MZ\x90\x00", ScanState::Unscanned),
            OpenPolicyDecision::SaveOnlyWithConfirmation { .. }
        ));
        assert!(matches!(
            evaluate_open_policy("bad.zip", b"PK\x03\x04", ScanState::Infected),
            OpenPolicyDecision::BlockedInfected { .. }
        ));

        assert!(matches!(
            evaluate_forward_policy(ScanState::Infected),
            ForwardAttachmentDecision::BlockedInfected { .. }
        ));
        assert_eq!(
            evaluate_forward_policy(ScanState::EngineVerifiedNoDetection),
            ForwardAttachmentDecision::Allowed
        );
        assert!(matches!(
            evaluate_forward_policy(ScanState::Suspicious),
            ForwardAttachmentDecision::RequireConfirmation { .. }
        ));
    }

    #[test]
    fn quarantine_export_enforces_forensic_gate_sha256_readonly_and_extension_defang() {
        let dir = std::env::temp_dir().join(format!("tmail-forensic-{}", uuid::Uuid::new_v4()));
        let bytes = b"quarantined-sample-bytes";
        let sha = sha256_hex(bytes);

        // Must fail without forensic unlock or second confirmation
        assert!(export_quarantined_forensic(&dir, "payload.exe", bytes, &sha, false, true).is_err());
        assert!(export_quarantined_forensic(&dir, "payload.exe", bytes, &sha, true, false).is_err());
        // Must fail on SHA-256 mismatch
        assert!(
            export_quarantined_forensic(&dir, "payload.exe", bytes, "0000", true, true).is_err()
        );

        let receipt = export_quarantined_forensic(
            &dir,
            "inv\u{202E}cod.exe",
            bytes,
            &sha,
            true,
            true,
        )
        .expect("forensic export");
        assert!(receipt.display_filename.ends_with(".quarantine"));
        assert!(!receipt.display_filename.contains(".exe."));
        assert!(!crate::contains_bidi_control(&receipt.display_filename));
        assert!(
            std::fs::metadata(&receipt.exported_path)
                .unwrap()
                .permissions()
                .readonly()
        );

        // Cleanup readonly file in test
        #[allow(clippy::permissions_set_readonly_false)]
        {
            let mut perms = std::fs::metadata(&receipt.exported_path).unwrap().permissions();
            perms.set_readonly(false);
            let _ = std::fs::set_permissions(&receipt.exported_path, perms);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
