//! Read-only Enterprise Policy engine loaded from `TMAIL_POLICY_FILE` or `<data_dir>/tmail-policy.toml`.
//!
//! Defaults are non-intrusive for personal users; when an enterprise TOML policy is present,
//! controls force E2EE for sensitive domains, lock remote-image loading, forbid forensic quarantine
//! export, and restrict outbound egress hosts.

use serde::{Deserialize, Serialize};
use std::path::Path;

fn default_max_attachment_mb() -> u32 {
    50
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnterprisePolicy {
    #[serde(default)]
    pub policy_source: Option<String>,
    #[serde(default)]
    pub lock_remote_content_blocked: bool,
    #[serde(default)]
    pub forbid_forensic_quarantine_export: bool,
    #[serde(default)]
    pub require_e2ee_for_domains: Vec<String>,
    #[serde(default)]
    pub allowed_egress_domains: Vec<String>,
    #[serde(default = "default_max_attachment_mb")]
    pub max_attachment_size_mb: u32,
}

impl Default for EnterprisePolicy {
    fn default() -> Self {
        Self {
            policy_source: None,
            lock_remote_content_blocked: false,
            forbid_forensic_quarantine_export: false,
            require_e2ee_for_domains: Vec::new(),
            allowed_egress_domains: Vec::new(),
            max_attachment_size_mb: default_max_attachment_mb(),
        }
    }
}

impl EnterprisePolicy {
    /// Parses an `EnterprisePolicy` from TOML text and records its source path/label.
    pub fn load_from_toml(toml_str: &str, source: Option<String>) -> Result<Self, String> {
        let mut parsed: Self = toml::from_str(toml_str)
            .map_err(|e| format!("invalid enterprise policy TOML: {e}"))?;
        parsed.policy_source = source;
        parsed.require_e2ee_for_domains = parsed
            .require_e2ee_for_domains
            .into_iter()
            .map(|d| d.trim().to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        parsed.allowed_egress_domains = parsed
            .allowed_egress_domains
            .into_iter()
            .map(|d| d.trim().to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        Ok(parsed)
    }

    /// Loads policy from `TMAIL_POLICY_FILE` env var or `<data_dir>/tmail-policy.toml`.
    /// Returns permissive personal defaults when no policy file is present.
    pub fn load_for_data_dir(data_dir: &Path) -> Self {
        let explicit = std::env::var_os("TMAIL_POLICY_FILE").map(std::path::PathBuf::from);
        let candidate = explicit
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| data_dir.join("tmail-policy.toml"));
        if !candidate.exists() {
            return Self::default();
        }
        let Ok(raw) = std::fs::read_to_string(&candidate) else {
            return Self::default();
        };
        Self::load_from_toml(&raw, Some(candidate.display().to_string())).unwrap_or_default()
    }

    /// Returns `true` when any enterprise restriction is active.
    pub fn is_active(&self) -> bool {
        self.policy_source.is_some()
            || self.lock_remote_content_blocked
            || self.forbid_forensic_quarantine_export
            || !self.require_e2ee_for_domains.is_empty()
            || !self.allowed_egress_domains.is_empty()
    }

    /// Returns the first matched domain requiring E2EE among recipient addresses, if any.
    pub fn requires_e2ee_for_recipients(&self, recipients: &[String]) -> Option<String> {
        if self.require_e2ee_for_domains.is_empty() {
            return None;
        }
        for rcpt in recipients {
            if let Some((_, dom)) = rcpt.trim().to_ascii_lowercase().split_once('@') {
                for req_dom in &self.require_e2ee_for_domains {
                    if dom == req_dom || dom.ends_with(&format!(".{req_dom}")) {
                        return Some(req_dom.clone());
                    }
                }
            }
        }
        None
    }

    /// Checks whether an outbound host is permitted by `allowed_egress_domains`.
    pub fn is_egress_host_allowed(&self, host: &str) -> bool {
        if self.allowed_egress_domains.is_empty() {
            return true;
        }
        let clean = host.trim().to_ascii_lowercase();
        if clean.is_empty() {
            return false;
        }
        self.allowed_egress_domains
            .iter()
            .any(|dom| clean == *dom || clean.ends_with(&format!(".{dom}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enterprise_policy_toml_enforces_e2ee_domains_and_egress_allowlist() {
        let raw = r#"
lock_remote_content_blocked = true
forbid_forensic_quarantine_export = true
require_e2ee_for_domains = ["Corp.Invalid", "secret.partner"]
allowed_egress_domains = ["cdn.corp.invalid"]
max_attachment_size_mb = 25
"#;
        let pol = EnterprisePolicy::load_from_toml(raw, Some("test-policy.toml".to_owned())).unwrap();
        assert!(pol.is_active());
        assert!(pol.lock_remote_content_blocked);
        assert!(pol.forbid_forensic_quarantine_export);
        assert_eq!(pol.max_attachment_size_mb, 25);

        assert_eq!(
            pol.requires_e2ee_for_recipients(&["alice@sub.corp.invalid".to_owned()]),
            Some("corp.invalid".to_owned())
        );
        assert_eq!(
            pol.requires_e2ee_for_recipients(&["bob@public.invalid".to_owned()]),
            None
        );
        assert!(pol.is_egress_host_allowed("img.cdn.corp.invalid"));
        assert!(!pol.is_egress_host_allowed("tracker.evil.invalid"));
    }
}
