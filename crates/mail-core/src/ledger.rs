//! Network egress audit ledger and built-in provider trust capability table.

use crate::EgressCategory;
use serde::{Deserialize, Serialize};

/// Single persisted audit entry in the client's 5-category network egress ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundLedgerEntry {
    pub id: i64,
    pub timestamp_ms: i64,
    pub category: EgressCategory,
    pub target_host: String,
    pub reason: String,
    pub bytes_sent: u64,
    pub allowed: bool,
}

/// How an outbound mail provider handles Sent folder storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SentArchiveBehavior {
    AutoArchivedByServer,
    AppendToSent,
}

/// Trusted capability profile for known mail providers (`gmail`, `outlook`, `fastmail`, `generic`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderTrustProfile {
    pub provider_id: &'static str,
    pub auto_strips_forged_auth_results: bool,
    pub trusted_authserv_ids: &'static [&'static str],
    pub sent_behavior: SentArchiveBehavior,
}

/// Looks up the built-in capability profile for a provider identifier.
pub fn provider_profile_for(provider_id: &str) -> ProviderTrustProfile {
    match provider_id.to_ascii_lowercase().as_str() {
        "gmail" => ProviderTrustProfile {
            provider_id: "gmail",
            auto_strips_forged_auth_results: true,
            trusted_authserv_ids: &["mx.google.com"],
            sent_behavior: SentArchiveBehavior::AutoArchivedByServer,
        },
        "outlook" => ProviderTrustProfile {
            provider_id: "outlook",
            auto_strips_forged_auth_results: true,
            trusted_authserv_ids: &["protection.outlook.com", "outlook.com"],
            sent_behavior: SentArchiveBehavior::AutoArchivedByServer,
        },
        "fastmail" => ProviderTrustProfile {
            provider_id: "fastmail",
            auto_strips_forged_auth_results: true,
            trusted_authserv_ids: &["fastmail.com", "messagingengine.com"],
            sent_behavior: SentArchiveBehavior::AutoArchivedByServer,
        },
        "qq" => ProviderTrustProfile {
            provider_id: "qq",
            auto_strips_forged_auth_results: false,
            trusted_authserv_ids: &[],
            sent_behavior: SentArchiveBehavior::AppendToSent,
        },
        "netease163" | "163" => ProviderTrustProfile {
            provider_id: "netease163",
            auto_strips_forged_auth_results: false,
            trusted_authserv_ids: &[],
            sent_behavior: SentArchiveBehavior::AppendToSent,
        },
        _ => ProviderTrustProfile {
            provider_id: "generic",
            auto_strips_forged_auth_results: false,
            trusted_authserv_ids: &[],
            sent_behavior: SentArchiveBehavior::AppendToSent,
        },
    }
}

/// Built-in default IMAP/SMTP endpoint preset for common email providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderEndpointPreset {
    pub provider_id: &'static str,
    pub display_name: &'static str,
    pub imap_host: &'static str,
    pub imap_port: u16,
    pub smtp_host: &'static str,
    pub smtp_port: u16,
    pub supports_oauth2: bool,
}

/// Returns default IMAP/SMTP hosts & ports for onboarding wizards.
pub fn provider_preset_for(provider_id: &str) -> ProviderEndpointPreset {
    match provider_id.to_ascii_lowercase().as_str() {
        "gmail" => ProviderEndpointPreset {
            provider_id: "gmail",
            display_name: "Gmail",
            imap_host: "imap.gmail.com",
            imap_port: 993,
            smtp_host: "smtp.gmail.com",
            smtp_port: 465,
            supports_oauth2: true,
        },
        "outlook" => ProviderEndpointPreset {
            provider_id: "outlook",
            display_name: "Outlook / Microsoft 365",
            imap_host: "outlook.office365.com",
            imap_port: 993,
            smtp_host: "smtp.office365.com",
            smtp_port: 587,
            supports_oauth2: true,
        },
        "fastmail" => ProviderEndpointPreset {
            provider_id: "fastmail",
            display_name: "Fastmail",
            imap_host: "imap.fastmail.com",
            imap_port: 993,
            smtp_host: "smtp.fastmail.com",
            smtp_port: 465,
            supports_oauth2: false,
        },
        "qq" => ProviderEndpointPreset {
            provider_id: "qq",
            display_name: "QQ Mail",
            imap_host: "imap.qq.com",
            imap_port: 993,
            smtp_host: "smtp.qq.com",
            smtp_port: 465,
            supports_oauth2: false,
        },
        "netease163" | "163" => ProviderEndpointPreset {
            provider_id: "netease163",
            display_name: "163 Mail",
            imap_host: "imap.163.com",
            imap_port: 993,
            smtp_host: "smtp.163.com",
            smtp_port: 465,
            supports_oauth2: false,
        },
        _ => ProviderEndpointPreset {
            provider_id: "generic",
            display_name: "Custom IMAP / SMTP",
            imap_host: "mail.example.invalid",
            imap_port: 993,
            smtp_host: "smtp.example.invalid",
            smtp_port: 465,
            supports_oauth2: false,
        },
    }
}

/// Evaluation verdict for an inbound `Authentication-Results` header under provider policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthResultsVerdict {
    Verified {
        authserv_id: String,
        spf_pass: bool,
        dkim_pass: bool,
        dmarc_pass: bool,
    },
    FailedDmarc {
        authserv_id: String,
        spf_pass: bool,
        dkim_pass: bool,
    },
    UnverifiedServer {
        reason: &'static str,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_whitelist_separates_trusted_and_generic_servers() {
        let gmail = provider_profile_for("Gmail");
        assert!(gmail.auto_strips_forged_auth_results);
        assert_eq!(gmail.sent_behavior, SentArchiveBehavior::AutoArchivedByServer);

        let custom = provider_profile_for("mail.selfhosted.invalid");
        assert!(!custom.auto_strips_forged_auth_results);
        assert!(custom.trusted_authserv_ids.is_empty());
        assert_eq!(custom.sent_behavior, SentArchiveBehavior::AppendToSent);
    }
}
