//! Provider-specific protocol policies for outbound mail handling.

#![forbid(unsafe_code)]

pub mod auth_results;
pub mod backup_backends;
pub mod bulk_sync;
pub mod clamav_installer;
pub mod composer;
pub mod dkim;
pub mod http_wire;
pub mod imap_wire;
pub mod import;
pub mod jmap;
pub mod minisign;
pub mod multi_sync;
pub mod network;
pub mod oauth2;
pub mod outbound_builder;
pub mod pim;
pub mod privacy_proxy;
pub mod send_worker;
pub mod smtp_wire;
pub mod sync_engine;
pub mod thunderbird_import;
pub mod tls;
pub mod updater;
pub mod utf7;

#[cfg(test)]
mod integration_tls_tests;

/// How a provider records messages sent through SMTP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderSentPolicy {
    /// Server automatically files sent mail; appending would duplicate it.
    AutoArchivedByServer,
    /// Client must append sent mail to the Sent folder.
    AppendToSent,
}

/// Default sent policy for a provider id (matched case-insensitively).
pub fn default_sent_policy(provider_id: &str) -> ProviderSentPolicy {
    match provider_id.to_ascii_lowercase().as_str() {
        "gmail" | "outlook" | "fastmail" => ProviderSentPolicy::AutoArchivedByServer,
        _ => ProviderSentPolicy::AppendToSent,
    }
}

/// Header and metadata hygiene applied to anonymized outbound messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnonymousOutboundPolicy {
    /// Rewrite `Date` to UTC so no local timezone leaks.
    pub utc_date: bool,
    /// Remove `X-Mailer` and similar identification headers.
    pub strip_x_mailer: bool,
    /// Strip EXIF metadata from attached images.
    pub strip_image_exif: bool,
}

impl Default for AnonymousOutboundPolicy {
    fn default() -> Self {
        Self {
            utc_date: true,
            strip_x_mailer: true,
            strip_image_exif: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_providers_auto_archive() {
        for id in ["gmail", "outlook", "fastmail"] {
            assert_eq!(
                default_sent_policy(id),
                ProviderSentPolicy::AutoArchivedByServer
            );
        }
    }

    #[test]
    fn provider_match_is_case_insensitive() {
        assert_eq!(
            default_sent_policy("GMail"),
            ProviderSentPolicy::AutoArchivedByServer
        );
    }

    #[test]
    fn unknown_providers_append_to_sent() {
        assert_eq!(
            default_sent_policy("imap.example.com"),
            ProviderSentPolicy::AppendToSent
        );
    }

    #[test]
    fn default_anonymous_policy_enables_all_strips() {
        let policy = AnonymousOutboundPolicy::default();
        assert!(policy.utc_date);
        assert!(policy.strip_x_mailer);
        assert!(policy.strip_image_exif);
    }
}
