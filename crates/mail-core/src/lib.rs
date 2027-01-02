//! Core shared domain types, tokens, presentation models, and IPC schemas.
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

pub mod app_log;
pub mod domain;
pub mod ipc;
pub mod ledger;
pub mod policy;
pub mod presentation;
pub mod threading;

/// Categories of outbound network egress tracked by the permission ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EgressCategory {
    /// Sending and receiving mail.
    MailTransport,
    /// Authentication token exchange.
    OAuth2,
    /// Fetching remote images through the privacy proxy.
    RemoteImageProxy,
    /// User-initiated DKIM DNS record checks.
    ManualDkimDns,
    /// User-initiated application update checks.
    ManualUpdateCheck,
    /// User-configured or scheduled encrypted backup to S3/WebDAV.
    CloudBackup,
    /// Custom/encrypted DNS (`PlainUdp`/`DoT`/`DoH`) queries and proxy tunnel checks/errors.
    DnsAndProxy,
}

/// Outcome of malware scanning for an attachment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanState {
    /// Scan engine ran and found no threat.
    EngineVerifiedNoDetection,
    /// A definite threat was detected.
    Infected,
    /// Heuristic warning; engine could not clear the file.
    Suspicious,
    /// Never submitted to a scan engine.
    Unscanned,
    /// Only OS-level protection applies; not engine verified.
    OsProtectionPresent,
    /// Scan engine was present but could not run.
    EngineUnavailable,
    /// Engine ran with stale signature database.
    SignatureOutdated,
    /// Scan attempt failed outright.
    ScanError,
    /// File was removed by an external quarantine or is missing.
    ExternalQuarantinedOrMissing,
}

/// In-memory pixel layout of a decoded image tile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PixelFormat {
    /// Blue, green, red, alpha; 8 bits each (V1.0 GPUI default).
    Bgra8,
    /// Red, green, blue, alpha; 8 bits each (future Iced option).
    Rgba8,
    /// Red, green, blue; 8 bits each.
    Rgb8,
}

/// Whether OS-level sandboxing is active for a render operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SandboxStatus {
    /// Sandbox is enforced; rich rendering may proceed.
    Enforced,
    /// Sandbox could not be established; fail closed to plain text.
    UnavailableFailClosed,
}

/// Why a message was downgraded to the plain-text escape hatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EscapeHatchReason {
    /// Sandbox unavailable; refusing rich content.
    SandboxFailClosed,
    /// HTML exceeded the size budget.
    HtmlTooLarge,
    /// DOM nesting exceeded the depth budget.
    NestingTooDeep,
    /// Element count exceeded the tag budget.
    TagsExceeded,
}

/// Final stage reached by the message body rendering pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RenderStage {
    /// Fell back to escaped plain text for the given reason.
    PlainTextEscapeHatch {
        /// Why rich rendering was refused.
        reason: EscapeHatchReason,
    },
    /// Sanitized HTML rendered into sandboxed tiles.
    SanitizedHtmlTiles,
}

#[cfg(test)]
mod tests {
    use super::presentation::{BadgeTone, StatusBadge};
    use super::*;

    const ALL_SCAN_STATES: [ScanState; 9] = [
        ScanState::EngineVerifiedNoDetection,
        ScanState::Infected,
        ScanState::Suspicious,
        ScanState::Unscanned,
        ScanState::OsProtectionPresent,
        ScanState::EngineUnavailable,
        ScanState::SignatureOutdated,
        ScanState::ScanError,
        ScanState::ExternalQuarantinedOrMissing,
    ];

    #[test]
    fn only_engine_verified_is_success() {
        let successes: Vec<&ScanState> = ALL_SCAN_STATES
            .iter()
            .filter(|s| StatusBadge::from(**s).tone == BadgeTone::Success)
            .collect();
        assert_eq!(successes, vec![&ScanState::EngineVerifiedNoDetection]);
    }

    #[test]
    fn os_protection_present_is_neutral_never_success() {
        let badge = StatusBadge::from(ScanState::OsProtectionPresent);
        assert_eq!(badge.tone, BadgeTone::Neutral);
        assert_ne!(badge.tone, BadgeTone::Success);
    }

    #[test]
    fn degraded_and_infected_states_map_honestly() {
        assert_eq!(StatusBadge::from(ScanState::Infected).tone, BadgeTone::Danger);
        for state in [
            ScanState::Suspicious,
            ScanState::EngineUnavailable,
            ScanState::SignatureOutdated,
            ScanState::ScanError,
        ] {
            assert_eq!(StatusBadge::from(state).tone, BadgeTone::Warning);
        }
        for state in [
            ScanState::OsProtectionPresent,
            ScanState::Unscanned,
            ScanState::ExternalQuarantinedOrMissing,
        ] {
            assert_eq!(StatusBadge::from(state).tone, BadgeTone::Neutral);
        }
    }

    #[test]
    fn egress_category_has_seven_whitelist_items() {
        let all = [
            EgressCategory::MailTransport,
            EgressCategory::OAuth2,
            EgressCategory::RemoteImageProxy,
            EgressCategory::ManualDkimDns,
            EgressCategory::ManualUpdateCheck,
            EgressCategory::CloudBackup,
            EgressCategory::DnsAndProxy,
        ];
        assert_eq!(all.len(), 7);
    }
}
