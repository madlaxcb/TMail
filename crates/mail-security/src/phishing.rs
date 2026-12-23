//! Sender impersonation, Reply-To mismatch, and UTS #39 display-name homograph checks.

use crate::contains_bidi_control;
use crate::url_guard::extract_registrable_domain;
use unicode_security::{RestrictionLevel, RestrictionLevelDetection};

/// Summary of anti-phishing checks over email `From` and `Reply-To` headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SenderRiskAssessment {
    pub has_warning: bool,
    pub display_name_impersonates_email: bool,
    pub reply_to_domain_mismatch: bool,
    pub display_name_homograph: bool,
    pub display_name_has_bidi: bool,
    pub from_domain: String,
    pub reply_to_domain: Option<String>,
    pub reasons: Vec<String>,
}

/// Evaluates `From` display name, `From` address, and optional `Reply-To` address.
pub fn inspect_sender_headers(
    from_name: &str,
    from_addr: &str,
    reply_to_addr: Option<&str>,
) -> SenderRiskAssessment {
    let from_dom = domain_from_email(from_addr);
    let from_etld = extract_registrable_domain(&from_dom).unwrap_or_else(|| from_dom.clone());
    let mut reasons = Vec::new();

    let display_name_has_bidi =
        contains_bidi_control(from_name) || contains_bidi_control(from_addr);
    if display_name_has_bidi {
        reasons.push("Sender header contains Bidi override control characters".to_owned());
    }

    // Detect display name masquerading as an email address from another domain.
    let mut display_name_impersonates_email = false;
    for tok in from_name
        .split(|c: char| c.is_whitespace() || matches!(c, '<' | '>' | '"' | '\'' | '(' | ')' | ',' | ';'))
    {
        if let Some((_, claimed_dom)) = tok.split_once('@') {
            if claimed_dom.contains('.') {
                let claimed_etld = extract_registrable_domain(claimed_dom)
                    .unwrap_or_else(|| claimed_dom.to_ascii_lowercase());
                if !from_etld.is_empty() && !claimed_etld.eq_ignore_ascii_case(&from_etld) {
                    display_name_impersonates_email = true;
                    reasons.push(format!(
                        "Display name impersonates email domain `{claimed_dom}` (actual sender `{from_dom}`)"
                    ));
                    break;
                }
            }
        }
    }

    // Check Reply-To eTLD+1 mismatch.
    let reply_to_dom = reply_to_addr
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(domain_from_email)
        .filter(|d| !d.is_empty());
    let mut reply_to_domain_mismatch = false;
    if let Some(ref rt_dom) = reply_to_dom {
        let rt_etld = extract_registrable_domain(rt_dom).unwrap_or_else(|| rt_dom.clone());
        if !from_etld.is_empty() && !rt_etld.eq_ignore_ascii_case(&from_etld) {
            reply_to_domain_mismatch = true;
            reasons.push(format!(
                "Reply-To domain `{rt_dom}` differs from From domain `{from_dom}`"
            ));
        }
    }

    // Check UTS #39 mixed-script homograph inside non-domain sender display name words.
    let mut display_name_homograph = false;
    for word in from_name.split_whitespace() {
        let letters: String = word.chars().filter(|c| c.is_alphabetic()).collect();
        if !letters.is_empty()
            && !letters.is_ascii()
            && !letters
                .as_str()
                .check_restriction_level(RestrictionLevel::ModeratelyRestrictive)
        {
            display_name_homograph = true;
            reasons.push(format!(
                "Sender display name contains mixed-script lookalike `{word}`"
            ));
            break;
        }
    }

    let has_warning = display_name_impersonates_email
        || reply_to_domain_mismatch
        || display_name_homograph
        || display_name_has_bidi;

    SenderRiskAssessment {
        has_warning,
        display_name_impersonates_email,
        reply_to_domain_mismatch,
        display_name_homograph,
        display_name_has_bidi,
        from_domain: from_dom,
        reply_to_domain: reply_to_dom,
        reasons,
    }
}

fn domain_from_email(addr: &str) -> String {
    addr.trim()
        .trim_matches(|c| matches!(c, '<' | '>' | '"'))
        .rsplit_once('@')
        .map(|(_, d)| d.trim().to_ascii_lowercase())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_display_email_spoof_reply_to_mismatch_homograph_and_bidi() {
        let imp = inspect_sender_headers(
            "security@paypal.com",
            "alerts@attacker.invalid",
            None,
        );
        assert!(imp.has_warning);
        assert!(imp.display_name_impersonates_email);

        let rt = inspect_sender_headers(
            "Finance Team",
            "billing@vendor.example",
            Some("wire@offshore.invalid"),
        );
        assert!(rt.has_warning);
        assert!(rt.reply_to_domain_mismatch);

        // Mixed Cyrillic 'Р' + Cyrillic 'а' + Latin 'yPal'
        let homo = inspect_sender_headers(
            "\u{0420}\u{0430}yPal Support",
            "support@paypa1.invalid",
            None,
        );
        assert!(homo.has_warning);
        assert!(homo.display_name_homograph);

        let bidi = inspect_sender_headers("Alice\u{202E}Admin", "alice@example.com", None);
        assert!(bidi.display_name_has_bidi);

        let clean = inspect_sender_headers(
            "Elena Rostova",
            "elena@partner.invalid",
            Some("replies@mail.partner.invalid"),
        );
        assert!(!clean.has_warning);
    }
}
