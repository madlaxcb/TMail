//! Main-process outbound link inspection and browser-grade anti-spoofing guard.
//!
//! Enforces strict protocol allowlisting (`http` / `https` / `mailto`), strips
//! `username:password@` credentials before UI display, left-truncates overlong
//! hosts to preserve the rightmost registrable tail (WHATWG URL display rule),
//! computes eTLD+1 via the Public Suffix List (`psl`), and runs UTS #39 / UTS #46
//! homograph / mixed-script / repeated-diacritic / numeric-script checks.

use std::collections::HashSet;
use std::net::IpAddr;
use unicode_normalization::UnicodeNormalization;
use unicode_script::{Script, UnicodeScript};
use unicode_security::{RestrictionLevel, RestrictionLevelDetection};
use url::Url;

const MAX_DISPLAY_HOST_CHARS: usize = 42;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkInspection {
    pub allowed: bool,
    pub scheme: String,
    pub host_display: String,
    pub punycode_host: String,
    pub registrable_domain: Option<String>,
    pub safe_open_url: Option<String>,
    pub safe_display_url: String,
    pub had_userinfo_spoof: bool,
    pub is_punycode: bool,
    pub is_homograph_spoof: bool,
    pub is_raw_ip: bool,
    pub text_host_mismatch: bool,
    pub warnings: Vec<String>,
    pub block_reason: Option<String>,
}

/// Validates and normalizes an untrusted link string returned by `content-worker`
/// before showing a hover bubble or click confirmation dialog in the main process.
pub fn inspect_outbound_link(raw_href: &str, display_text: &str) -> LinkInspection {
    let trimmed = raw_href.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
        return blocked("Link contains empty or control characters", "");
    }

    let Ok(mut parsed) = Url::parse(trimmed) else {
        return blocked("Malformed URL syntax", "");
    };
    let scheme = parsed.scheme().to_ascii_lowercase();

    match scheme.as_str() {
        "http" | "https" => {
            let had_userinfo = !parsed.username().is_empty() || parsed.password().is_some();
            if had_userinfo {
                let _ = parsed.set_username("");
                let _ = parsed.set_password(None);
            }
            let Some(host_raw) = parsed.host_str().map(str::to_owned) else {
                return blocked("HTTP(S) link missing host", &scheme);
            };
            let host_ascii = normalize_host_ascii(&host_raw);
            let is_punycode = host_ascii.split('.').any(|lbl| lbl.starts_with("xn--"));
            let host_unbracketed = host_ascii.trim_matches(|c| c == '[' || c == ']');
            let is_raw_ip = host_unbracketed.parse::<IpAddr>().is_ok()
                || host_ascii.chars().all(|c| c.is_ascii_digit() || c == '.');

            let registrable_domain = if is_raw_ip {
                None
            } else {
                extract_registrable_domain(&host_ascii)
            };

            let (is_homograph_spoof, mut warnings, preferred_host_text) = if is_raw_ip {
                (false, vec!["Direct raw IP address link".to_owned()], host_ascii.clone())
            } else {
                assess_idn_homograph(&host_ascii)
            };

            if had_userinfo {
                warnings.insert(0, "Stripped embedded username:password@ credential spoof".to_owned());
            }

            let text_host_mismatch = check_display_text_mismatch(display_text, &host_ascii);
            if text_host_mismatch {
                warnings.push("Link display text points to a different domain".to_owned());
            }

            // Force ASCII Punycode presentation whenever homograph risk is detected.
            let display_source = if is_homograph_spoof {
                &host_ascii
            } else {
                &preferred_host_text
            };
            let host_display = truncate_host_left(display_source, MAX_DISPLAY_HOST_CHARS);

            let path_part = parsed.path();
            let safe_display_url = if path_part == "/" && parsed.query().is_none() {
                format!("{scheme}://{host_display}")
            } else {
                let mut suffix = path_part.to_owned();
                if let Some(q) = parsed.query() {
                    suffix.push('?');
                    suffix.push_str(q);
                }
                if suffix.chars().count() > 48 {
                    let cut: String = suffix.chars().take(45).collect();
                    suffix = format!("{cut}…");
                }
                format!("{scheme}://{host_display}{suffix}")
            };

            LinkInspection {
                allowed: true,
                scheme,
                host_display,
                punycode_host: host_ascii,
                registrable_domain,
                safe_open_url: Some(parsed.to_string()),
                safe_display_url,
                had_userinfo_spoof: had_userinfo,
                is_punycode,
                is_homograph_spoof,
                is_raw_ip,
                text_host_mismatch,
                warnings,
                block_reason: None,
            }
        }
        "mailto" => {
            let addr = parsed.path().trim();
            if addr.is_empty() || !addr.contains('@') {
                return blocked("Invalid mailto target", &scheme);
            }
            let raw_domain = addr.split_once('@').map(|(_, d)| d).unwrap_or_default();
            let host_ascii = normalize_host_ascii(raw_domain);
            let is_punycode = host_ascii.split('.').any(|lbl| lbl.starts_with("xn--"));
            let (is_homograph_spoof, warnings, _) = assess_idn_homograph(&host_ascii);
            let host_display = truncate_host_left(&host_ascii, MAX_DISPLAY_HOST_CHARS);
            let registrable_domain = extract_registrable_domain(&host_ascii);
            LinkInspection {
                allowed: true,
                scheme,
                host_display,
                punycode_host: host_ascii,
                registrable_domain,
                safe_open_url: Some(parsed.to_string()),
                safe_display_url: format!("mailto:{addr}"),
                had_userinfo_spoof: false,
                is_punycode,
                is_homograph_spoof,
                is_raw_ip: false,
                text_host_mismatch: false,
                warnings,
                block_reason: None,
            }
        }
        _ => blocked(
            &format!("Blocked disallowed URI scheme `{scheme}:` (only http/https/mailto permitted)"),
            &scheme,
        ),
    }
}

/// Extracts eTLD+1 registrable domain via Mozilla Public Suffix List (`psl`),
/// falling back cleanly for synthetic `.invalid` / single-label test hosts.
pub fn extract_registrable_domain(host: &str) -> Option<String> {
    let ascii = normalize_host_ascii(host);
    let trimmed = ascii.trim_end_matches('.');
    if trimmed.is_empty() {
        return None;
    }
    if let Some(reg) = psl::domain_str(trimmed) {
        return Some(reg.to_owned());
    }
    let labels: Vec<&str> = trimmed.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() >= 2 {
        Some(format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]))
    } else {
        Some(trimmed.to_owned())
    }
}

/// Evaluates UTS #39 / UTS #46 IDN homograph and script spoofing rules on a domain name.
/// Returns `(is_spoof, warning_reasons, unicode_or_punycode_display)`.
pub fn assess_idn_homograph(host_ascii: &str) -> (bool, Vec<String>, String) {
    let normalized = normalize_host_ascii(host_ascii);
    let (unicode_host, idna_res) = idna::domain_to_unicode(&normalized);
    let mut reasons = Vec::new();

    if idna_res.is_err() {
        reasons.push("IDNA UTS #46 normalization error in hostname".to_owned());
    }
    if unicode_host.is_ascii() && !normalized.contains("xn--") {
        return (false, reasons, normalized);
    }

    let tld = normalized.rsplit('.').next().unwrap_or("");
    let mut digit_scripts: HashSet<Script> = HashSet::new();

    for label in unicode_host.split('.') {
        if label.is_empty() || label.is_ascii() {
            continue;
        }
        // 1. UTS #39 Restriction Level: require HighlyRestrictive or stricter.
        if !label.check_restriction_level(RestrictionLevel::HighlyRestrictive) {
            reasons.push(format!(
                "UTS #39 mixed-script / restricted characters in IDN label `{label}`"
            ));
        }

        // 2. NFD combining mark repetition check (evades subtle stacking diacritics).
        let mut consecutive_marks = 0usize;
        for ch in label.nfd() {
            if is_combining_mark(ch) {
                consecutive_marks += 1;
                if consecutive_marks >= 2 {
                    reasons.push("Repeated combining diacritics in IDN label".to_owned());
                    break;
                }
            } else {
                consecutive_marks = 0;
            }
            if ch.is_numeric() {
                digit_scripts.insert(ch.script());
            }
        }

        // 3. Whole-script Cyrillic/Greek/Thai spoofing outside matching country ccTLD.
        let mut has_cyrillic = false;
        let mut has_greek = false;
        let mut has_thai = false;
        for ch in label.chars() {
            match ch.script() {
                Script::Cyrillic => has_cyrillic = true,
                Script::Greek => has_greek = true,
                Script::Thai => has_thai = true,
                _ => {}
            }
        }
        if has_cyrillic && !matches!(tld, "ru" | "su" | "by" | "ua" | "bg" | "rs" | "kz" | "mk" | "xn--p1ai") {
            reasons.push(format!(
                "Cyrillic IDN label outside Cyrillic ccTLD `.{tld}` -> forced Punycode `{normalized}`"
            ));
        }
        if has_greek && !matches!(tld, "gr" | "cy") {
            reasons.push(format!(
                "Greek IDN label outside Greek ccTLD `.{tld}` -> forced Punycode `{normalized}`"
            ));
        }
        if has_thai && !matches!(tld, "th" | "xn--o3cw4h") {
            reasons.push(format!(
                "Thai IDN label outside Thai ccTLD `.{tld}` -> forced Punycode `{normalized}`"
            ));
        }
    }

    if digit_scripts.len() > 1 {
        reasons.push("Mixed numeric digit scripts in domain name".to_owned());
    }

    if !reasons.is_empty() {
        (true, reasons, normalized)
    } else {
        (false, reasons, unicode_host)
    }
}

fn normalize_host_ascii(raw: &str) -> String {
    idna::domain_to_ascii(raw.trim())
        .unwrap_or_else(|_| raw.trim().to_ascii_lowercase())
        .to_ascii_lowercase()
}

fn is_combining_mark(ch: char) -> bool {
    matches!(
        ch,
        '\u{0300}'..='\u{036F}'
            | '\u{1AB0}'..='\u{1AFF}'
            | '\u{1DC0}'..='\u{1DFF}'
            | '\u{20D0}'..='\u{20FF}'
            | '\u{FE20}'..='\u{FE2F}'
    )
}

/// Left-truncates long hostnames to preserve the rightmost registrable domain tail.
pub fn truncate_host_left(host: &str, max_chars: usize) -> String {
    let chars: Vec<char> = host.chars().collect();
    if chars.len() <= max_chars || max_chars < 4 {
        return host.to_owned();
    }
    let keep = max_chars - 1;
    let tail: String = chars[chars.len() - keep..].iter().collect();
    format!("…{tail}")
}

fn check_display_text_mismatch(display_text: &str, actual_host_ascii: &str) -> bool {
    let cleaned = display_text
        .trim()
        .trim_matches(|c| matches!(c, '<' | '>' | '"' | '\'' | '(' | ')'));
    if cleaned.is_empty() {
        return false;
    }
    let candidate = if cleaned.starts_with("http://") || cleaned.starts_with("https://") {
        cleaned.to_owned()
    } else if cleaned.contains('.') && !cleaned.contains(char::is_whitespace) {
        // Ignore common filename extensions so `README.md` or `archive.zip` is not flagged.
        let lower = cleaned.to_ascii_lowercase();
        let file_exts = [
            ".md", ".rs", ".py", ".sh", ".zip", ".mov", ".pdf", ".png", ".jpg", ".txt", ".json",
            ".toml",
        ];
        if file_exts.iter().any(|ext| lower.ends_with(ext)) {
            return false;
        }
        format!("https://{cleaned}")
    } else {
        return false;
    };

    let Ok(text_url) = Url::parse(&candidate) else {
        return false;
    };
    let Some(text_host) = text_url.host_str() else {
        return false;
    };
    let text_reg = extract_registrable_domain(text_host);
    let actual_reg = extract_registrable_domain(actual_host_ascii);
    match (text_reg, actual_reg) {
        (Some(tr), Some(ar)) => !tr.eq_ignore_ascii_case(&ar),
        _ => !text_host.eq_ignore_ascii_case(actual_host_ascii),
    }
}

fn blocked(reason: &str, scheme: &str) -> LinkInspection {
    LinkInspection {
        allowed: false,
        scheme: scheme.to_owned(),
        host_display: String::new(),
        punycode_host: String::new(),
        registrable_domain: None,
        safe_open_url: None,
        safe_display_url: format!("[BLOCKED] {reason}"),
        had_userinfo_spoof: false,
        is_punycode: false,
        is_homograph_spoof: false,
        is_raw_ip: false,
        text_host_mismatch: false,
        warnings: vec![reason.to_owned()],
        block_reason: Some(reason.to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_dangerous_uri_schemes() {
        for bad in [
            "javascript:alert(1)",
            "file:///etc/passwd",
            "data:text/html,<script>x</script>",
            "ms-msdt:/id PCWDiagnostic",
            "vbscript:msgbox(1)",
        ] {
            let res = inspect_outbound_link(bad, "Click here");
            assert!(!res.allowed, "must block {bad}");
            assert!(res.safe_open_url.is_none());
        }
    }

    #[test]
    fn strips_userinfo_spoof_and_left_truncates_overlong_hosts() {
        let spoof = inspect_outbound_link("https://paypal.com:pass@evil.invalid/login", "Verify");
        assert!(spoof.allowed);
        assert!(spoof.had_userinfo_spoof);
        assert_eq!(spoof.host_display, "evil.invalid");
        assert!(!spoof.safe_display_url.contains("paypal.com"));
        assert_eq!(
            spoof.safe_open_url.as_deref(),
            Some("https://evil.invalid/login")
        );

        let long_url = "https://secure.account.verify.billing.department.sub.attacker.invalid/go";
        let long_res = inspect_outbound_link(long_url, "Login");
        assert!(long_res.host_display.starts_with('…'));
        assert!(long_res.host_display.ends_with("attacker.invalid"));
    }

    #[test]
    fn detects_mismatch_punycode_homograph_raw_ip_and_ignores_filenames() {
        let mismatch =
            inspect_outbound_link("https://evil.invalid/phish", "https://bank.example.com");
        assert!(mismatch.text_host_mismatch);

        // Same eTLD+1 subdomain must NOT falsely trigger text mismatch via PSL!
        let same_etld =
            inspect_outbound_link("https://login.example.co.uk/auth", "https://www.example.co.uk");
        assert!(!same_etld.text_host_mismatch);

        let readme = inspect_outbound_link("https://docs.example.com/readme", "README.md");
        assert!(!readme.text_host_mismatch);

        // Mixed Cyrillic 'а' + Latin 'pple.com' -> UTS #39 spoof -> forced Punycode display!
        let mixed_idn = inspect_outbound_link("https://\u{0430}pple.com/signin", "Sign in");
        assert!(mixed_idn.is_punycode);
        assert!(mixed_idn.is_homograph_spoof);
        assert!(mixed_idn.host_display.starts_with("xn--"));

        // Whole-script Cyrillic under `.com` must also trigger forced Punycode
        let all_cyrillic = inspect_outbound_link("https://\u{0440}\u{043E}\u{0441}.com/", "Login");
        assert!(all_cyrillic.is_homograph_spoof);

        let raw_ip = inspect_outbound_link("http://203.0.113.10/login", "Login");
        assert!(raw_ip.is_raw_ip);
    }
}
