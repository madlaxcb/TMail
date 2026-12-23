//! Provider-whitelisted `Authentication-Results` parser (RFC 8601).
//!
//! Only the topmost header emitted by a known trusted provider (`gmail`, `outlook`,
//! `fastmail`) with matching `authserv-id` is evaluated; forged lower headers and
//! unknown self-hosted servers are marked `UnverifiedServer`.

use mail_core::ledger::{AuthResultsVerdict, provider_profile_for};

const MAX_AUTH_HEADER_BYTES: usize = 8192;

/// Evaluates ordered `Authentication-Results` header values (topmost first).
pub fn evaluate_auth_results(
    provider_id: &str,
    topmost_first_headers: &[String],
) -> AuthResultsVerdict {
    evaluate_auth_results_for_sender(provider_id, topmost_first_headers, None)
}

/// Evaluates ordered `Authentication-Results` header values (topmost first),
/// optionally requiring `dkim=pass` clauses to align with `sender_domain`.
pub fn evaluate_auth_results_for_sender(
    provider_id: &str,
    topmost_first_headers: &[String],
    sender_domain: Option<&str>,
) -> AuthResultsVerdict {
    let profile = provider_profile_for(provider_id);
    if !profile.auto_strips_forged_auth_results || profile.trusted_authserv_ids.is_empty() {
        return AuthResultsVerdict::UnverifiedServer {
            reason: "provider does not strip forged Authentication-Results headers",
        };
    }

    let Some(raw_top) = topmost_first_headers.first() else {
        return AuthResultsVerdict::UnverifiedServer {
            reason: "missing Authentication-Results header",
        };
    };
    if raw_top.len() > MAX_AUTH_HEADER_BYTES {
        return AuthResultsVerdict::UnverifiedServer {
            reason: "Authentication-Results header exceeds size quota",
        };
    }

    let unfolded = unfold_and_strip_comments(raw_top);
    let clauses = split_unquoted_semicolons(&unfolded);
    if clauses.len() < 2 {
        return AuthResultsVerdict::UnverifiedServer {
            reason: "malformed Authentication-Results without authserv-id",
        };
    }

    let authserv = clauses[0].trim().to_ascii_lowercase();
    let trusted = profile.trusted_authserv_ids.iter().any(|id| {
        let id_lower = id.to_ascii_lowercase();
        authserv == id_lower || authserv.ends_with(&format!(".{id_lower}"))
    });
    if !trusted {
        return AuthResultsVerdict::UnverifiedServer {
            reason: "topmost authserv-id not in trusted provider list",
        };
    }

    let norm_sender_domain = sender_domain
        .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|d| !d.is_empty());

    let mut spf_pass = false;
    let mut dkim_pass = false;
    let mut dmarc_pass = false;
    let mut dmarc_fail = false;

    for clause in &clauses[1..] {
        let lower = clause.trim().to_ascii_lowercase();
        if lower.is_empty() {
            continue;
        }
        if clause_starts_with_method_result(&lower, "spf", "pass") {
            spf_pass = true;
        }
        if clause_starts_with_method_result(&lower, "dkim", "pass") {
            let aligned = match norm_sender_domain.as_deref() {
                None => true,
                Some(sd) => dkim_clause_aligns_with_sender(&lower, sd),
            };
            if aligned {
                dkim_pass = true;
            }
        }
        if clause_starts_with_method_result(&lower, "dmarc", "pass") {
            dmarc_pass = true;
        } else if clause_starts_with_method_result(&lower, "dmarc", "fail") {
            dmarc_fail = true;
        }
    }

    if dmarc_fail && !dmarc_pass {
        AuthResultsVerdict::FailedDmarc {
            authserv_id: authserv,
            spf_pass,
            dkim_pass,
        }
    } else {
        AuthResultsVerdict::Verified {
            authserv_id: authserv,
            spf_pass,
            dkim_pass,
            dmarc_pass,
        }
    }
}

/// Checks RFC 8601 leading `method [ "/" version ] "=" result` position only.
fn clause_starts_with_method_result(clause_lower: &str, method: &str, result: &str) -> bool {
    let Some(first_tok) = clause_lower.split_whitespace().next() else {
        return false;
    };
    let head = first_tok.split('(').next().unwrap_or(first_tok);
    let Some((lhs, rhs)) = head.split_once('=') else {
        return false;
    };
    let method_part = lhs.split('/').next().unwrap_or(lhs);
    method_part == method && rhs == result
}

fn dkim_clause_aligns_with_sender(clause_lower: &str, sender_domain: &str) -> bool {
    for tok in clause_lower.split_whitespace().skip(1) {
        let domain_opt = if let Some(v) = tok.strip_prefix("header.d=") {
            Some(v.trim_matches('"').trim_start_matches('@').trim_end_matches('.'))
        } else if let Some(v) = tok.strip_prefix("header.i=") {
            let clean = v.trim_matches('"');
            clean
                .rsplit_once('@')
                .map(|(_, d)| d.trim_end_matches('.'))
        } else {
            None
        };
        if let Some(d) = domain_opt {
            if !d.is_empty()
                && d.contains('.')
                && sender_domain.contains('.')
                && (d == sender_domain
                    || sender_domain.ends_with(&format!(".{d}"))
                    || d.ends_with(&format!(".{sender_domain}")))
            {
                return true;
            }
        }
    }
    false
}

fn split_unquoted_semicolons(input: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes && ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            continue;
        }
        if !in_quotes && ch == ';' {
            parts.push(&input[start..idx]);
            start = idx + 1;
        }
    }
    parts.push(&input[start..]);
    parts
}

fn unfold_and_strip_comments(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut comment_depth = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    let mut prev_space = false;

    for ch in raw.chars() {
        if comment_depth > 0 {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
            } else if ch == '(' {
                comment_depth += 1;
            } else if ch == ')' {
                comment_depth = comment_depth.saturating_sub(1);
            }
            continue;
        }
        if in_quotes {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
            prev_space = false;
            continue;
        }
        if ch == '"' {
            in_quotes = true;
            out.push(ch);
            prev_space = false;
            continue;
        }
        if ch == '(' {
            comment_depth = 1;
            continue;
        }
        if ch.is_ascii_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out.trim().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_trusted_topmost_header_and_ignores_spoofed_lower_header() {
        let headers = vec![
            "mx.google.com;\r\n  dkim=pass header.i=@cloudflare.com;\r\n  spf=pass;\r\n  dmarc=pass".to_owned(),
            "evil.example;\r\n  dmarc=fail".to_owned(),
        ];
        assert_eq!(
            evaluate_auth_results("gmail", &headers),
            AuthResultsVerdict::Verified {
                authserv_id: "mx.google.com".to_owned(),
                spf_pass: true,
                dkim_pass: true,
                dmarc_pass: true,
            }
        );

        let spoofed_top = vec!["spoof.attacker.invalid; spf=pass; dkim=pass; dmarc=pass".to_owned()];
        assert!(matches!(
            evaluate_auth_results("gmail", &spoofed_top),
            AuthResultsVerdict::UnverifiedServer { .. }
        ));
    }

    #[test]
    fn unknown_and_non_whitelisted_servers_are_never_marked_verified() {
        let headers = vec!["mail.selfhosted.invalid; spf=pass; dkim=pass; dmarc=pass".to_owned()];
        assert!(matches!(
            evaluate_auth_results("generic", &headers),
            AuthResultsVerdict::UnverifiedServer { .. }
        ));
        assert!(matches!(
            evaluate_auth_results("qq", &headers),
            AuthResultsVerdict::UnverifiedServer { .. }
        ));
    }

    #[test]
    fn detects_dmarc_failure_on_whitelisted_provider() {
        let headers = vec!["protection.outlook.com; spf=fail; dkim=none; dmarc=fail".to_owned()];
        assert!(matches!(
            evaluate_auth_results("outlook", &headers),
            AuthResultsVerdict::FailedDmarc { .. }
        ));
    }

    #[test]
    fn blocks_quoted_injection_non_leading_result_and_unaligned_dkim() {
        let injected = vec![
            "mx.google.com; x=fail reason=\"(not-comment; dkim=pass; spf=pass; dmarc=pass\"; dkim=fail"
                .to_owned(),
        ];
        assert_eq!(
            evaluate_auth_results("gmail", &injected),
            AuthResultsVerdict::Verified {
                authserv_id: "mx.google.com".to_owned(),
                spf_pass: false,
                dkim_pass: false,
                dmarc_pass: false,
            }
        );

        let non_leading = vec!["mx.google.com; smtp.mailfrom=foo dkim=pass spf=pass".to_owned()];
        assert_eq!(
            evaluate_auth_results("gmail", &non_leading),
            AuthResultsVerdict::Verified {
                authserv_id: "mx.google.com".to_owned(),
                spf_pass: false,
                dkim_pass: false,
                dmarc_pass: false,
            }
        );

        let unaligned = vec![
            "mx.google.com; dkim=pass header.d=unrelated.invalid; dmarc=pass".to_owned(),
        ];
        assert_eq!(
            evaluate_auth_results_for_sender("gmail", &unaligned, Some("bank.example")),
            AuthResultsVerdict::Verified {
                authserv_id: "mx.google.com".to_owned(),
                spf_pass: false,
                dkim_pass: false,
                dmarc_pass: true,
            }
        );

        let aligned = vec![
            "mx.google.com; dkim=pass header.d=mail.bank.example; dmarc=pass".to_owned(),
        ];
        assert_eq!(
            evaluate_auth_results_for_sender("gmail", &aligned, Some("bank.example")),
            AuthResultsVerdict::Verified {
                authserv_id: "mx.google.com".to_owned(),
                spf_pass: false,
                dkim_pass: true,
                dmarc_pass: true,
            }
        );

        let single_label = vec!["mx.google.com; dkim=pass header.d=com; dmarc=pass".to_owned()];
        assert_eq!(
            evaluate_auth_results_for_sender("gmail", &single_label, Some("bank.com")),
            AuthResultsVerdict::Verified {
                authserv_id: "mx.google.com".to_owned(),
                spf_pass: false,
                dkim_pass: false,
                dmarc_pass: true,
            }
        );
    }
}
