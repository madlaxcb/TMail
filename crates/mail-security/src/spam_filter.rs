//! Local adaptive Robinson-Fisher Bayesian + deterministic rule spam filter.
//!
//! Strictly decoupled from AV malware `ScanState` (`rust_mail_client_plan_v1.5.md` §5.3)
//! and executes 100% locally with zero network egress.

use mail_core::domain::{SpamModelStats, SpamRuleKind, SpamRuleRecord};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpamVerdict {
    Ham,
    Unsure,
    Spam,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SpamAssessment {
    pub score: f32,
    pub verdict: SpamVerdict,
    pub rule_override: Option<String>,
    pub top_reasons: Vec<String>,
}

fn is_cjk(ch: char) -> bool {
    matches!(
        ch as u32,
        0x4E00..=0x9FFF | 0x3400..=0x4DBF | 0xF900..=0xFAFF
    )
}

/// Tokenizes email sender, subject, body, and auth signals into deduplicated feature tokens.
pub fn tokenize_for_spam(
    from_email: &str,
    subject: &str,
    body: &str,
    spf_pass: bool,
    dkim_pass: bool,
    dmarc_pass: bool,
) -> Vec<String> {
    let mut tokens = HashSet::new();
    let lower_from = from_email.trim().to_ascii_lowercase();
    if !lower_from.is_empty() {
        tokens.insert(format!("hdr:from:{lower_from}"));
        if let Some((_, dom)) = lower_from.split_once('@') {
            tokens.insert(format!("hdr:domain:{dom}"));
        }
    }
    if !spf_pass {
        tokens.insert("hdr:spf:fail".to_owned());
    }
    if !dkim_pass {
        tokens.insert("hdr:dkim:fail".to_owned());
    }
    if !dmarc_pass {
        tokens.insert("hdr:dmarc:fail".to_owned());
    }

    let combined = format!("{subject} {body}");
    let lower = combined.to_lowercase();
    let url_count = lower.matches("http://").count() + lower.matches("https://").count();
    if url_count >= 5 {
        tokens.insert("hdr:urls:many".to_owned());
    }

    let mut ascii_buf = String::new();
    let mut cjk_run: Vec<char> = Vec::new();
    let flush_ascii = |buf: &mut String, out: &mut HashSet<String>| {
        if buf.len() >= 2 && buf.len() <= 40 {
            out.insert(buf.clone());
        }
        buf.clear();
    };
    let flush_cjk = |run: &mut Vec<char>, out: &mut HashSet<String>| {
        for ch in run.iter() {
            out.insert(ch.to_string());
        }
        for pair in run.windows(2) {
            out.insert(format!("{}{}", pair[0], pair[1]));
        }
        run.clear();
    };

    for ch in lower.chars() {
        if ch.is_ascii_alphanumeric() {
            flush_cjk(&mut cjk_run, &mut tokens);
            ascii_buf.push(ch);
        } else if is_cjk(ch) {
            flush_ascii(&mut ascii_buf, &mut tokens);
            cjk_run.push(ch);
        } else {
            flush_ascii(&mut ascii_buf, &mut tokens);
            flush_cjk(&mut cjk_run, &mut tokens);
        }
    }
    flush_ascii(&mut ascii_buf, &mut tokens);
    flush_cjk(&mut cjk_run, &mut tokens);

    tokens.into_iter().take(2048).collect()
}

pub fn evaluate_spam_rules(
    from_email: &str,
    rules: &[SpamRuleRecord],
) -> Option<(SpamVerdict, String)> {
    let lower = from_email.trim().to_ascii_lowercase();
    let domain = lower.split('@').nth(1).unwrap_or("");
    for rule in rules {
        let pat = rule.pattern.trim().to_ascii_lowercase();
        match rule.kind {
            SpamRuleKind::AllowSender if pat == lower => {
                return Some((SpamVerdict::Ham, format!("Allowed sender `{pat}`")));
            }
            SpamRuleKind::BlockSender if pat == lower => {
                return Some((SpamVerdict::Spam, format!("Blocked sender `{pat}`")));
            }
            SpamRuleKind::AllowDomain if !domain.is_empty() && pat == domain => {
                return Some((SpamVerdict::Ham, format!("Allowed domain `{pat}`")));
            }
            SpamRuleKind::BlockDomain if !domain.is_empty() && pat == domain => {
                return Some((SpamVerdict::Spam, format!("Blocked domain `{pat}`")));
            }
            _ => {}
        }
    }
    None
}

/// Computes Robinson-Fisher Bayesian spam score from SQLCipher token counts and rules.
pub fn score_message_spam(
    from_email: &str,
    tokens: &[String],
    token_counts: &HashMap<String, (u64, u64)>,
    stats: SpamModelStats,
    rules: &[SpamRuleRecord],
) -> SpamAssessment {
    if let Some((verdict, reason)) = evaluate_spam_rules(from_email, rules) {
        return SpamAssessment {
            score: if verdict == SpamVerdict::Spam { 0.99 } else { 0.01 },
            verdict,
            rule_override: Some(reason.clone()),
            top_reasons: vec![reason],
        };
    }

    if stats.total_spam_docs == 0 || stats.total_ham_docs == 0 || tokens.is_empty() {
        return SpamAssessment {
            score: 0.20,
            verdict: SpamVerdict::Ham,
            rule_override: None,
            top_reasons: vec!["Insufficient local training samples yet".to_owned()],
        };
    }

    let total_spam = stats.total_spam_docs as f64;
    let total_ham = stats.total_ham_docs as f64;
    let s = 1.0f64;
    let x = 0.5f64;

    let mut scored_tokens: Vec<(&str, f64, f64)> = Vec::new();
    for tok in tokens {
        let (sc, hc) = token_counts.get(tok).copied().unwrap_or((0, 0));
        let n = (sc + hc) as f64;
        if n == 0.0 {
            continue;
        }
        let b = (sc as f64) / total_spam;
        let g = (hc as f64) / total_ham;
        let p = b / (b + g);
        let f = ((s * x) + (n * p)) / (s + n);
        let dist = (f - 0.5).abs();
        scored_tokens.push((tok.as_str(), f, dist));
    }

    if scored_tokens.is_empty() {
        return SpamAssessment {
            score: 0.25,
            verdict: SpamVerdict::Ham,
            rule_override: None,
            top_reasons: vec!["No matching trained tokens".to_owned()],
        };
    }

    scored_tokens.sort_by(|a, b| b.2.partial_cmp(&a.2).unwrap_or(std::cmp::Ordering::Equal));
    let top_n = scored_tokens.into_iter().take(15).collect::<Vec<_>>();

    let mut log_prod_spam = 0.0f64;
    let mut log_prod_ham = 0.0f64;
    for &(_, f, _) in &top_n {
        let f_clamped = f.clamp(0.01, 0.99);
        log_prod_spam += f_clamped.ln();
        log_prod_ham += (1.0 - f_clamped).ln();
    }
    let count = top_n.len() as f64;
    let h_ind = (log_prod_spam / count).exp();
    let s_ind = (log_prod_ham / count).exp();
    let combined = ((1.0 + h_ind - s_ind) / 2.0).clamp(0.0, 1.0) as f32;

    let verdict = if combined >= 0.72 {
        SpamVerdict::Spam
    } else if combined >= 0.45 {
        SpamVerdict::Unsure
    } else {
        SpamVerdict::Ham
    };

    let top_reasons = top_n
        .into_iter()
        .take(5)
        .map(|(tok, f, _)| format!("{tok} ({:.0}%)", f * 100.0))
        .collect();

    SpamAssessment {
        score: combined,
        verdict,
        rule_override: None,
        top_reasons,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn robinson_fisher_separates_trained_cjk_spam_from_ham_and_respects_rules() {
        let mut counts: HashMap<String, (u64, u64)> = HashMap::new();
        let spam_toks = tokenize_for_spam(
            "promo@junk.invalid",
            "限时免费领取百万现金大奖",
            "点击立即领取免费优惠券 http://a.test http://b.test",
            false,
            false,
            false,
        );
        for t in &spam_toks {
            counts.entry(t.clone()).or_insert((0, 0)).0 += 5;
        }
        let ham_toks = tokenize_for_spam(
            "alice@team.invalid",
            "Q4 Architecture Review Notes",
            "Please review the attached Rust design document before Friday.",
            true,
            true,
            true,
        );
        for t in &ham_toks {
            counts.entry(t.clone()).or_insert((0, 0)).1 += 5;
        }

        let stats = SpamModelStats {
            total_spam_docs: 5,
            total_ham_docs: 5,
            vocab_size: counts.len() as u64,
        };

        let spam_res = score_message_spam("promo@junk.invalid", &spam_toks, &counts, stats, &[]);
        assert_eq!(spam_res.verdict, SpamVerdict::Spam);
        assert!(spam_res.score >= 0.72);

        let ham_res = score_message_spam("alice@team.invalid", &ham_toks, &counts, stats, &[]);
        assert_eq!(ham_res.verdict, SpamVerdict::Ham);
        assert!(ham_res.score < 0.45);

        let rules = vec![SpamRuleRecord {
            id: "r1".to_owned(),
            kind: SpamRuleKind::AllowSender,
            pattern: "promo@junk.invalid".to_owned(),
            created_at_ms: 1,
        }];
        let overridden =
            score_message_spam("promo@junk.invalid", &spam_toks, &counts, stats, &rules);
        assert_eq!(overridden.verdict, SpamVerdict::Ham);
        assert!(overridden.rule_override.is_some());
    }
}
