use mail_core::policy::EnterprisePolicy;
use mail_protocol::auth_results::evaluate_auth_results;
use mail_protocol::composer::{
    compile_restricted_markdown_to_email_html, escape_markdown_quote,
};
use mail_protocol::imap_wire::parse_imap_response_quota;
use mail_protocol::jmap::parse_jmap_message_meta;
use mail_protocol::privacy_proxy::scrub_tracking_query_params;
use mail_protocol::smtp_wire::parse_smtp_response_quota;
use mail_protocol::utf7::decode_modified_utf7;

fn fuzz_iters() -> usize {
    std::env::var("TMAIL_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(500)
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn mutate(&mut self, seeds: &[&[u8]], max_len: usize) -> Vec<u8> {
        let base = seeds[(self.next() as usize) % seeds.len()];
        let mut buf = base.to_vec();
        let ops = 1 + (self.next() as usize % 6);
        for _ in 0..ops {
            match self.next() % 5 {
                0 if !buf.is_empty() => {
                    let i = (self.next() as usize) % buf.len();
                    buf[i] ^= (self.next() as u8) | 1;
                }
                1 if buf.len() < max_len => {
                    let i = (self.next() as usize) % (buf.len() + 1);
                    buf.insert(i, self.next() as u8);
                }
                2 if buf.len() > 2 => {
                    let i = (self.next() as usize) % buf.len();
                    buf.remove(i);
                }
                3 if buf.len() < max_len => {
                    let slice = seeds[(self.next() as usize) % seeds.len()];
                    let take = slice.len().min(32);
                    buf.extend_from_slice(&slice[..take]);
                }
                _ => {
                    let new_len = (self.next() as usize) % (buf.len().max(1));
                    buf.truncate(new_len);
                }
            }
        }
        buf
    }
}

#[test]
fn deterministic_mutation_fuzz_protocol_six_surfaces() {
    let iters = fuzz_iters();
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);

    let imap_seeds: &[&[u8]] = &[
        b"* 1 FETCH (UID 10 FLAGS (\\Seen) ENVELOPE (\"Mon\" \"Subj\" NIL))\r\nA1 OK done\r\n",
        b"* 99 FETCH (BODYSTRUCTURE (\"text\" \"html\") {12}\r\nhello world!\r\n",
        b"(((()))) * 0 BAD \xff\xfe\r\n",
    ];
    let smtp_seeds: &[&[u8]] = &[
        b"250-smtp.example.invalid\r\n250-SIZE 35882577\r\n250 OK\r\n",
        b"550-5.7.1 Rejected\r\n550 Please try later\r\n",
        b"421 \x00\r\n",
    ];
    let auth_seeds: &[&[u8]] = &[
        b"Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass",
        b"mx.evil.invalid; dkim=fail; spf=softfail header.from=corp.invalid",
        b"spf=none; ; ; ",
    ];
    let utf7_seeds: &[&[u8]] = &[
        b"&V4NXPpCu-",
        b"&-&-&INVALID-",
        b"Sent/&XfJT0ZAB-/Reports",
    ];
    let md_seeds: &[&[u8]] = &[
        b"# Title\n> **phishing** [click](javascript:alert(1))\n![img](https://evil.invalid/x.png)\n<script>alert(1)</script>",
        b"```rust\nfn main() {}\n```\n1. one\n2. two\n- [safe](https://example.org)",
        b"\\*escaped\\* `inline` ~nope~",
    ];
    let jmap_policy_seeds: &[&[u8]] = &[
        b"{\"jmap_email_id\":\"e1\",\"jmap_blob_id\":\"b1\"}\0https://cdn.example.invalid/a.png?utm_source=x&fbclid=1&id=9\0lock_remote_content_blocked = true",
        b"not-json\0https://example.org/p?gclid=abc&mc_cid=2\0require_e2ee_for_domains = [\"corp.invalid\"]",
        b"{}\0javascript:bad\0[invalid_toml",
    ];

    for _ in 0..iters {
        let d_imap = rng.mutate(imap_seeds, 1024);
        let _ = parse_imap_response_quota(&d_imap);

        let d_smtp = rng.mutate(smtp_seeds, 1024);
        let _ = parse_smtp_response_quota(&d_smtp);

        let d_auth = String::from_utf8_lossy(&rng.mutate(auth_seeds, 512)).into_owned();
        let _ = evaluate_auth_results("gmail", std::slice::from_ref(&d_auth));
        let _ = evaluate_auth_results("generic", std::slice::from_ref(&d_auth));

        let d_utf7 = String::from_utf8_lossy(&rng.mutate(utf7_seeds, 256)).into_owned();
        let _ = decode_modified_utf7(&d_utf7);

        let d_md = String::from_utf8_lossy(&rng.mutate(md_seeds, 1024)).into_owned();
        let quoted = escape_markdown_quote(&d_md);
        let compiled_q = compile_restricted_markdown_to_email_html(&quoted);
        assert!(!compiled_q.html.contains("<script"));
        assert!(!compiled_q.html.contains("href=\"javascript:"));
        assert!(!compiled_q.html.contains("<a "));
        let compiled_raw = compile_restricted_markdown_to_email_html(&d_md);
        assert!(!compiled_raw.html.contains("<script"));
        assert!(!compiled_raw.html.contains("href=\"javascript:"));

        // Surface 6: JMAP metadata + Tracking scrubber + EnterprisePolicy TOML parser
        let d_jp = String::from_utf8_lossy(&rng.mutate(jmap_policy_seeds, 512)).into_owned();
        let mut parts = d_jp.splitn(3, '\0');
        let j_raw = parts.next().unwrap_or("");
        let u_raw = parts.next().unwrap_or("");
        let t_raw = parts.next().unwrap_or("");
        let _ = parse_jmap_message_meta(Some(j_raw));
        let scrubbed = scrub_tracking_query_params(u_raw);
        if let Ok(parsed_out) = url::Url::parse(&scrubbed) {
            assert!(parsed_out.query_pairs().all(|(k, _)| {
                let kl = k.to_ascii_lowercase();
                !kl.starts_with("utm_") && kl != "fbclid" && kl != "gclid"
            }));
        }
        let _ = EnterprisePolicy::load_from_toml(t_raw, None);
    }
}
