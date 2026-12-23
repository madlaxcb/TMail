//! Deterministic adversarial corpus tests for mail-protocol parsers (zero panics, quota enforcement).

use mail_core::ledger::AuthResultsVerdict;
use mail_protocol::auth_results::evaluate_auth_results;
use mail_protocol::imap_wire::parse_imap_response_quota;
use mail_protocol::smtp_wire::parse_smtp_response_quota;
use mail_protocol::utf7::decode_modified_utf7;

#[test]
fn adversarial_imap_frames_never_panic_and_enforce_quotas() {
    let over_line = format!(
        "* OK {}\r\nA1 OK\r\n",
        "A".repeat(mail_protocol::imap_wire::MAX_LINE_BYTES + 1024)
    );
    assert!(parse_imap_response_quota(over_line.as_bytes()).is_err());

    let deep_parens = format!("* 1 FETCH ({}NIL{})\r\nA1 OK\r\n", "(".repeat(64), ")".repeat(64));
    assert!(parse_imap_response_quota(deep_parens.as_bytes()).is_err());

    let nul_ctrl = b"* OK bad\x00line\r\nA1 OK\r\n";
    assert!(parse_imap_response_quota(nul_ctrl).is_err());

    let truncated_lit = b"* 1 FETCH (UID 1 BODY[] {100}\r\nshort";
    assert!(parse_imap_response_quota(truncated_lit).is_err());
}

#[test]
fn adversarial_smtp_and_utf7_and_auth_results_fail_closed() {
    let long_smtp = format!("250 {}\r\n", "X".repeat(9_000));
    assert!(parse_smtp_response_quota(long_smtp.as_bytes()).is_err());
    assert!(parse_smtp_response_quota(b"250 ok\x00\r\n").is_err());
    assert!(parse_smtp_response_quota(b"250-unterminated\r\n").is_err());

    for bad_mb in ["", "&", "&----", "&AB/", "&/", "&A\x00B-"] {
        let _ = decode_modified_utf7(bad_mb);
    }

    let oversized_auth = vec![format!("mx.google.com; {}", "spf=pass; ".repeat(2000))];
    assert!(matches!(
        evaluate_auth_results("gmail", &oversized_auth),
        AuthResultsVerdict::UnverifiedServer { .. }
    ));
}
