#![no_main]

use libfuzzer_sys::fuzz_target;
use mail_protocol::composer::{compile_restricted_markdown_to_email_html, escape_markdown_quote};

fuzz_target!(|data: &[u8]| {
    let raw = String::from_utf8_lossy(data);
    let quoted = escape_markdown_quote(&raw);
    let _ = compile_restricted_markdown_to_email_html(&quoted);
    let _ = compile_restricted_markdown_to_email_html(&raw);
});
