#![no_main]

use libfuzzer_sys::fuzz_target;
use mail_security::url_guard::inspect_outbound_link;

fuzz_target!(|data: &[u8]| {
    let raw = String::from_utf8_lossy(data);
    let (href, text) = raw.split_once('\0').unwrap_or((raw.as_ref(), "Verify link"));
    let _ = inspect_outbound_link(href, text);
});
