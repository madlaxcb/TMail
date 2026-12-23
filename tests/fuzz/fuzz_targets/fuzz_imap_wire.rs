#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = mail_protocol::imap_wire::parse_imap_response_quota(data);
});
