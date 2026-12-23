#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = mail_protocol::smtp_wire::parse_smtp_response_quota(data);
});
