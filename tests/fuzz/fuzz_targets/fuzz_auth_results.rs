#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data).into_owned();
    let _ = mail_protocol::auth_results::evaluate_auth_results("gmail", &[text.clone()]);
    let _ = mail_protocol::auth_results::evaluate_auth_results("generic", &[text]);
});
