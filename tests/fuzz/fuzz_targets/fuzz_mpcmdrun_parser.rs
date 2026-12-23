#![no_main]

use libfuzzer_sys::fuzz_target;
use mail_security::scanner::parse_mpcmdrun_outcome;

fuzz_target!(|data: &[u8]| {
    let raw = String::from_utf8_lossy(data);
    let _ = parse_mpcmdrun_outcome(Some(2), &raw, "", true);
    let _ = parse_mpcmdrun_outcome(Some(0), &raw, "", true);
    let _ = parse_mpcmdrun_outcome(Some(0), &raw, "", false);
});
