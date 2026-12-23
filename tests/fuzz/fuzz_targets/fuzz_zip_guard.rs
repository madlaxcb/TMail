#![no_main]

use libfuzzer_sys::fuzz_target;
use mail_security::archive_guard::{inspect_archive_bytes, ArchiveLimits};

fuzz_target!(|data: &[u8]| {
    let _ = inspect_archive_bytes(data, &ArchiveLimits::default());
});
