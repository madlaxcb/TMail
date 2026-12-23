#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(css) = std::str::from_utf8(data) {
        let _ = mail_renderer::css_sanitize::sanitize_css_stylesheet(css);
        let _ = mail_renderer::css_sanitize::sanitize_inline_style(css);
    }
});
