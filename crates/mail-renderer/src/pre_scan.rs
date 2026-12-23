//! Streaming HTML5 pre-scanner using `html5ever` tokenizer to block
//! quadratic-blowup inputs before DOM construction.

use html5ever::tendril::StrTendril;
use html5ever::tokenizer::{
    BufferQueue, TagKind, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts,
};
use mail_core::EscapeHatchReason;
use std::cell::{Cell, RefCell};

/// Summary metrics gathered during streaming pre-scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreScanReport {
    pub html_bytes: usize,
    pub tag_count: usize,
    pub max_depth: usize,
    pub max_table_depth: usize,
    pub css_bytes: usize,
    pub max_table_span: u32,
    pub external_img_count: u32,
    pub remote_image_urls: Vec<String>,
}

const VOID_TAGS: &[&str] = &[
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
    "track", "wbr",
];

fn is_void_tag(name: &str) -> bool {
    VOID_TAGS.iter().any(|&v| v.eq_ignore_ascii_case(name))
}

struct PreScanSink {
    tag_count: Cell<usize>,
    depth: Cell<usize>,
    max_depth: Cell<usize>,
    table_depth: Cell<usize>,
    max_table_depth: Cell<usize>,
    css_bytes: Cell<usize>,
    max_table_span: Cell<u32>,
    external_img_count: Cell<u32>,
    remote_image_urls: RefCell<Vec<String>>,
    in_style: Cell<bool>,
    aborted: Cell<Option<EscapeHatchReason>>,
}

impl PreScanSink {
    fn new() -> Self {
        Self {
            tag_count: Cell::new(0),
            depth: Cell::new(0),
            max_depth: Cell::new(0),
            table_depth: Cell::new(0),
            max_table_depth: Cell::new(0),
            css_bytes: Cell::new(0),
            max_table_span: Cell::new(0),
            external_img_count: Cell::new(0),
            remote_image_urls: RefCell::new(Vec::new()),
            in_style: Cell::new(false),
            aborted: Cell::new(None),
        }
    }

    fn abort(&self, reason: EscapeHatchReason) {
        if self.aborted.get().is_none() {
            self.aborted.set(Some(reason));
        }
    }

    fn record_remote_url(&self, raw: &str) {
        let val = raw.trim();
        if !is_remote_http_url(val) {
            return;
        }
        let mut urls = self.remote_image_urls.borrow_mut();
        if !urls.iter().any(|u| u == val) {
            self.external_img_count
                .set(self.external_img_count.get().saturating_add(1));
            if urls.len() < 64 {
                urls.push(val.to_owned());
            }
        }
    }
}

fn is_remote_http_url(raw: &str) -> bool {
    raw.get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
        || raw
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
}

fn extract_css_remote_urls(css: &str, sink: &PreScanSink) {
    let lower = css.to_ascii_lowercase();
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find("url(") {
        let start = pos + rel + 4;
        let Some(end_rel) = lower[start..].find(')') else {
            break;
        };
        let raw_inner = css[start..start + end_rel]
            .trim()
            .trim_matches(|c| c == '"' || c == '\'');
        let cleaned = raw_inner.replace("&amp;", "&");
        sink.record_remote_url(&cleaned);
        pos = start + end_rel + 1;
    }
}

impl TokenSink for PreScanSink {
    type Handle = ();

    fn process_token(&self, token: Token, _line_number: u64) -> TokenSinkResult<Self::Handle> {
        if self.aborted.get().is_some() {
            return TokenSinkResult::Continue;
        }

        match token {
            Token::TagToken(tag) => {
                let name = tag.name.as_ref();
                match tag.kind {
                    TagKind::StartTag => {
                        let count = self.tag_count.get() + 1;
                        self.tag_count.set(count);
                        if count > crate::PreScanLimits::MAX_TAGS {
                            self.abort(EscapeHatchReason::TagsExceeded);
                            return TokenSinkResult::Continue;
                        }

                        if !tag.self_closing && !is_void_tag(name) {
                            let new_depth = self.depth.get() + 1;
                            self.depth.set(new_depth);
                            if new_depth > self.max_depth.get() {
                                self.max_depth.set(new_depth);
                            }
                            if new_depth > crate::PreScanLimits::MAX_NESTING_DEPTH {
                                self.abort(EscapeHatchReason::NestingTooDeep);
                                return TokenSinkResult::Continue;
                            }
                        }

                        if name.eq_ignore_ascii_case("style") {
                            self.in_style.set(true);
                        }
                        if name.eq_ignore_ascii_case("table") {
                            let td = self.table_depth.get() + 1;
                            self.table_depth.set(td);
                            if td > self.max_table_depth.get() {
                                self.max_table_depth.set(td);
                            }
                        }

                        for attr in &tag.attrs {
                            let attr_name: &str = attr.name.local.as_ref();
                            if attr_name.eq_ignore_ascii_case("style") {
                                let total = self.css_bytes.get().saturating_add(attr.value.len());
                                self.css_bytes.set(total);
                                if total > crate::PreScanLimits::MAX_CSS_BYTES {
                                    self.abort(EscapeHatchReason::HtmlTooLarge);
                                    return TokenSinkResult::Continue;
                                }
                                extract_css_remote_urls(attr.value.as_ref(), self);
                            } else if (name.eq_ignore_ascii_case("td")
                                || name.eq_ignore_ascii_case("th"))
                                && (attr_name.eq_ignore_ascii_case("colspan")
                                    || attr_name.eq_ignore_ascii_case("rowspan"))
                            {
                                if let Ok(span) = attr.value.trim().parse::<u32>() {
                                    if span > self.max_table_span.get() {
                                        self.max_table_span.set(span);
                                    }
                                    if span > crate::PreScanLimits::MAX_TABLE_SPAN {
                                        self.abort(EscapeHatchReason::TagsExceeded);
                                        return TokenSinkResult::Continue;
                                    }
                                }
                            } else if (name.eq_ignore_ascii_case("img")
                                && attr_name.eq_ignore_ascii_case("src"))
                                || (matches!(
                                    name.to_ascii_lowercase().as_str(),
                                    "td" | "th" | "table" | "tr" | "div" | "body"
                                ) && attr_name.eq_ignore_ascii_case("background"))
                            {
                                let val = attr.value.trim().replace("&amp;", "&");
                                self.record_remote_url(&val);
                            }
                        }
                    }
                    TagKind::EndTag => {
                        if name.eq_ignore_ascii_case("style") {
                            self.in_style.set(false);
                        }
                        if name.eq_ignore_ascii_case("table") {
                            self.table_depth.set(self.table_depth.get().saturating_sub(1));
                        }
                        if !is_void_tag(name) {
                            self.depth.set(self.depth.get().saturating_sub(1));
                        }
                    }
                }
            }
            Token::CharacterTokens(text) if self.in_style.get() => {
                let total = self.css_bytes.get().saturating_add(text.len());
                self.css_bytes.set(total);
                if total > crate::PreScanLimits::MAX_CSS_BYTES {
                    self.abort(EscapeHatchReason::HtmlTooLarge);
                    return TokenSinkResult::Continue;
                }
                extract_css_remote_urls(text.as_ref(), self);
            }
            _ => {}
        }

        TokenSinkResult::Continue
    }
}

/// Streams `html` in 16 KiB UTF-8 chunks through `html5ever`'s tokenizer and
/// aborts immediately if any structural or CSS resource budget is exceeded.
pub fn pre_scan_html(html: &str) -> Result<PreScanReport, EscapeHatchReason> {
    if html.len() > crate::PreScanLimits::MAX_HTML_BYTES {
        return Err(EscapeHatchReason::HtmlTooLarge);
    }

    let tokenizer = Tokenizer::new(PreScanSink::new(), TokenizerOpts::default());
    let queue = BufferQueue::default();

    const CHUNK_BYTES: usize = 16_384;
    let mut start = 0usize;
    while start < html.len() {
        let mut end = (start + CHUNK_BYTES).min(html.len());
        while end < html.len() && !html.is_char_boundary(end) {
            end -= 1;
        }
        queue.push_back(StrTendril::from(&html[start..end]));
        let _ = tokenizer.feed(&queue);
        if let Some(reason) = tokenizer.sink.aborted.get() {
            return Err(reason);
        }
        start = end;
    }

    tokenizer.end();
    if let Some(reason) = tokenizer.sink.aborted.get() {
        return Err(reason);
    }

    let remote_image_urls = tokenizer.sink.remote_image_urls.borrow().clone();
    Ok(PreScanReport {
        html_bytes: html.len(),
        tag_count: tokenizer.sink.tag_count.get(),
        max_depth: tokenizer.sink.max_depth.get(),
        max_table_depth: tokenizer.sink.max_table_depth.get(),
        css_bytes: tokenizer.sink.css_bytes.get(),
        max_table_span: tokenizer.sink.max_table_span.get(),
        external_img_count: tokenizer.sink.external_img_count.get(),
        remote_image_urls,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_html_passes_prescan() {
        let html = r#"<html><body><p>Hello<br><img src="https://cdn.example/a.png"></p></body></html>"#;
        let report = pre_scan_html(html).expect("valid html");
        assert_eq!(report.external_img_count, 1);
        assert!(report.max_depth <= 4);
    }

    #[test]
    fn void_tags_do_not_inflate_nesting_depth() {
        let mut html = String::from("<div>");
        for _ in 0..200 {
            html.push_str("<br><hr><img src=\"cid:x\">");
        }
        html.push_str("</div>");
        let report = pre_scan_html(&html).expect("void tags stay shallow");
        assert_eq!(report.max_depth, 1);
    }

    #[test]
    fn excessive_nesting_aborts_early() {
        let depth = crate::PreScanLimits::MAX_NESTING_DEPTH + 4;
        let html = format!("{}{}", "<div>".repeat(depth), "</div>".repeat(depth));
        assert_eq!(pre_scan_html(&html), Err(EscapeHatchReason::NestingTooDeep));
    }

    #[test]
    fn excessive_tag_count_aborts() {
        let count = crate::PreScanLimits::MAX_TAGS + 5;
        let html = "<span></span>".repeat(count);
        assert_eq!(pre_scan_html(&html), Err(EscapeHatchReason::TagsExceeded));
    }

    #[test]
    fn huge_table_span_aborts() {
        let html = format!("<table><tr><td colspan=\"{}\">x</td></tr></table>", crate::PreScanLimits::MAX_TABLE_SPAN + 1);
        assert_eq!(pre_scan_html(&html), Err(EscapeHatchReason::TagsExceeded));
    }

    #[test]
    fn oversized_style_block_aborts() {
        let css = "p { color: red; }\n".repeat(40_000);
        let html = format!("<style>{css}</style><p>hi</p>");
        assert_eq!(pre_scan_html(&html), Err(EscapeHatchReason::HtmlTooLarge));
    }
}
