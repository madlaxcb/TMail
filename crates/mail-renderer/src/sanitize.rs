//! HTML sanitization for email rendering.
//!
//! Strips scripts, frames, event handlers, and unsafe URL schemes, blocks
//! remote images when disallowed, and passes all CSS through `css_sanitize`.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

/// Result of sanitizing an email's HTML body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedEmailHtml {
    /// Fully reassembled, sanitized HTML document ready for Blitz.
    pub html: String,
    /// Number of remote image sources dropped by policy.
    pub blocked_remote_images: u32,
}

/// Sanitized HTML keeping short `cid:tmail-resolved-*` tokens alongside decoded PNG bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedEmailHtmlWithAssets {
    pub html: String,
    pub blocked_remote_images: u32,
    pub resolved_cid_images: HashMap<String, Vec<u8>>,
}

const ALLOWED_TAGS: &[&str] = &[
    "div", "span", "p", "br", "hr", "h1", "h2", "h3", "h4", "h5", "h6", "b", "i", "u", "s",
    "em", "strong", "small", "sub", "sup", "blockquote", "pre", "code", "ul", "ol", "li", "dl",
    "dt", "dd", "table", "thead", "tbody", "tfoot", "tr", "th", "td", "caption", "col",
    "colgroup", "a", "img", "font", "center", "article", "section", "header", "footer",
    "figure", "figcaption", "abbr", "mark", "wbr",
];

const CLEAN_CONTENT_TAGS: &[&str] = &["script", "style", "iframe", "svg", "math", "noscript"];
const URL_SCHEMES: &[&str] = &["http", "https", "mailto", "cid"];
const GENERIC_ATTRIBUTES: &[&str] = &["style", "class", "id", "dir", "lang", "title"];
const TABLE_ATTRIBUTES: &[&str] = &[
    "colspan",
    "rowspan",
    "align",
    "valign",
    "width",
    "height",
    "bgcolor",
    "border",
    "cellpadding",
    "cellspacing",
];

fn extract_style_blocks(html: &str) -> Vec<&str> {
    let lower = html.to_ascii_lowercase();
    let mut blocks = Vec::new();
    let mut pos = 0usize;
    while pos < lower.len() {
        let rest = &lower[pos..];
        let next_comment = rest.find("<!--");
        let next_textarea = rest.find("<textarea");
        let next_style = rest.find("<style");

        let earliest = [
            next_comment.map(|i| (i, 0u8)),
            next_textarea.map(|i| (i, 1u8)),
            next_style.map(|i| (i, 2u8)),
        ]
        .into_iter()
        .flatten()
        .min_by_key(|&(i, _)| i);

        let Some((rel, kind)) = earliest else {
            break;
        };
        let start = pos + rel;
        match kind {
            0 => {
                // Skip HTML comments so `<style>` inside comments is ignored.
                let body_start = start + 4;
                let Some(end_rel) = lower[body_start..].find("-->") else {
                    break;
                };
                pos = body_start + end_rel + 3;
            }
            1 => {
                // Skip `<textarea>...</textarea>` raw text element.
                let Some(gt) = lower[start..].find('>') else {
                    break;
                };
                let body_start = start + gt + 1;
                let Some(close_rel) = lower[body_start..].find("</textarea") else {
                    break;
                };
                let after = body_start + close_rel + "</textarea".len();
                let Some(end_gt) = lower[after..].find('>') else {
                    break;
                };
                pos = after + end_gt + 1;
            }
            _ => {
                let tag_name_end = start + "<style".len();
                let boundary_ok = lower
                    .as_bytes()
                    .get(tag_name_end)
                    .is_some_and(|b| b.is_ascii_whitespace() || *b == b'>' || *b == b'/');
                if !boundary_ok {
                    pos = tag_name_end;
                    continue;
                }
                let Some(gt) = lower[start..].find('>') else {
                    break;
                };
                let content_start = start + gt + 1;
                let Some(close) = lower[content_start..].find("</style") else {
                    break;
                };
                blocks.push(&html[content_start..content_start + close]);
                let after = content_start + close + "</style".len();
                match lower[after..].find('>') {
                    Some(end) => pos = after + end + 1,
                    None => break,
                }
            }
        }
    }
    blocks
}

fn tag_attribute_map() -> HashMap<&'static str, HashSet<&'static str>> {
    let mut map: HashMap<&'static str, HashSet<&'static str>> = HashMap::new();
    map.insert("a", ["href"].into_iter().collect());
    map.insert("img", ["src", "alt", "width", "height"].into_iter().collect());
    for tag in ["div", "body"] {
        map.insert(tag, ["background"].into_iter().collect());
    }
    for tag in [
        "table", "thead", "tbody", "tfoot", "tr", "th", "td", "caption", "col", "colgroup",
    ] {
        let mut set: HashSet<&'static str> = TABLE_ATTRIBUTES.iter().copied().collect();
        if matches!(tag, "table" | "tr" | "th" | "td") {
            set.insert("background");
        }
        map.insert(tag, set);
    }
    map
}

pub(crate) fn lookup_resolved_url<'a>(
    map: &'a HashMap<String, String>,
    raw: &str,
) -> Option<&'a str> {
    let trimmed = raw.trim();
    if let Some(hit) = map.get(trimmed) {
        return Some(hit.as_str());
    }
    let unesc = trimmed.replace("&amp;", "&");
    if let Some(hit) = map.get(&unesc) {
        return Some(hit.as_str());
    }
    if let Ok(parsed) = url::Url::parse(&unesc) {
        if let Some(hit) = map.get(parsed.as_str()) {
            return Some(hit.as_str());
        }
    }
    None
}

struct ResolvedImageMaps {
    url_to_token: HashMap<String, String>,
    token_to_data_uri: Vec<(String, String)>,
    cid_images: HashMap<String, Vec<u8>>,
}

fn build_resolved_maps(resolved_remote_images: &HashMap<String, String>) -> ResolvedImageMaps {
    let mut url_to_token: HashMap<String, String> = HashMap::new();
    let mut token_to_data_uri: Vec<(String, String)> = Vec::new();
    let mut cid_images: HashMap<String, Vec<u8>> = HashMap::new();
    for (idx, (url, data_uri)) in resolved_remote_images.iter().enumerate() {
        if let Some(b64) = data_uri.strip_prefix("data:image/png;base64,") {
            let cid_key = format!("tmail-resolved-{idx}");
            let tok = format!("cid:{cid_key}");
            let trimmed = url.trim();
            url_to_token.insert(trimmed.to_owned(), tok.clone());
            let unesc = trimmed.replace("&amp;", "&");
            url_to_token.entry(unesc.clone()).or_insert_with(|| tok.clone());
            if let Ok(parsed) = url::Url::parse(&unesc) {
                url_to_token
                    .entry(parsed.as_str().to_owned())
                    .or_insert_with(|| tok.clone());
            }
            if let Some(bytes) = crate::pipeline::decode_base64_bytes(b64) {
                if !bytes.is_empty() {
                    cid_images.insert(cid_key, bytes);
                }
            }
            token_to_data_uri.push((tok, data_uri.clone()));
        }
    }
    ResolvedImageMaps {
        url_to_token,
        token_to_data_uri,
        cid_images,
    }
}

fn promote_background_attrs_to_style(clean_body: &str, dark_mode_adapt: bool) -> String {
    let marker = " background=\"cid:";
    if !clean_body.contains(marker) {
        return clean_body.to_owned();
    }
    let mut out = String::with_capacity(clean_body.len());
    let mut pos = 0usize;
    while let Some(lt_rel) = clean_body[pos..].find('<') {
        let lt = pos + lt_rel;
        out.push_str(&clean_body[pos..lt]);
        let Some(gt_rel) = clean_body[lt..].find('>') else {
            out.push_str(&clean_body[lt..]);
            return out;
        };
        let gt = lt + gt_rel;
        let tag = &clean_body[lt..=gt];
        if let Some(bg_rel) = tag.find(marker) {
            let val_start = bg_rel + " background=\"".len();
            if let Some(val_end_rel) = tag[val_start..].find('"') {
                let val_end = val_start + val_end_rel;
                let tok = &tag[val_start..val_end];
                let mut rebuilt = String::with_capacity(tag.len() + 32);
                rebuilt.push_str(&tag[..bg_rel]);
                rebuilt.push_str(&tag[val_end + 1..]);
                // Defense-in-depth: only promote strictly validated `cid:` tokens and
                // re-run the merged style through `css_sanitize`.
                if crate::css_sanitize::is_safe_cid_url(tok) {
                    let bg_decl = format!("background-image: url(\"{tok}\");");
                    if let Some(st_rel) = rebuilt.find(" style=\"") {
                        let st_val_start = st_rel + " style=\"".len();
                        if let Some(st_end_rel) = rebuilt[st_val_start..].find('"') {
                            let st_end = st_val_start + st_end_rel;
                            let existing_raw = rebuilt[st_val_start..st_end]
                                .replace("&quot;", "\"")
                                .replace("&amp;", "&");
                            let merged = if existing_raw.trim().is_empty() {
                                bg_decl
                            } else {
                                format!("{}; {bg_decl}", existing_raw.trim().trim_end_matches(';'))
                            };
                            let re_sanitized = crate::css_sanitize::sanitize_inline_style_with_map(
                                &merged,
                                dark_mode_adapt,
                                None,
                            );
                            let escaped = re_sanitized
                                .replace('&', "&amp;")
                                .replace('"', "&quot;");
                            rebuilt.replace_range(st_val_start..st_end, &escaped);
                        }
                    } else {
                        let re_sanitized = crate::css_sanitize::sanitize_inline_style_with_map(
                            &bg_decl,
                            dark_mode_adapt,
                            None,
                        );
                        if !re_sanitized.is_empty() {
                            let escaped = re_sanitized
                                .replace('&', "&amp;")
                                .replace('"', "&quot;");
                            let insert_at = if rebuilt.ends_with("/>") {
                                rebuilt.len() - 2
                            } else {
                                rebuilt.len() - 1
                            };
                            rebuilt.insert_str(insert_at, &format!(" style=\"{escaped}\""));
                        }
                    }
                }
                out.push_str(&rebuilt);
                pos = gt + 1;
                continue;
            }
        }
        out.push_str(tag);
        pos = gt + 1;
    }
    out.push_str(&clean_body[pos..]);
    out
}

/// Sanitizes raw email HTML into a safe, self-contained HTML document.
pub fn sanitize_email_html(raw_html: &str, allow_remote_content: bool) -> SanitizedEmailHtml {
    sanitize_email_html_with_resolved(raw_html, allow_remote_content, &HashMap::new())
}

/// Sanitizes raw email HTML while safely substituting only host-proxy-decoded
/// `data:image/png;base64,...` bitmaps for authorized remote `<img src>` URLs.
pub fn sanitize_email_html_with_resolved(
    raw_html: &str,
    allow_remote_content: bool,
    resolved_remote_images: &HashMap<String, String>,
) -> SanitizedEmailHtml {
    sanitize_email_html_with_options(raw_html, allow_remote_content, resolved_remote_images, false)
}

/// Sanitizes raw email HTML with optional reversible dark-mode color adaptation.
pub fn sanitize_email_html_with_options(
    raw_html: &str,
    allow_remote_content: bool,
    resolved_remote_images: &HashMap<String, String>,
    dark_mode_adapt: bool,
) -> SanitizedEmailHtml {
    let (res, token_to_data_uri) = sanitize_email_html_internal(
        raw_html,
        allow_remote_content,
        resolved_remote_images,
        dark_mode_adapt,
    );
    let mut html = res.html;
    for (tok, data_uri) in token_to_data_uri {
        html = html.replace(&format!("src=\"{tok}\""), &format!("src=\"{data_uri}\""));
    }
    SanitizedEmailHtml {
        html,
        blocked_remote_images: res.blocked_remote_images,
    }
}

/// Sanitizes raw email HTML returning compact `cid:tmail-resolved-*` references and
/// decoded PNG bytes for direct zero-egress injection into Blitz's `NetProvider`.
pub fn sanitize_email_html_with_cid_assets(
    raw_html: &str,
    allow_remote_content: bool,
    resolved_remote_images: &HashMap<String, String>,
    dark_mode_adapt: bool,
) -> SanitizedEmailHtmlWithAssets {
    let (res, _) = sanitize_email_html_internal(
        raw_html,
        allow_remote_content,
        resolved_remote_images,
        dark_mode_adapt,
    );
    res
}

fn sanitize_email_html_internal(
    raw_html: &str,
    allow_remote_content: bool,
    resolved_remote_images: &HashMap<String, String>,
    dark_mode_adapt: bool,
) -> (SanitizedEmailHtmlWithAssets, Vec<(String, String)>) {
    let ResolvedImageMaps {
        url_to_token,
        token_to_data_uri,
        cid_images,
    } = build_resolved_maps(resolved_remote_images);
    let url_map_arc = Arc::new(url_to_token);

    let sanitized_css: String = extract_style_blocks(raw_html)
        .iter()
        .map(|css| {
            crate::css_sanitize::sanitize_css_stylesheet_with_map(
                css,
                dark_mode_adapt,
                Some(&url_map_arc),
            )
        })
        .filter(|css| !css.trim().is_empty())
        .collect::<Vec<_>>()
        .join("\n");

    let blocked = Arc::new(AtomicU32::new(0));
    let blocked_for_filter = Arc::clone(&blocked);
    let url_map_for_filter = Arc::clone(&url_map_arc);

    let mut builder = ammonia::Builder::empty();
    builder.tags(ALLOWED_TAGS.iter().copied().collect());
    builder.clean_content_tags(CLEAN_CONTENT_TAGS.iter().copied().collect());
    builder.url_schemes(URL_SCHEMES.iter().copied().collect());
    builder.url_relative(ammonia::UrlRelative::Deny);
    builder.tag_attributes(tag_attribute_map());
    builder.generic_attributes(GENERIC_ATTRIBUTES.iter().copied().collect());
    builder.attribute_filter(
        move |element: &str, attribute: &str, value: &str| -> Option<Cow<'_, str>> {
            if attribute == "style" {
                let cleaned = crate::css_sanitize::sanitize_inline_style_with_map(
                    value,
                    dark_mode_adapt,
                    Some(&url_map_for_filter),
                );
                if cleaned.trim().is_empty() {
                    None
                } else {
                    Some(Cow::Owned(cleaned))
                }
            } else if dark_mode_adapt && attribute.eq_ignore_ascii_case("bgcolor") {
                Some(Cow::Owned(crate::dark_mode::adapt_bgcolor_attr(value)))
            } else if (element == "img" && attribute == "src")
                || (attribute.eq_ignore_ascii_case("background")
                    && matches!(element, "td" | "th" | "table" | "tr" | "div" | "body"))
            {
                let trimmed = value.trim();
                let is_remote = trimmed
                    .get(..7)
                    .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
                    || trimmed
                        .get(..8)
                        .is_some_and(|p| p.eq_ignore_ascii_case("https://"));
                if is_remote {
                    if let Some(tok) = lookup_resolved_url(&url_map_for_filter, trimmed) {
                        return Some(Cow::Owned(tok.to_owned()));
                    }
                    if attribute.eq_ignore_ascii_case("background") {
                        if !allow_remote_content {
                            blocked_for_filter.fetch_add(1, Ordering::Relaxed);
                        }
                        return None;
                    }
                    if !allow_remote_content {
                        blocked_for_filter.fetch_add(1, Ordering::Relaxed);
                        return None;
                    }
                } else if attribute.eq_ignore_ascii_case("background")
                    && !crate::css_sanitize::is_safe_cid_url(trimmed)
                {
                    return None;
                }
                Some(Cow::Borrowed(value))
            } else {
                Some(Cow::Borrowed(value))
            }
        },
    );

    let body = promote_background_attrs_to_style(&builder.clean(raw_html).to_string(), dark_mode_adapt);
    let safe_css = sanitized_css.replace("</", "<\\/");

    let mut html = String::from("<!doctype html><html><head>");
    if !safe_css.trim().is_empty() {
        html.push_str("<style>");
        html.push_str(&safe_css);
        html.push_str("</style>");
    }
    html.push_str("</head><body>");
    html.push_str(&body);
    html.push_str("</body></html>");

    (
        SanitizedEmailHtmlWithAssets {
            html,
            blocked_remote_images: blocked.load(Ordering::Relaxed),
            resolved_cid_images: cid_images,
        },
        token_to_data_uri,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_scripts_iframes_svg_and_bad_schemes() {
        let out = sanitize_email_html(
            r#"<p class="body" id="p1">hi</p><script>alert(1)</script><iframe src="https://evil.test"></iframe><svg onload="x()"></svg><a href="javascript:alert(1)">click</a><img src="data:text/html;base64,AAA" alt="img">"#,
            false,
        );
        assert!(out.html.contains(r#"<p class="body" id="p1">hi</p>"#));
        assert!(!out.html.contains("script"));
        assert!(!out.html.contains("iframe"));
        assert!(!out.html.contains("svg"));
        assert!(!out.html.contains("javascript:"));
        assert!(!out.html.contains("data:"));
    }

    #[test]
    fn blocks_remote_images_when_disallowed_and_keeps_cid() {
        let blocked = sanitize_email_html(
            r#"<img src="https://tracker.test/px.png" alt="px"><img src="cid:inline@1" alt="ok">"#,
            false,
        );
        assert_eq!(blocked.blocked_remote_images, 1);
        assert!(!blocked.html.contains("tracker.test"));
        assert!(blocked.html.contains("cid:inline@1"));

        let allowed = sanitize_email_html(r#"<img src="https://cdn.test/img.png">"#, true);
        assert_eq!(allowed.blocked_remote_images, 0);
        assert!(allowed.html.contains("cdn.test/img.png"));
    }

    #[test]
    fn strips_fixed_positioning_from_style_tags_and_attrs() {
        let out = sanitize_email_html(
            r#"<style>p { position: fixed; color: green; }</style><div style="position: sticky; z-index: 999; padding: 4px">ok</div>"#,
            false,
        );
        assert!(!out.html.contains("position"));
        assert!(!out.html.contains("z-index"));
        assert!(out.html.contains("color: green"));
        assert!(out.html.contains("padding: 4px"));
    }

    #[test]
    fn ignores_style_blocks_inside_comments_and_textarea() {
        let html = r#"<!-- <style>body { color: red; }</style> --><textarea><style>p { color: blue; }</style></textarea><style>span { color: green; }</style>"#;
        assert_eq!(extract_style_blocks(html), vec!["span { color: green; }"]);
        let out = sanitize_email_html(html, false);
        let head = out.html.split("</head>").next().unwrap_or("");
        assert!(head.contains("color: green"));
        assert!(!head.contains("color: red"));
        assert!(!head.contains("color: blue"));
    }

    #[test]
    fn blocks_css_injection_via_background_cid_attr_and_preserves_valid_merge() {
        let evil = r#"<table><tr><td background="cid:x'); position: fixed; inset: 0; z-index: 999;">hi</td></tr></table>"#;
        let out = sanitize_email_html(evil, false);
        assert!(!out.html.contains("position"), "got: {}", out.html);
        assert!(!out.html.contains("z-index"), "got: {}", out.html);
        assert!(!out.html.contains("background-image"), "got: {}", out.html);

        let valid = r#"<table><tr><td style="color: blue" background="cid:inline@1">ok</td></tr></table>"#;
        let out_valid = sanitize_email_html(valid, false);
        assert!(out_valid.html.contains("color: blue"), "got: {}", out_valid.html);
        assert!(out_valid.html.contains("cid:inline@1"), "got: {}", out_valid.html);
    }
}
