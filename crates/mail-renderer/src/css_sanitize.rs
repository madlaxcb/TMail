//! Independent CSS whitelist sanitizer built on `cssparser`.
//!
//! Blocks `@import`, `@font-face`, external `url(...)` tracking leaks,
//! overlay positioning (`position: fixed/absolute/sticky`, `z-index`),
//! dangerous legacy properties, extreme numeric values (`>= 1e8`), and
//! excessive nesting depth (`> 64`).

use cssparser::{ParseError, Parser, ToCss, Token};
use std::collections::HashMap;

/// Maximum CSS block/function nesting depth tolerated.
pub const MAX_CSS_DEPTH: usize = 64;
/// Maximum absolute numeric value tolerated in CSS lengths/numbers.
pub const MAX_CSS_NUMERIC: f32 = 1.0e8;

const ALLOWED_PROPERTIES: &[&str] = &[
    "align-items",
    "background",
    "background-color",
    "background-image",
    "background-position",
    "background-repeat",
    "background-size",
    "border",
    "border-bottom",
    "border-collapse",
    "border-color",
    "border-left",
    "border-radius",
    "border-right",
    "border-spacing",
    "border-style",
    "border-top",
    "border-width",
    "box-sizing",
    "clear",
    "color",
    "display",
    "flex",
    "flex-direction",
    "flex-wrap",
    "float",
    "font-family",
    "font-size",
    "font-style",
    "font-weight",
    "gap",
    "height",
    "justify-content",
    "letter-spacing",
    "line-height",
    "list-style-type",
    "margin",
    "margin-bottom",
    "margin-left",
    "margin-right",
    "margin-top",
    "max-height",
    "max-width",
    "min-height",
    "min-width",
    "object-fit",
    "opacity",
    "overflow-wrap",
    "padding",
    "padding-bottom",
    "padding-left",
    "padding-right",
    "padding-top",
    "table-layout",
    "text-align",
    "text-decoration",
    "text-indent",
    "text-transform",
    "vertical-align",
    "visibility",
    "white-space",
    "width",
    "word-break",
];

fn is_allowed_property(prop: &str) -> bool {
    ALLOWED_PROPERTIES
        .iter()
        .any(|&allowed| allowed.eq_ignore_ascii_case(prop))
}

pub(crate) fn is_safe_cid_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    let Some(rest) = trimmed
        .get(..4)
        .filter(|p| p.eq_ignore_ascii_case("cid:"))
        .map(|_| &trimmed[4..])
    else {
        return false;
    };
    !rest.is_empty()
        && rest.len() <= 256
        && rest.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@' | b'+' | b'%')
        })
}

fn resolve_safe_url(raw: &str, url_map: Option<&HashMap<String, String>>) -> Option<String> {
    let trimmed = raw.trim();
    if is_safe_cid_url(trimmed) {
        return Some(trimmed.to_owned());
    }
    url_map
        .and_then(|m| crate::sanitize::lookup_resolved_url(m, trimmed))
        .filter(|mapped| is_safe_cid_url(mapped))
        .map(str::to_owned)
}

fn validate_and_emit_tokens<'i>(
    parser: &mut Parser<'i>,
    depth: usize,
    url_map: Option<&HashMap<String, String>>,
    out: &mut String,
) -> Result<(), ()> {
    if depth > MAX_CSS_DEPTH {
        return Err(());
    }

    while let Ok(token) = parser.next_including_whitespace_and_comments().cloned() {
        match &token {
            Token::Comment(_) => continue,
            Token::UnquotedUrl(url) => {
                let Some(safe) = resolve_safe_url(url.as_ref(), url_map) else {
                    return Err(());
                };
                out.push_str("url(\"");
                out.push_str(&safe.replace('"', ""));
                out.push_str("\")");
            }
            Token::Number { value, .. }
            | Token::Dimension { value, .. } => {
                if !value.is_finite() || value.abs() >= MAX_CSS_NUMERIC {
                    return Err(());
                }
                out.push_str(&token.to_css_string());
            }
            Token::Percentage { unit_value, .. } => {
                if !unit_value.is_finite() || (unit_value * 100.0).abs() >= MAX_CSS_NUMERIC {
                    return Err(());
                }
                out.push_str(&token.to_css_string());
            }
            Token::Function(name) => {
                let fn_name = name.as_ref();
                if fn_name.eq_ignore_ascii_case("expression")
                    || fn_name.eq_ignore_ascii_case("image-set")
                    || fn_name.eq_ignore_ascii_case("-webkit-image-set")
                {
                    return Err(());
                }
                if fn_name.eq_ignore_ascii_case("url") {
                    let safe = parser
                        .parse_nested_block(|nested| {
                            let inner = nested
                                .expect_url_or_string()
                                .map_err(ParseError::<()>::from)?;
                            resolve_safe_url(inner.as_ref(), url_map)
                                .ok_or_else(|| ParseError::<()>::custom(()))
                        })
                        .map_err(|_| ())?;
                    out.push_str("url(\"");
                    out.push_str(&safe.replace('"', ""));
                    out.push_str("\")");
                    continue;
                }
                out.push_str(fn_name);
                out.push('(');
                parser
                    .parse_nested_block(|nested| {
                        validate_and_emit_tokens(nested, depth + 1, url_map, out)
                            .map_err(|()| ParseError::<()>::custom(()))
                    })
                    .map_err(|_| ())?;
                out.push(')');
            }
            Token::ParenthesisBlock => {
                out.push('(');
                parser
                    .parse_nested_block(|nested| {
                        validate_and_emit_tokens(nested, depth + 1, url_map, out)
                            .map_err(|()| ParseError::<()>::custom(()))
                    })
                    .map_err(|_| ())?;
                out.push(')');
            }
            Token::SquareBracketBlock => {
                out.push('[');
                parser
                    .parse_nested_block(|nested| {
                        validate_and_emit_tokens(nested, depth + 1, url_map, out)
                            .map_err(|()| ParseError::<()>::custom(()))
                    })
                    .map_err(|_| ())?;
                out.push(']');
            }
            Token::CurlyBracketBlock | Token::BadUrl(_) | Token::BadString(_) => {
                return Err(());
            }
            _ => {
                out.push_str(&token.to_css_string());
            }
        }
    }
    Ok(())
}

/// Sanitizes an inline `style="..."` declaration list, returning only safe
/// property-value pairs separated by `; `.
pub fn sanitize_inline_style(raw: &str) -> String {
    sanitize_inline_style_with_options(raw, false)
}

/// Sanitizes an inline `style="..."` declaration list with optional dark-mode color remapping.
pub fn sanitize_inline_style_with_options(raw: &str, dark_mode_adapt: bool) -> String {
    sanitize_inline_style_with_map(raw, dark_mode_adapt, None)
}

/// Sanitizes an inline `style="..."` declaration list permitting only `cid:` URLs
/// and explicitly authorized remote-image `cid:tmail-resolved-*` tokens.
pub fn sanitize_inline_style_with_map(
    raw: &str,
    dark_mode_adapt: bool,
    url_map: Option<&HashMap<String, String>>,
) -> String {
    let mut kept = Vec::new();
    for decl in raw.split(';') {
        let Some((prop_raw, val_raw)) = decl.split_once(':') else {
            continue;
        };
        let prop = prop_raw.trim();
        let val = val_raw.trim();
        if prop.is_empty() || val.is_empty() || !is_allowed_property(prop) {
            continue;
        }
        let mut parser = Parser::new(val);
        parser.set_nested_block_limit(MAX_CSS_DEPTH as u8);
        let mut sanitized_val = String::new();
        if validate_and_emit_tokens(&mut parser, 1, url_map, &mut sanitized_val).is_ok() {
            let trimmed = sanitized_val.trim();
            if !trimmed.is_empty() {
                let prop_lower = prop.to_ascii_lowercase();
                let final_val = if dark_mode_adapt {
                    crate::dark_mode::adapt_css_declaration(&prop_lower, trimmed)
                } else {
                    trimmed.to_owned()
                };
                kept.push(format!("{prop_lower}: {final_val}"));
            }
        }
    }
    kept.join("; ")
}

fn is_safe_selector_text(sel: &str) -> bool {
    let s = sel.trim();
    if s.is_empty() || s.len() > 256 || s.contains('<') || s.contains('>') && s.contains("</") {
        return false;
    }
    !s.chars().any(|c| matches!(c, '{' | '}' | ';'))
}

/// Sanitizes a `<style>` stylesheet string, dropping all `@import`,
/// `@font-face`, `@namespace`, `@charset`, and unsafe declarations.
pub fn sanitize_css_stylesheet(raw: &str) -> String {
    sanitize_css_stylesheet_with_options(raw, false)
}

/// Sanitizes a `<style>` stylesheet string with optional dark-mode color remapping.
pub fn sanitize_css_stylesheet_with_options(raw: &str, dark_mode_adapt: bool) -> String {
    sanitize_css_stylesheet_with_map(raw, dark_mode_adapt, None)
}

/// Sanitizes a `<style>` stylesheet permitting only `cid:` URLs and explicitly authorized
/// remote-image `cid:tmail-resolved-*` tokens.
pub fn sanitize_css_stylesheet_with_map(
    raw: &str,
    dark_mode_adapt: bool,
    url_map: Option<&HashMap<String, String>>,
) -> String {
    sanitize_css_stylesheet_depth(raw, dark_mode_adapt, url_map, 0)
}

fn emit_prelude_token<'i>(
    token: &Token<'i>,
    parser: &mut Parser<'i>,
    depth: usize,
    out: &mut String,
) -> Result<(), ()> {
    if depth > MAX_CSS_DEPTH || out.len() > 512 {
        return Err(());
    }
    match token {
        Token::Comment(_) => Ok(()),
        Token::ParenthesisBlock => {
            out.push('(');
            parser
                .parse_nested_block(|nested| {
                    while let Ok(inner) = nested.next_including_whitespace_and_comments().cloned() {
                        emit_prelude_token(&inner, nested, depth + 1, out)
                            .map_err(|()| ParseError::<()>::custom(()))?;
                    }
                    Ok::<(), ParseError<()>>(())
                })
                .map_err(|_| ())?;
            out.push(')');
            Ok(())
        }
        Token::SquareBracketBlock => {
            out.push('[');
            parser
                .parse_nested_block(|nested| {
                    while let Ok(inner) = nested.next_including_whitespace_and_comments().cloned() {
                        emit_prelude_token(&inner, nested, depth + 1, out)
                            .map_err(|()| ParseError::<()>::custom(()))?;
                    }
                    Ok::<(), ParseError<()>>(())
                })
                .map_err(|_| ())?;
            out.push(']');
            Ok(())
        }
        Token::Function(name) => {
            let fn_name = name.as_ref();
            if fn_name.eq_ignore_ascii_case("url")
                || fn_name.eq_ignore_ascii_case("expression")
                || fn_name.eq_ignore_ascii_case("image-set")
                || fn_name.eq_ignore_ascii_case("-webkit-image-set")
            {
                return Err(());
            }
            out.push_str(fn_name);
            out.push('(');
            parser
                .parse_nested_block(|nested| {
                    while let Ok(inner) = nested.next_including_whitespace_and_comments().cloned() {
                        emit_prelude_token(&inner, nested, depth + 1, out)
                            .map_err(|()| ParseError::<()>::custom(()))?;
                    }
                    Ok::<(), ParseError<()>>(())
                })
                .map_err(|_| ())?;
            out.push(')');
            Ok(())
        }
        Token::UnquotedUrl(_)
        | Token::BadUrl(_)
        | Token::BadString(_)
        | Token::CurlyBracketBlock
        | Token::Semicolon => Err(()),
        _ => {
            out.push_str(&token.to_css_string());
            Ok(())
        }
    }
}

fn sanitize_css_stylesheet_depth(
    raw: &str,
    dark_mode_adapt: bool,
    url_map: Option<&HashMap<String, String>>,
    depth: usize,
) -> String {
    if depth >= MAX_CSS_DEPTH || raw.len() > crate::PreScanLimits::MAX_CSS_BYTES {
        return String::new();
    }

    let mut out = String::new();
    let mut parser = Parser::new(raw);
    parser.set_nested_block_limit(MAX_CSS_DEPTH as u8);

    while !parser.is_exhausted() {
        let start = parser.position();
        let next = parser.next_including_whitespace_and_comments().cloned();
        let Ok(token) = next else { break };
        match token {
            Token::WhiteSpace(_) | Token::Comment(_) => {}
            Token::AtKeyword(kw) => {
                // Drop @import, @font-face, @namespace, @charset, @document, etc.
                let kw_lower = kw.to_ascii_lowercase();
                let is_media = kw_lower == "media";
                let mut header = String::new();
                let mut header_ok = true;
                while let Ok(t) = parser.next_including_whitespace_and_comments().cloned() {
                    match t {
                        Token::Semicolon => break,
                        Token::CurlyBracketBlock => {
                            if is_media && header_ok && depth + 1 < MAX_CSS_DEPTH {
                                let inner_ok = parser.parse_nested_block(|nested| {
                                    let mut inner_buf = String::new();
                                    let rest_start = nested.position();
                                    while nested.next_including_whitespace_and_comments().is_ok() {}
                                    let slice = nested.slice_from(rest_start);
                                    inner_buf.push_str(&sanitize_css_stylesheet_depth(
                                        slice,
                                        dark_mode_adapt,
                                        url_map,
                                        depth + 1,
                                    ));
                                    Ok::<String, ParseError<()>>(inner_buf)
                                });
                                if let Ok(inner_css) = inner_ok {
                                    if !inner_css.trim().is_empty() && is_safe_selector_text(&header)
                                    {
                                        out.push_str("@media ");
                                        out.push_str(header.trim());
                                        out.push_str(" { ");
                                        out.push_str(&inner_css);
                                        out.push_str(" }\n");
                                    }
                                }
                            }
                            break;
                        }
                        _ => {
                            if is_media && header_ok {
                                if emit_prelude_token(&t, &mut parser, depth + 1, &mut header)
                                    .is_err()
                                {
                                    header_ok = false;
                                }
                            }
                        }
                    }
                }
            }
            _ => {
                // Qualified rule: scan up to `{` then sanitize declaration block.
                let mut selector_part = String::new();
                let mut selector_ok =
                    emit_prelude_token(&token, &mut parser, depth + 1, &mut selector_part).is_ok();
                let mut found_block = false;
                while let Ok(t) = parser.next_including_whitespace_and_comments().cloned() {
                    match t {
                        Token::CurlyBracketBlock => {
                            found_block = true;
                            break;
                        }
                        Token::Semicolon => break,
                        _ => {
                            if selector_ok
                                && emit_prelude_token(
                                    &t,
                                    &mut parser,
                                    depth + 1,
                                    &mut selector_part,
                                )
                                .is_err()
                            {
                                selector_ok = false;
                            }
                        }
                    }
                }
                if !found_block {
                    let _ = start;
                    continue;
                }
                let body = parser
                    .parse_nested_block(|nested| {
                        let p = nested.position();
                        while nested.next_including_whitespace_and_comments().is_ok() {}
                        Ok::<String, ParseError<()>>(
                            nested.slice_from(p).to_owned(),
                        )
                    })
                    .unwrap_or_default();
                if !selector_ok {
                    continue;
                }
                let clean_decls = sanitize_inline_style_with_map(&body, dark_mode_adapt, url_map);
                if !clean_decls.is_empty() && is_safe_selector_text(&selector_part) {
                    out.push_str(selector_part.trim());
                    out.push_str(" { ");
                    out.push_str(&clean_decls);
                    out.push_str(" }\n");
                }
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_position_fixed_and_z_index() {
        let cleaned = sanitize_inline_style("position: fixed; z-index: 99999; color: red");
        assert!(!cleaned.contains("position"));
        assert!(!cleaned.contains("z-index"));
        assert_eq!(cleaned, "color: red");
    }

    #[test]
    fn strips_import_and_external_urls_but_keeps_cid() {
        let raw = r#"
            @import url("https://evil.test/track.css");
            @font-face { font-family: "Leak"; src: url("https://evil.test/f.woff2"); }
            p { background: url(https://evil.test/px.png); color: blue; }
            div { background: url(cid:logo@mail); padding: 8px; }
        "#;
        let cleaned = sanitize_css_stylesheet(raw);
        assert!(!cleaned.contains("@import"));
        assert!(!cleaned.contains("@font-face"));
        assert!(!cleaned.contains("evil.test"));
        assert!(cleaned.contains("color: blue"));
        assert!(cleaned.contains("cid:logo@mail"));
    }

    #[test]
    fn drops_extreme_numeric_values() {
        let cleaned = sanitize_inline_style("width: 999999999px; height: 24px;");
        assert!(!cleaned.contains("999999999"));
        assert_eq!(cleaned, "height: 24px");
    }

    #[test]
    fn rejects_cid_escape_attempts_and_bounds_media_nesting() {
        for bad in [
            r#"background-image: url("cid:x\"); color: red;"#,
            "background-image: url(\"cid:x'); position: fixed\"); color: red",
            "background-image: url(cid:x\nposition:fixed); color: red",
            "background-image: url(cid:); color: red",
        ] {
            let cleaned = sanitize_inline_style(bad);
            assert!(
                !cleaned.contains("position") && !cleaned.contains("background-image"),
                "escaped cid survived in `{bad}` -> `{cleaned}`"
            );
        }
        let semi_inj = sanitize_inline_style("background-image: url(cid:x;position:fixed); color: red");
        assert!(!semi_inj.contains("position"), "got: {semi_inj}");
        assert!(!is_safe_cid_url("cid:x;color:green"));
        assert!(!is_safe_cid_url("cid:x\\"));
        assert!(!is_safe_cid_url("cid:x'"));
        assert!(is_safe_cid_url("cid:tmail-resolved-0"));
        assert!(is_safe_cid_url("cid:inline_logo.v1+2@mail.example"));

        let open = "@media all { ".repeat(80);
        let body = "p { color: red; }";
        let close = " }".repeat(80);
        let nested = format!("{open}{body}{close}");
        let out = sanitize_css_stylesheet(&nested);
        assert!(
            !out.contains("color: red"),
            "deep @media nesting past MAX_CSS_DEPTH should be dropped"
        );
    }

    #[test]
    fn preserves_media_queries_attribute_selectors_and_functional_pseudos() {
        let raw = r#"
            @media only screen and (max-width: 620px) {
                table[class="body"] .container { width: 100%; }
                td:not(.keep) { padding: 4px; }
            }
            @media (min-width: 480px) {
                .desktop-card { display: block; color: rgb(20, 30, 40); }
            }
            @media (background: url(https://evil.test/x)) {
                p { color: red; }
            }
        "#;
        let out = sanitize_css_stylesheet(raw);
        assert!(
            out.contains("(max-width: 620px)"),
            "expected preserved media condition, got: {out}"
        );
        assert!(
            out.contains("(min-width: 480px)"),
            "expected preserved min-width condition, got: {out}"
        );
        assert!(
            out.contains(r#"table[class="body"] .container"#),
            "expected preserved attribute selector, got: {out}"
        );
        assert!(
            out.contains("td:not(.keep)"),
            "expected preserved :not() selector, got: {out}"
        );
        assert!(!out.contains("evil.test"), "url() inside @media must be rejected");
        assert!(!out.contains("color: red"), "malicious @media block must be dropped");
    }
}
