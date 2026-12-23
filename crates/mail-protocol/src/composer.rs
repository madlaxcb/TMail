//! Zero-`unsafe` restricted Email Markdown compiler, strict quoted-text
//! escaper (`rust_mail_client_plan_v1.5.md` §7.2), external recipient domain
//! flagger, and sanitized `.eml` file exporter.

use mail_core::presentation::tokens::{LIGHT_THEME, RgbColor};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use url::Url;

fn css_hex(c: RgbColor) -> String {
    format!("#{:02x}{:02x}{:02x}", c.r, c.g, c.b)
}

const MAX_MARKDOWN_INPUT_BYTES: usize = 512 * 1024;
const MAX_INLINE_DEPTH: u8 = 4;

/// Result of compiling user Markdown into clean inline-styled email HTML + plain text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledMarkdown {
    pub html: String,
    pub plain_text: String,
    pub link_targets: Vec<String>,
}

/// Escapes Markdown syntax control characters (`\`, `[`, `]`, `(`, `)`, `*`, `_`, `~`,
/// `` ` ``, `<`, `>`, `#`) in untrusted Stage 1 quoted plain text before adding `> `
/// so quoted email bodies can never turn into clickable phishing links or HTML tags.
pub fn escape_markdown_quote(raw_plain: &str) -> String {
    let normalized = raw_plain.replace("\r\n", "\n").replace('\r', "\n");
    let mut out = String::with_capacity(normalized.len() + 64);
    for (idx, line) in normalized.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str("> ");
        for ch in line.chars() {
            if matches!(
                ch,
                '\\' | '[' | ']' | '(' | ')' | '*' | '_' | '~' | '`' | '<' | '>' | '#'
            ) {
                out.push('\\');
            }
            out.push(ch);
        }
    }
    out
}

/// Compiles restricted author Markdown into inline-styled email HTML (`multipart/alternative`).
/// Raw HTML tags, external `![img](...)`, and non-`http`/`https`/`mailto` links are stripped
/// or downgraded to escaped literal text.
pub fn compile_restricted_markdown_to_email_html(md: &str) -> CompiledMarkdown {
    let bounded = if md.len() > MAX_MARKDOWN_INPUT_BYTES {
        let mut end = MAX_MARKDOWN_INPUT_BYTES;
        while !md.is_char_boundary(end) && end > 0 {
            end -= 1;
        }
        &md[..end]
    } else {
        md
    };

    let normalized = bounded.replace("\r\n", "\n").replace('\r', "\n");
    let mut link_targets = Vec::new();
    let mut body = String::with_capacity(normalized.len() * 2 + 128);
    let mut in_code_block = false;
    let mut in_ul = false;
    let mut in_ol = false;
    let mut in_quote = false;

    let close_blocks = |buf: &mut String, ul: &mut bool, ol: &mut bool, q: &mut bool| {
        if *ul {
            buf.push_str("</ul>\n");
            *ul = false;
        }
        if *ol {
            buf.push_str("</ol>\n");
            *ol = false;
        }
        if *q {
            buf.push_str("</blockquote>\n");
            *q = false;
        }
    };

    let lines: Vec<&str> = normalized.lines().collect();
    let mut i = 0usize;
    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();
        if trimmed.starts_with("```") {
            close_blocks(&mut body, &mut in_ul, &mut in_ol, &mut in_quote);
            if in_code_block {
                body.push_str("</code></pre>\n");
                in_code_block = false;
            } else {
                body.push_str(&format!(
                    "<pre style=\"background:{};padding:10px;border-radius:6px;font-family:monospace;white-space:pre-wrap;\"><code>",
                    css_hex(LIGHT_THEME.surface.chrome)
                ));
                in_code_block = true;
            }
            i += 1;
            continue;
        }

        if in_code_block {
            body.push_str(&html_escape(line));
            body.push('\n');
            i += 1;
            continue;
        }

        if trimmed.is_empty() {
            close_blocks(&mut body, &mut in_ul, &mut in_ol, &mut in_quote);
            i += 1;
            continue;
        }

        // GFM pipe table: header row followed by valid delimiter row (`|---|---|`).
        if i + 1 < lines.len() && trimmed.contains('|') {
            if let Some(alignments) = parse_table_delimiter_row(lines[i + 1]) {
                let header_cells = split_table_row(trimmed);
                if header_cells.len() == alignments.len() {
                    close_blocks(&mut body, &mut in_ul, &mut in_ol, &mut in_quote);
                    let border = css_hex(LIGHT_THEME.border.subtle);
                    let header_bg = css_hex(LIGHT_THEME.surface.chrome);
                    body.push_str(
                        "<table style=\"border-collapse:collapse;margin:10px 0;font-size:13px;max-width:100%;\">\n<thead>\n<tr>",
                    );
                    for (col_idx, cell) in header_cells.iter().enumerate() {
                        let align = alignments[col_idx];
                        let inner = render_inline(cell, &mut link_targets);
                        body.push_str(&format!(
                            "<th style=\"border:1px solid {border};background:{header_bg};padding:6px 10px;text-align:{align};font-weight:600;\">{inner}</th>"
                        ));
                    }
                    body.push_str("</tr>\n</thead>\n<tbody>\n");
                    i += 2;
                    while i < lines.len() {
                        let row_trimmed = lines[i].trim();
                        if row_trimmed.is_empty()
                            || !row_trimmed.contains('|')
                            || row_trimmed.starts_with("```")
                            || strip_heading_prefix(row_trimmed).is_some()
                            || row_trimmed == ">"
                            || row_trimmed.starts_with("> ")
                            || is_horizontal_rule(row_trimmed)
                        {
                            break;
                        }
                        let row_cells = split_table_row(row_trimmed);
                        body.push_str("<tr>");
                        for (col_idx, align) in alignments.iter().enumerate() {
                            let cell = row_cells.get(col_idx).map(String::as_str).unwrap_or("");
                            let inner = render_inline(cell, &mut link_targets);
                            body.push_str(&format!(
                                "<td style=\"border:1px solid {border};padding:6px 10px;text-align:{align};\">{inner}</td>"
                            ));
                        }
                        body.push_str("</tr>\n");
                        i += 1;
                    }
                    body.push_str("</tbody>\n</table>\n");
                    continue;
                }
            }
        }

        if is_horizontal_rule(trimmed) {
            close_blocks(&mut body, &mut in_ul, &mut in_ol, &mut in_quote);
            body.push_str(&format!(
                "<hr style=\"border:none;border-top:1px solid {};margin:12px 0;\"/>\n",
                css_hex(LIGHT_THEME.border.subtle)
            ));
        } else if let Some((level, rest)) = strip_heading_prefix(trimmed) {
            close_blocks(&mut body, &mut in_ul, &mut in_ol, &mut in_quote);
            let inner = render_inline(rest, &mut link_targets);
            let style = match level {
                1 => "margin:14px 0 8px;font-size:20px;",
                2 => "margin:12px 0 6px;font-size:17px;",
                3 => "margin:10px 0 6px;font-size:15px;",
                _ => "margin:8px 0 4px;font-size:14px;",
            };
            body.push_str(&format!("<h{level} style=\"{style}\">{inner}</h{level}>\n"));
        } else if trimmed == ">" || trimmed.starts_with("> ") {
            if in_ul {
                body.push_str("</ul>\n");
                in_ul = false;
            }
            if in_ol {
                body.push_str("</ol>\n");
                in_ol = false;
            }
            if !in_quote {
                body.push_str(&format!(
                    "<blockquote style=\"margin:8px 0;padding:4px 12px;border-left:3px solid {};color:{};\">",
                    css_hex(LIGHT_THEME.border.subtle),
                    css_hex(LIGHT_THEME.text.secondary)
                ));
                in_quote = true;
            } else {
                body.push_str("<br/>");
            }
            let content = trimmed.strip_prefix("> ").unwrap_or("");
            body.push_str(&render_inline(content, &mut link_targets));
        } else if let Some(rest) = trimmed.strip_prefix("- ").or_else(|| trimmed.strip_prefix("* ")) {
            if in_quote {
                body.push_str("</blockquote>\n");
                in_quote = false;
            }
            if in_ol {
                body.push_str("</ol>\n");
                in_ol = false;
            }
            if !in_ul {
                body.push_str("<ul style=\"margin:6px 0 6px 20px;\">\n");
                in_ul = true;
            }
            let inner = render_inline(rest, &mut link_targets);
            body.push_str(&format!("<li>{inner}</li>\n"));
        } else if let Some(rest) = strip_ordered_list_prefix(trimmed) {
            if in_quote {
                body.push_str("</blockquote>\n");
                in_quote = false;
            }
            if in_ul {
                body.push_str("</ul>\n");
                in_ul = false;
            }
            if !in_ol {
                body.push_str("<ol style=\"margin:6px 0 6px 20px;\">\n");
                in_ol = true;
            }
            let inner = render_inline(rest, &mut link_targets);
            body.push_str(&format!("<li>{inner}</li>\n"));
        } else {
            close_blocks(&mut body, &mut in_ul, &mut in_ol, &mut in_quote);
            let inner = render_inline(trimmed, &mut link_targets);
            body.push_str(&format!("<p style=\"margin:6px 0;line-height:1.5;\">{inner}</p>\n"));
        }
        i += 1;
    }

    if in_code_block {
        body.push_str("</code></pre>\n");
    }
    close_blocks(&mut body, &mut in_ul, &mut in_ol, &mut in_quote);

    let html = format!(
        "<!doctype html><html><body style=\"font-family:sans-serif;font-size:14px;color:{};\">\n{body}</body></html>",
        css_hex(LIGHT_THEME.text.primary)
    );
    CompiledMarkdown {
        html,
        plain_text: normalized,
        link_targets,
    }
}

fn strip_heading_prefix(line: &str) -> Option<(u8, &str)> {
    let hashes = line.bytes().take_while(|&b| b == b'#').count();
    if (1..=6).contains(&hashes) && line.as_bytes().get(hashes) == Some(&b' ') {
        Some((hashes as u8, &line[hashes + 1..]))
    } else {
        None
    }
}

fn is_horizontal_rule(line: &str) -> bool {
    let mut marker: Option<char> = None;
    let mut count = 0usize;
    for ch in line.chars() {
        if matches!(ch, ' ' | '\t') {
            continue;
        }
        if matches!(ch, '-' | '*' | '_') {
            if let Some(m) = marker {
                if m != ch {
                    return false;
                }
            } else {
                marker = Some(ch);
            }
            count += 1;
        } else {
            return false;
        }
    }
    count >= 3
}

fn split_table_row(line: &str) -> Vec<String> {
    let trimmed = line.trim();
    let inner = trimmed.strip_prefix('|').unwrap_or(trimmed);
    let chars: Vec<char> = inner.chars().collect();
    let mut cells = Vec::new();
    let mut current = String::new();
    let mut in_code = false;
    let mut i = 0usize;

    while i < chars.len() {
        let ch = chars[i];
        if ch == '\\' && i + 1 < chars.len() {
            if chars[i + 1] == '|' {
                current.push('|');
            } else {
                current.push('\\');
                current.push(chars[i + 1]);
            }
            i += 2;
            continue;
        }
        if ch == '`' {
            in_code = !in_code;
            current.push(ch);
            i += 1;
            continue;
        }
        if ch == '|' && !in_code {
            cells.push(current.trim().to_owned());
            current.clear();
            i += 1;
            continue;
        }
        current.push(ch);
        i += 1;
    }

    // Drop empty trailing segment produced by an unescaped closing `|`.
    let ends_with_pipe = {
        let mut backslashes = 0usize;
        let bytes = trimmed.as_bytes();
        if bytes.last() == Some(&b'|') {
            for &b in bytes[..bytes.len() - 1].iter().rev() {
                if b == b'\\' {
                    backslashes += 1;
                } else {
                    break;
                }
            }
            backslashes.is_multiple_of(2)
        } else {
            false
        }
    };
    let tail = current.trim();
    if !(ends_with_pipe && tail.is_empty()) {
        cells.push(tail.to_owned());
    }
    cells
}

fn parse_table_delimiter_row(line: &str) -> Option<Vec<&'static str>> {
    let trimmed = line.trim();
    if !trimmed.contains('|') {
        return None;
    }
    let cells = split_table_row(trimmed);
    if cells.is_empty() {
        return None;
    }
    let mut aligns = Vec::with_capacity(cells.len());
    for cell in cells {
        let c = cell.trim();
        if c.is_empty() {
            return None;
        }
        let left_colon = c.starts_with(':');
        let right_colon = c.ends_with(':');
        let mid_start = usize::from(left_colon);
        let mid_end = c.len().saturating_sub(usize::from(right_colon));
        if mid_end <= mid_start || !c[mid_start..mid_end].bytes().all(|b| b == b'-') {
            return None;
        }
        let align = match (left_colon, right_colon) {
            (true, true) => "center",
            (false, true) => "right",
            _ => "left",
        };
        aligns.push(align);
    }
    Some(aligns)
}

fn strip_ordered_list_prefix(line: &str) -> Option<&str> {
    let dot = line.find(". ")?;
    if dot > 0 && dot <= 4 && line[..dot].chars().all(|c| c.is_ascii_digit()) {
        Some(&line[dot + 2..])
    } else {
        None
    }
}

fn render_inline(input: &str, links_out: &mut Vec<String>) -> String {
    render_inline_depth(input, links_out, 0)
}

fn render_inline_depth(input: &str, links_out: &mut Vec<String>, depth: u8) -> String {
    if depth >= MAX_INLINE_DEPTH {
        return html_escape(input);
    }
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len() + 16);
    let mut i = 0usize;

    while i < chars.len() {
        // Backslash-escaped character (including quoted control chars from `escape_markdown_quote`).
        if chars[i] == '\\' && i + 1 < chars.len() {
            out.push_str(&html_escape_char(chars[i + 1]));
            i += 2;
            continue;
        }

        // Reject inline remote image syntax `![alt](url)` -> render safe plain label only.
        if chars[i] == '!' && i + 1 < chars.len() && chars[i + 1] == '[' {
            if let Some((alt, _, next_i)) = parse_bracket_paren(&chars, i + 1) {
                out.push_str(&format!("[image omitted: {}]", html_escape(&alt)));
                i = next_i;
                continue;
            }
        }

        // Inline link `[label](url)` -> allow ONLY http/https/mailto.
        if chars[i] == '[' {
            if let Some((label, href, next_i)) = parse_bracket_paren(&chars, i) {
                if let Some(safe_url) = validate_composer_link(&href) {
                    links_out.push(safe_url.clone());
                    out.push_str(&format!(
                        "<a href=\"{}\" style=\"color:{};\">{}</a>",
                        html_escape(&safe_url),
                        css_hex(LIGHT_THEME.accent.default),
                        html_escape(&label)
                    ));
                } else {
                    out.push_str(&format!(
                        "{} [blocked link scheme]",
                        html_escape(&label)
                    ));
                }
                i = next_i;
                continue;
            }
        }

        // Inline code `` `code` ``
        if chars[i] == '`' {
            if let Some(rel_end) = chars[i + 1..].iter().position(|&c| c == '`') {
                let code: String = chars[i + 1..i + 1 + rel_end].iter().collect();
                out.push_str(&format!(
                    "<code style=\"background:{};padding:1px 4px;border-radius:3px;\">{}</code>",
                    css_hex(LIGHT_THEME.surface.chrome),
                    html_escape(&code)
                ));
                i = i + 1 + rel_end + 1;
                continue;
            }
        }

        // Strikethrough `~~text~~`
        if chars[i] == '~' && i + 1 < chars.len() && chars[i + 1] == '~' {
            if let Some(end) = find_double_marker(&chars, i + 2, '~') {
                if end > i + 2 {
                    let inner: String = chars[i + 2..end].iter().collect();
                    out.push_str(&format!(
                        "<del>{}</del>",
                        render_inline_depth(&inner, links_out, depth + 1)
                    ));
                    i = end + 2;
                    continue;
                }
            }
        }

        // Bold `**text**`
        if chars[i] == '*' && i + 1 < chars.len() && chars[i + 1] == '*' {
            if let Some(end) = find_double_marker(&chars, i + 2, '*') {
                if end > i + 2 {
                    let inner: String = chars[i + 2..end].iter().collect();
                    out.push_str(&format!(
                        "<strong>{}</strong>",
                        render_inline_depth(&inner, links_out, depth + 1)
                    ));
                    i = end + 2;
                    continue;
                }
            }
        }

        // Italic `*text*`
        if chars[i] == '*' {
            if let Some(rel_end) = chars[i + 1..].iter().position(|&c| c == '*') {
                if rel_end > 0 {
                    let inner: String = chars[i + 1..i + 1 + rel_end].iter().collect();
                    out.push_str(&format!(
                        "<em>{}</em>",
                        render_inline_depth(&inner, links_out, depth + 1)
                    ));
                    i = i + 1 + rel_end + 1;
                    continue;
                }
            }
        }

        out.push_str(&html_escape_char(chars[i]));
        i += 1;
    }

    out
}

fn find_double_marker(chars: &[char], start: usize, marker: char) -> Option<usize> {
    let mut j = start;
    while j + 1 < chars.len() {
        if chars[j] == marker && chars[j + 1] == marker {
            return Some(j);
        }
        j += 1;
    }
    None
}

fn parse_bracket_paren(chars: &[char], open_bracket: usize) -> Option<(String, String, usize)> {
    let mut close_bracket = None;
    let mut j = open_bracket + 1;
    while j < chars.len() {
        if chars[j] == '\\' && j + 1 < chars.len() {
            j += 2;
            continue;
        }
        if chars[j] == ']' {
            close_bracket = Some(j);
            break;
        }
        j += 1;
    }
    let cb = close_bracket?;
    if cb + 1 >= chars.len() || chars[cb + 1] != '(' {
        return None;
    }
    let mut k = cb + 2;
    let mut close_paren = None;
    while k < chars.len() {
        if chars[k] == '\\' && k + 1 < chars.len() {
            k += 2;
            continue;
        }
        if chars[k] == ')' {
            close_paren = Some(k);
            break;
        }
        k += 1;
    }
    let cp = close_paren?;
    let label: String = chars[open_bracket + 1..cb].iter().collect();
    let href: String = chars[cb + 2..cp].iter().collect();
    Some((label, href.trim().to_owned(), cp + 1))
}

fn validate_composer_link(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }
    let parsed = Url::parse(trimmed).ok()?;
    match parsed.scheme() {
        "http" | "https" | "mailto" => Some(parsed.to_string()),
        _ => None,
    }
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        out.push_str(&html_escape_char(ch));
    }
    out
}

fn html_escape_char(ch: char) -> String {
    match ch {
        '&' => "&amp;".to_owned(),
        '<' => "&lt;".to_owned(),
        '>' => "&gt;".to_owned(),
        '"' => "&quot;".to_owned(),
        '\'' => "&#39;".to_owned(),
        other => other.to_string(),
    }
}

/// Returns recipient addresses belonging to external or never-before-seen domains.
pub fn detect_external_or_unseen_recipients(
    sender_email: &str,
    recipients: &[String],
    known_domains: &HashSet<String>,
) -> Vec<String> {
    let sender_domain = email_domain(sender_email);
    let mut warnings = Vec::new();
    for addr in recipients {
        let trimmed = addr.trim();
        let dom = email_domain(trimmed);
        if dom.is_empty() {
            continue;
        }
        let is_internal = !sender_domain.is_empty() && dom.eq_ignore_ascii_case(&sender_domain);
        let is_known = known_domains.contains(&dom);
        if !is_internal && !is_known {
            warnings.push(trimmed.to_owned());
        }
    }
    warnings
}

fn email_domain(addr: &str) -> String {
    addr.trim()
        .trim_matches(|c| matches!(c, '<' | '>' | '"'))
        .rsplit_once('@')
        .map(|(_, d)| d.trim().to_ascii_lowercase())
        .unwrap_or_default()
}

/// Exports raw RFC 5322 email bytes into a sanitized `.eml` file without overwriting existing files.
pub fn export_safe_eml(dest_dir: &Path, subject: &str, raw_eml: &[u8]) -> Result<PathBuf, String> {
    std::fs::create_dir_all(dest_dir)
        .map_err(|e| format!("create eml export directory failed: {e}"))?;

    let mut base = String::with_capacity(subject.len().min(48));
    for ch in subject.chars() {
        if matches!(
            ch,
            '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{061C}'
        ) || ch.is_control()
        {
            continue;
        }
        if matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
            base.push('_');
        } else {
            base.push(ch);
        }
        if base.chars().count() >= 48 {
            break;
        }
    }
    let clean = base.trim().trim_matches(['.', '_']);
    let stem = if clean.is_empty() { "message" } else { clean };

    let mut candidate = dest_dir.join(format!("{stem}.eml"));
    if candidate.exists() {
        for idx in 1..=999 {
            let next = dest_dir.join(format!("{stem}-{idx}.eml"));
            if !next.exists() {
                candidate = next;
                break;
            }
        }
    }
    std::fs::write(&candidate, raw_eml)
        .map_err(|e| format!("write exported eml failed: {e}"))?;
    Ok(candidate)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote_escaping_neutralizes_injected_phishing_links_and_html() {
        let untrusted = "Click [PayPal Login](https://evil.invalid) or <script>alert(1)</script>\n**Urgent** #1";
        let quoted = escape_markdown_quote(untrusted);
        let compiled = compile_restricted_markdown_to_email_html(&quoted);
        assert!(!compiled.html.contains("<a "), "escaped quote must not become clickable link: {}", compiled.html);
        assert!(!compiled.html.contains("<script"), "HTML tags must stay escaped");
        assert!(compiled.html.contains("blockquote"));
    }

    #[test]
    fn restricted_markdown_compiles_safe_formatting_and_blocks_xss_and_images() {
        let md = concat!(
            "# Weekly Sync\n\n",
            "See **notes** and *summary* at [Docs](https://docs.tmail.invalid/spec).\n",
            "Bad: [Trap](javascript:alert(1)) and ![tracker](https://track.invalid/x.png)\n",
            "<img src=x onerror=alert(1)>\n"
        );
        let res = compile_restricted_markdown_to_email_html(md);
        assert!(res.html.contains("<h1"));
        assert!(res.html.contains("<strong>notes</strong>"));
        assert!(res.html.contains("href=\"https://docs.tmail.invalid/spec\""));
        assert!(!res.html.contains("javascript:"));
        assert!(!res.html.contains("<img"));
        assert!(res.html.contains("[image omitted: tracker]"));
        assert!(res.html.contains("&lt;img src=x"));
    }

    #[test]
    fn restricted_markdown_compiles_gfm_tables_hr_headings_and_nested_inline() {
        let md = concat!(
            "#### Details\n\n",
            "| 项目 | 内容 | 对齐 |\n",
            "|---|:---:|---:|\n",
            "| 基线 | `main` & **bold `x`** | ~~old~~ |\n",
            "| 竖线 | `a|b` \\| esc | [Docs](https://docs.tmail.invalid) |\n",
            "| 坏链接 | [Trap](javascript:alert(1)) | <script>alert(1)</script> |\n",
            "| 缺列 |\n\n",
            "---\n"
        );
        let res = compile_restricted_markdown_to_email_html(md);
        assert!(res.html.contains("<h4 "));
        assert!(res.html.contains("<table "));
        assert!(res.html.contains("<thead>"));
        assert!(res.html.contains("<tbody>"));
        assert!(res.html.contains("text-align:center"));
        assert!(res.html.contains("text-align:right"));
        assert!(res.html.contains("<strong>bold <code"));
        assert!(res.html.contains("<del>old</del>"));
        assert!(res.html.contains("a|b"));
        assert!(res.html.contains("| esc"));
        assert!(res.html.contains("href=\"https://docs.tmail.invalid/\""));
        assert!(!res.html.contains("javascript:"));
        assert!(!res.html.contains("<script>"));
        assert!(res.html.contains("&lt;script&gt;"));
        assert!(res.html.contains("<hr "));
        assert_eq!(res.link_targets, vec!["https://docs.tmail.invalid/"]);
    }

    #[test]
    fn external_recipients_and_eml_export_sanitize_correctly() {
        let mut known = HashSet::new();
        known.insert("partner.invalid".to_owned());
        let flagged = detect_external_or_unseen_recipients(
            "alice@corp.invalid",
            &[
                "bob@corp.invalid".to_owned(),
                "elena@partner.invalid".to_owned(),
                "stranger@outside.invalid".to_owned(),
            ],
            &known,
        );
        assert_eq!(flagged, vec!["stranger@outside.invalid".to_owned()]);

        let dir = std::env::temp_dir().join(format!("tmail-eml-{}", uuid::Uuid::new_v4()));
        let path = export_safe_eml(&dir, "../../evil\u{202E}msg", b"From: <a@b>\r\n\r\nHi").unwrap();
        assert!(path.starts_with(&dir));
        assert!(path.extension().is_some_and(|e| e == "eml"));
        assert_eq!(std::fs::read(&path).unwrap(), b"From: <a@b>\r\n\r\nHi");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
