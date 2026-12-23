//! Independent zero-external-resource SVG sanitizer for safe preview/testing.
//!
//! Strictly strips executable tags (`script`, `foreignObject`, `iframe`, `object`,
//! `embed`, `use`, `image`, `feImage`, `animate*`, `set`, `style`), all `on*`
//! event handlers, and any `href`/`xlink:href` pointing to external or active schemes.

use ammonia::Builder;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

pub const MAX_SVG_BYTES: usize = 2 * 1024 * 1024;

const ALLOWED_SVG_TAGS: &[&str] = &[
    "svg",
    "g",
    "path",
    "rect",
    "circle",
    "ellipse",
    "line",
    "polyline",
    "polygon",
    "defs",
    "lineargradient",
    "radialgradient",
    "stop",
    "title",
    "desc",
];

const CLEAN_SVG_CONTENT_TAGS: &[&str] = &[
    "script",
    "style",
    "foreignobject",
    "iframe",
    "object",
    "embed",
    "image",
    "feimage",
    "use",
    "animate",
    "animatemotion",
    "animatetransform",
    "set",
];

const ALLOWED_SVG_ATTRS: &[&str] = &[
    "viewbox",
    "width",
    "height",
    "xmlns",
    "d",
    "fill",
    "fill-opacity",
    "fill-rule",
    "stroke",
    "stroke-width",
    "stroke-linecap",
    "stroke-linejoin",
    "stroke-opacity",
    "opacity",
    "x",
    "y",
    "x1",
    "y1",
    "x2",
    "y2",
    "cx",
    "cy",
    "r",
    "rx",
    "ry",
    "points",
    "transform",
    "offset",
    "stop-color",
    "stop-opacity",
];

/// Sanitizes an SVG document into pure static geometry with zero external references or scripts.
pub fn sanitize_svg(raw_svg: &str) -> Result<String, String> {
    if raw_svg.len() > MAX_SVG_BYTES {
        return Err(format!("SVG payload exceeds {MAX_SVG_BYTES} byte limit"));
    }
    let mut tag_attrs: HashMap<&'static str, HashSet<&'static str>> = HashMap::new();
    let shared: HashSet<&'static str> = ALLOWED_SVG_ATTRS.iter().copied().collect();
    for &tag in ALLOWED_SVG_TAGS {
        tag_attrs.insert(tag, shared.clone());
    }

    let mut builder = Builder::empty();
    builder.tags(ALLOWED_SVG_TAGS.iter().copied().collect());
    builder.clean_content_tags(CLEAN_SVG_CONTENT_TAGS.iter().copied().collect());
    builder.tag_attributes(tag_attrs);
    builder.url_schemes(HashSet::new());
    builder.url_relative(ammonia::UrlRelative::Deny);
    builder.attribute_filter(|_el, attr, val| {
        let lower_attr = attr.to_ascii_lowercase();
        if lower_attr.starts_with("on") || lower_attr.contains("href") {
            return None;
        }
        let lower_val = val.to_ascii_lowercase();
        if lower_val.contains("url(")
            || lower_val.contains("javascript:")
            || lower_val.contains("http://")
            || lower_val.contains("https://")
            || lower_val.contains("file://")
        {
            return None;
        }
        Some(Cow::Borrowed(val))
    });

    Ok(builder.clean(raw_svg).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_scripts_foreign_object_and_external_image_href() {
        let evil = r#"<svg viewBox="0 0 100 100" onload="alert(1)"><script>evil()</script><foreignObject><div>phish</div></foreignObject><image href="file:///etc/passwd"/><use xlink:href="https://evil.invalid/x.svg#a"/><rect x="0" y="0" width="10" height="10" fill="blue"/></svg>"#;
        let clean = sanitize_svg(evil).expect("sanitize svg");
        assert!(clean.contains("<rect"));
        assert!(!clean.contains("script"));
        assert!(!clean.contains("foreignobject"));
        assert!(!clean.contains("onload"));
        assert!(!clean.contains("file://"));
        assert!(!clean.contains("https://"));
    }
}
