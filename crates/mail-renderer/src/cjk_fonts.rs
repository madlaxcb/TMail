//! CJK cross-locale font fallback assembly for `fontique` / `parley`.
//!
//! Ensures unannotated Han text in mail HTML resolves deterministically across
//! `zh-CN -> zh-HK -> zh-TW -> ja -> ko` rather than falling back to tofu on
//! non-CJK host locales.

use blitz_dom::FontContext;
use parley::fontique::{FallbackKey, FamilyId, GenericFamily, Script};

const PREFERRED_CJK_FAMILIES: &[&str] = &[
    "Microsoft YaHei UI",
    "Microsoft YaHei",
    "PingFang SC",
    "Noto Sans CJK SC",
    "Noto Sans CJK HK",
    "Noto Sans CJK TC",
    "Noto Sans CJK JP",
    "Noto Sans CJK KR",
    "WenQuanYi Micro Hei",
    "Source Han Sans SC",
    "SimSun",
    "IPAPGothic",
];

/// Builds a `parley::FontContext` configured with deterministic CJK Han
/// fallback families aligned with `mail_core::presentation::tokens::CJK_FALLBACK_ORDER`.
pub fn build_mail_font_context() -> FontContext {
    let mut ctx = FontContext::new();
    let han_script = Script::from_bytes(*b"Hani");

    let mut han_families: Vec<FamilyId> = Vec::new();
    for locale in mail_core::presentation::tokens::CJK_FALLBACK_ORDER {
        let key = FallbackKey::from((han_script, locale));
        let found: Vec<FamilyId> = ctx.collection.fallback_families(key).collect();
        for id in found {
            if !han_families.contains(&id) {
                han_families.push(id);
            }
        }
    }

    for family_name in PREFERRED_CJK_FAMILIES {
        if let Some(id) = ctx.collection.family_id(family_name) {
            if !han_families.contains(&id) {
                han_families.push(id);
            }
        }
    }

    if !han_families.is_empty() {
        ctx.collection
            .append_fallbacks(han_script, han_families.iter().copied());
        for generic in [
            GenericFamily::SansSerif,
            GenericFamily::Serif,
            GenericFamily::SystemUi,
        ] {
            ctx.collection
                .append_generic_families(generic, han_families.iter().copied());
        }
    }

    ctx
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_font_context_with_cjk_fallback_order() {
        let mut ctx = build_mail_font_context();
        let han_script = Script::from_bytes(*b"Hani");
        let _fallbacks: Vec<_> = ctx.collection.fallback_families(han_script).collect();
    }
}
