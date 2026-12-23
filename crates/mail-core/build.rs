use serde::Deserialize;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

const TOKENS_REL: &str = "../../design/tokens.toml";

#[derive(Deserialize)]
struct TokensDoc {
    meta: MetaDoc,
    radius: RadiusDoc,
    spacing: SpacingDoc,
    layout: LayoutDoc,
    motion: MotionDoc,
    typography: TypographyDoc,
    light: ThemeDoc,
    dark: ThemeDoc,
    high_contrast: ThemeDoc,
    palette: PaletteDoc,
}

#[derive(Deserialize)]
struct MetaDoc {
    version: String,
    base_font_size_px: u16,
}

#[derive(Deserialize)]
struct RadiusDoc {
    base: f32,
    sm_ratio: f32,
    md_ratio: f32,
    lg_ratio: f32,
    xl_ratio: f32,
}

#[derive(Deserialize)]
struct SpacingDoc {
    s1: u16,
    s2: u16,
    s3: u16,
    s4: u16,
    s5: u16,
    s6: u16,
    s8: u16,
}

#[derive(Deserialize)]
struct LayoutDoc {
    titlebar_height: u16,
    activity_rail_width: u16,
    sidebar_default_width: u16,
    sidebar_min_width: u16,
    sidebar_max_width: u16,
    list_default_width: u16,
    list_min_width: u16,
    list_max_width: u16,
    toolbar_height: u16,
    reader_min_width: u16,
    min_window_width: u16,
    min_window_height: u16,
    tile_size_px: u32,
}

#[derive(Deserialize)]
struct MotionDoc {
    fast_ms: u16,
    base_ms: u16,
    slow_ms: u16,
    enter_easing: String,
    exit_easing: String,
}

#[derive(Deserialize)]
struct TypographyDoc {
    cjk_fallback: [String; 5],
}

#[derive(Deserialize)]
struct ThemeDoc {
    surface: SurfaceDoc,
    fill: FillDoc,
    border: BorderDoc,
    text: TextDoc,
    accent: AccentDoc,
    status: StatusDoc,
}

#[derive(Deserialize)]
struct SurfaceDoc {
    chrome: String,
    sidebar: String,
    list: String,
    reader: String,
    paper: String,
    raised: String,
}

#[derive(Deserialize)]
struct FillDoc {
    subtle_alpha: f32,
    hover_alpha: f32,
    pressed_alpha: f32,
    selected: String,
}

#[derive(Deserialize)]
struct BorderDoc {
    subtle: String,
    strong: String,
}

#[derive(Deserialize)]
struct TextDoc {
    primary: String,
    secondary: String,
    tertiary: String,
    on_accent: String,
}

#[derive(Deserialize)]
struct AccentDoc {
    default: String,
    hover: String,
    subtle: String,
}

#[derive(Deserialize)]
struct StatusDoc {
    success: String,
    neutral: String,
    warning: String,
    danger: String,
    privacy: String,
    info: String,
}

#[derive(Deserialize)]
struct PaletteDoc {
    folders: FoldersDoc,
    accounts: AccountsDoc,
}

#[derive(Deserialize)]
struct FoldersDoc {
    inbox: String,
    star: String,
    sent: String,
    archive: String,
    spam: String,
    trash: String,
    drafts: String,
}

#[derive(Deserialize)]
struct AccountsDoc {
    colors: [String; 12],
}

fn parse_rgb(hex: &str) -> (u8, u8, u8) {
    let h = hex.trim().trim_start_matches('#');
    assert!(
        h.len() == 6 && h.bytes().all(|b| b.is_ascii_hexdigit()),
        "expected #RRGGBB color, got `{hex}`"
    );
    let byte = |i: usize| u8::from_str_radix(&h[i..i + 2], 16).expect("validated hex");
    (byte(0), byte(2), byte(4))
}

fn ctor(hex: &str) -> String {
    let (r, g, b) = parse_rgb(hex);
    format!("RgbColor::new({r}, {g}, {b})")
}

fn theme_expr(t: &ThemeDoc) -> String {
    let mut s = String::from("ThemeTokens {\n");
    let _ = writeln!(
        s,
        "    surface: SurfacePalette {{ chrome: {}, sidebar: {}, list: {}, reader: {}, paper: {}, raised: {} }},",
        ctor(&t.surface.chrome),
        ctor(&t.surface.sidebar),
        ctor(&t.surface.list),
        ctor(&t.surface.reader),
        ctor(&t.surface.paper),
        ctor(&t.surface.raised),
    );
    let _ = writeln!(
        s,
        "    fill: FillScale {{ subtle_alpha: {:?}, hover_alpha: {:?}, pressed_alpha: {:?}, selected: {} }},",
        t.fill.subtle_alpha,
        t.fill.hover_alpha,
        t.fill.pressed_alpha,
        ctor(&t.fill.selected),
    );
    let _ = writeln!(
        s,
        "    border: BorderPalette {{ subtle: {}, strong: {} }},",
        ctor(&t.border.subtle),
        ctor(&t.border.strong),
    );
    let _ = writeln!(
        s,
        "    text: TextPalette {{ primary: {}, secondary: {}, tertiary: {}, on_accent: {} }},",
        ctor(&t.text.primary),
        ctor(&t.text.secondary),
        ctor(&t.text.tertiary),
        ctor(&t.text.on_accent),
    );
    let _ = writeln!(
        s,
        "    accent: AccentPalette {{ default: {}, hover: {}, subtle: {} }},",
        ctor(&t.accent.default),
        ctor(&t.accent.hover),
        ctor(&t.accent.subtle),
    );
    let _ = writeln!(
        s,
        "    status: StatusPalette {{ success: {}, neutral: {}, warning: {}, danger: {}, privacy: {}, info: {} }},",
        ctor(&t.status.success),
        ctor(&t.status.neutral),
        ctor(&t.status.warning),
        ctor(&t.status.danger),
        ctor(&t.status.privacy),
        ctor(&t.status.info),
    );
    s.push('}');
    s
}

fn generate(doc: &TokensDoc) -> String {
    let mut s = String::from(PRELUDE);
    let _ = writeln!(s, "\npub const TOKENS_VERSION: &str = {:?};", doc.meta.version);
    let _ = writeln!(s, "pub const BASE_FONT_SIZE_PX: u16 = {};", doc.meta.base_font_size_px);
    let _ = writeln!(s, "pub const RADIUS_BASE_DEFAULT: f32 = {:?};", doc.radius.base);
    let _ = writeln!(s, "const RADIUS_SM_RATIO: f32 = {:?};", doc.radius.sm_ratio);
    let _ = writeln!(s, "const RADIUS_MD_RATIO: f32 = {:?};", doc.radius.md_ratio);
    let _ = writeln!(s, "const RADIUS_LG_RATIO: f32 = {:?};", doc.radius.lg_ratio);
    let _ = writeln!(s, "const RADIUS_XL_RATIO: f32 = {:?};", doc.radius.xl_ratio);

    let _ = writeln!(s, "\npub const LIGHT_THEME: ThemeTokens = {};", theme_expr(&doc.light));
    let _ = writeln!(s, "\npub const DARK_THEME: ThemeTokens = {};", theme_expr(&doc.dark));
    let _ = writeln!(
        s,
        "\npub const HIGH_CONTRAST_THEME: ThemeTokens = {};",
        theme_expr(&doc.high_contrast)
    );

    let _ = writeln!(
        s,
        "\npub const SPACING: SpacingScale = SpacingScale {{ s1: {}, s2: {}, s3: {}, s4: {}, s5: {}, s6: {}, s8: {} }};",
        doc.spacing.s1, doc.spacing.s2, doc.spacing.s3, doc.spacing.s4, doc.spacing.s5, doc.spacing.s6, doc.spacing.s8
    );

    let _ = writeln!(
        s,
        "\npub const LAYOUT: LayoutMetrics = LayoutMetrics {{ \
         titlebar_height: {}, activity_rail_width: {}, sidebar_default_width: {}, \
         sidebar_min_width: {}, sidebar_max_width: {}, list_default_width: {}, \
         list_min_width: {}, list_max_width: {}, toolbar_height: {}, \
         reader_min_width: {}, min_window_width: {}, min_window_height: {}, \
         tile_size_px: {} }};",
        doc.layout.titlebar_height,
        doc.layout.activity_rail_width,
        doc.layout.sidebar_default_width,
        doc.layout.sidebar_min_width,
        doc.layout.sidebar_max_width,
        doc.layout.list_default_width,
        doc.layout.list_min_width,
        doc.layout.list_max_width,
        doc.layout.toolbar_height,
        doc.layout.reader_min_width,
        doc.layout.min_window_width,
        doc.layout.min_window_height,
        doc.layout.tile_size_px
    );

    let _ = writeln!(
        s,
        "\npub const MOTION: MotionSpec = MotionSpec {{ fast_ms: {}, base_ms: {}, slow_ms: {}, enter_easing: {:?}, exit_easing: {:?} }};",
        doc.motion.fast_ms, doc.motion.base_ms, doc.motion.slow_ms, doc.motion.enter_easing, doc.motion.exit_easing
    );

    let cjk: Vec<String> = doc.typography.cjk_fallback.iter().map(|x| format!("{x:?}")).collect();
    let _ = writeln!(s, "\npub const CJK_FALLBACK_ORDER: [&str; 5] = [{}];", cjk.join(", "));

    let acc: Vec<String> = doc.palette.accounts.colors.iter().map(|x| ctor(x)).collect();
    let _ = writeln!(s, "\npub const ACCOUNT_PALETTE: [RgbColor; 12] = [\n    {},\n];", acc.join(",\n    "));

    let _ = writeln!(
        s,
        "\npub const FOLDER_PALETTE: [(&str, RgbColor); 7] = [\n\
         \x20   (\"inbox\", {}),\n\
         \x20   (\"star\", {}),\n\
         \x20   (\"sent\", {}),\n\
         \x20   (\"archive\", {}),\n\
         \x20   (\"spam\", {}),\n\
         \x20   (\"trash\", {}),\n\
         \x20   (\"drafts\", {}),\n\
         ];",
        ctor(&doc.palette.folders.inbox),
        ctor(&doc.palette.folders.star),
        ctor(&doc.palette.folders.sent),
        ctor(&doc.palette.folders.archive),
        ctor(&doc.palette.folders.spam),
        ctor(&doc.palette.folders.trash),
        ctor(&doc.palette.folders.drafts),
    );
    s
}

const PRELUDE: &str = r#"// @generated by crates/mail-core/build.rs from design/tokens.toml. DO NOT EDIT.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RgbColor {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

impl RgbColor {
    pub const fn new(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }

    pub const fn to_rgb_u32(self) -> u32 {
        ((self.r as u32) << 16) | ((self.g as u32) << 8) | (self.b as u32)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SurfacePalette {
    pub chrome: RgbColor,
    pub sidebar: RgbColor,
    pub list: RgbColor,
    pub reader: RgbColor,
    pub paper: RgbColor,
    pub raised: RgbColor,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FillScale {
    pub subtle_alpha: f32,
    pub hover_alpha: f32,
    pub pressed_alpha: f32,
    pub selected: RgbColor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BorderPalette {
    pub subtle: RgbColor,
    pub strong: RgbColor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TextPalette {
    pub primary: RgbColor,
    pub secondary: RgbColor,
    pub tertiary: RgbColor,
    pub on_accent: RgbColor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccentPalette {
    pub default: RgbColor,
    pub hover: RgbColor,
    pub subtle: RgbColor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusPalette {
    pub success: RgbColor,
    pub neutral: RgbColor,
    pub warning: RgbColor,
    pub danger: RgbColor,
    pub privacy: RgbColor,
    pub info: RgbColor,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ThemeTokens {
    pub surface: SurfacePalette,
    pub fill: FillScale,
    pub border: BorderPalette,
    pub text: TextPalette,
    pub accent: AccentPalette,
    pub status: StatusPalette,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RadiusScale {
    pub sm: f32,
    pub md: f32,
    pub lg: f32,
    pub xl: f32,
}

impl RadiusScale {
    pub const fn from_base(base: f32) -> Self {
        Self {
            sm: base * RADIUS_SM_RATIO,
            md: base * RADIUS_MD_RATIO,
            lg: base * RADIUS_LG_RATIO,
            xl: base * RADIUS_XL_RATIO,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpacingScale {
    pub s1: u16,
    pub s2: u16,
    pub s3: u16,
    pub s4: u16,
    pub s5: u16,
    pub s6: u16,
    pub s8: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayoutMetrics {
    pub titlebar_height: u16,
    pub activity_rail_width: u16,
    pub sidebar_default_width: u16,
    pub sidebar_min_width: u16,
    pub sidebar_max_width: u16,
    pub list_default_width: u16,
    pub list_min_width: u16,
    pub list_max_width: u16,
    pub toolbar_height: u16,
    pub reader_min_width: u16,
    pub min_window_width: u16,
    pub min_window_height: u16,
    pub tile_size_px: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MotionSpec {
    pub fast_ms: u16,
    pub base_ms: u16,
    pub slow_ms: u16,
    pub enter_easing: &'static str,
    pub exit_easing: &'static str,
}
"#;

fn main() {
    let manifest_dir =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR is not set"));
    let tokens_path = manifest_dir.join(TOKENS_REL);
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed={TOKENS_REL}");

    let raw = fs::read_to_string(&tokens_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", tokens_path.display()));
    let doc: TokensDoc = toml::from_str(&raw)
        .unwrap_or_else(|e| panic!("failed to parse {}: {e}", tokens_path.display()));

    let out_path = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR is not set"))
        .join("generated_tokens.rs");
    fs::write(&out_path, generate(&doc))
        .unwrap_or_else(|e| panic!("failed to write {}: {e}", out_path.display()));
}
