//! Settings view (`ui_design_plan_v1.1.md` §13 Phase 5): Appearance & single
//! `radius.base`, dual Shortcut schemes (`Default` / `Gmail`), outbound privacy,
//! notification privacy mode, optional Worker body precaching, and idle memory reclaim.

use crate::theme::TmailPalette;
use gpui::{
    AnyElement, Context, Div, ElementId, Entity, InteractiveElement, IntoElement, ParentElement,
    ScrollHandle, Stateful, StatefulInteractiveElement, Styled, Window, div,
    prelude::FluentBuilder as _, px,
};
use gpui_component::Sizable as _;
use gpui_component::input::{Input, InputState};
use gpui_component::scroll::Scrollbar;
use mail_app_host::storage_bridge::VaultPosture;
use mail_core::domain::{
    AccountRecord, AppSettingsRecord, ReadingPaneLayout, ShortcutScheme, SyncCursorRecord,
    SyncFailureRecord, ThemePreference, UI_ZOOM_STEPS, UiLanguage, WindowStartupMode,
};
use mail_core::presentation::{
    AccountSyncState, BadgeTone, DEFAULT_SHORTCUTS, MessageDensity, shortcut_label_for,
    shortcut_name_localized, tr,
};
use mail_protocol::updater::{
    CURRENT_APP_VERSION, CURRENT_RELEASE_SEQ, UpdateManifestV1, select_platform_artifact,
};
use std::collections::HashSet;

fn settings_chip(
    p: &TmailPalette,
    id: impl Into<ElementId>,
    label: String,
    active: bool,
) -> Stateful<Div> {
    div()
        .id(id)
        .px(px(10.0))
        .py(px(4.0))
        .rounded(p.r_md)
        .bg(if active { p.selected } else { p.subtle_fill })
        .border_1()
        .border_color(if active { p.accent } else { p.border_subtle })
        .text_size(px(11.5))
        .text_color(if active { p.accent } else { p.text_primary })
        .cursor_pointer()
        .child(label)
}

#[allow(clippy::too_many_arguments)]
pub fn render_settings_view<V: 'static>(
    settings: &AppSettingsRecord,
    density: MessageDensity,
    accounts: &[AccountRecord],
    configured_endpoints: &HashSet<String>,
    sync_cursors: &[SyncCursorRecord],
    sync_failures: &[SyncFailureRecord],
    pending_delete_account_id: Option<&str>,
    precache_note: Option<&str>,
    prerender_cache_count: usize,
    prerender_in_flight: bool,
    update_url_input: &Entity<InputState>,
    update_checking: bool,
    update_downloading: bool,
    available_update: Option<&UpdateManifestV1>,
    update_note: Option<&str>,
    vault_posture: &VaultPosture,
    vault_pw_editor_open: bool,
    vault_pw_show: bool,
    vault_pw_busy: bool,
    vault_pw_note: Option<&(BadgeTone, String)>,
    vault_cur_pw_input: &Entity<InputState>,
    vault_new_pw_input: &Entity<InputState>,
    vault_confirm_pw_input: &Entity<InputState>,
    settings_scroll_handle: &ScrollHandle,
    p: &TmailPalette,
    v24_cards_slot: AnyElement,
    on_toggle_vault_pw_editor: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_toggle_vault_pw_show: impl Fn(&mut V, &mut Window, &mut Context<V>) + 'static + Clone,
    on_submit_vault_pw: impl Fn(&mut V, &mut Window, &mut Context<V>) + 'static + Clone,
    on_switch_vault_keyring: impl Fn(&mut V, &mut Window, &mut Context<V>) + 'static + Clone,
    on_lock_vault_now: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_cycle_account_color: impl Fn(&mut V, String, &mut Context<V>) + 'static + Clone,
    on_edit_account: impl Fn(&mut V, String, &mut Window, &mut Context<V>) + 'static + Clone,
    on_request_delete_account: impl Fn(&mut V, String, &mut Context<V>) + 'static + Clone,
    on_confirm_delete_account: impl Fn(&mut V, String, &mut Context<V>) + 'static + Clone,
    on_cancel_delete_account: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_set_language: impl Fn(&mut V, UiLanguage, &mut Window, &mut Context<V>) + 'static + Clone,
    on_set_theme_mode: impl Fn(&mut V, ThemePreference, &mut Context<V>) + 'static + Clone,
    on_toggle_high_contrast: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_set_radius: impl Fn(&mut V, u8, &mut Context<V>) + 'static + Clone,
    on_toggle_mono_icons: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_set_density: impl Fn(&mut V, MessageDensity, &mut Context<V>) + 'static + Clone,
    on_set_ui_zoom: impl Fn(&mut V, u16, &mut Context<V>) + 'static + Clone,
    on_set_reading_pane: impl Fn(&mut V, ReadingPaneLayout, &mut Context<V>) + 'static + Clone,
    on_reset_pane_widths: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_toggle_system_titlebar: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_set_window_startup_mode: impl Fn(&mut V, WindowStartupMode, &mut Context<V>) + 'static + Clone,
    on_reset_window_size: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_set_shortcut_scheme: impl Fn(&mut V, ShortcutScheme, &mut Context<V>) + 'static + Clone,
    on_set_undo_delay: impl Fn(&mut V, u8, &mut Context<V>) + 'static + Clone,
    on_toggle_utc_date: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_toggle_strip_mailer: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_toggle_strip_exif: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_toggle_privacy_notif: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_toggle_notif_popup: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_toggle_notif_sound: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_toggle_notif_fullscreen_sound_only: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_toggle_extract_otp: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_toggle_compose_in_tab: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_toggle_auto_sync_idle: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_toggle_prerender_new_mail: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_clear_render_cache: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_toggle_precache: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_run_precache_batch: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_reclaim_memory: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_toggle_auto_update: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_check_updates_now: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_download_verified_update: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    cx: &mut Context<V>,
) -> AnyElement {
    let chip = |id: &'static str, label: String, active: bool| settings_chip(p, id, label, active);

    let section = |title: &'static str, body: Div| {
        div()
            .p(px(14.0))
            .rounded(p.r_lg)
            .bg(p.raised)
            .border_1()
            .border_color(p.border_subtle)
            .flex()
            .flex_col()
            .gap(px(10.0))
            .child(
                div()
                    .text_size(px(14.0))
                    .text_color(p.text_primary)
                    .child(title),
            )
            .child(body)
    };

    let row = |label: &'static str, desc: &str, control: Div| {
        div()
            .flex()
            .flex_col()
            .items_start()
            .gap(px(6.0))
            .pt(px(8.0))
            .border_t_1()
            .border_color(p.border_subtle)
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(2.0))
                    .child(div().text_size(px(12.5)).text_color(p.text_primary).child(label))
                    .child(div().text_size(px(11.0)).text_color(p.text_secondary).child(desc.to_owned())),
            )
            .child(control.flex_wrap())
    };

    let lang = settings.language;
    let cb_lang_en = on_set_language.clone();
    let cb_lang_zh = on_set_language;
    let cb_theme_sys = on_set_theme_mode.clone();
    let cb_theme_light = on_set_theme_mode.clone();
    let cb_theme_dark = on_set_theme_mode;
    let active_pref = settings.resolved_theme_preference();
    let cb_hc = on_toggle_high_contrast.clone();
    let cb_mono = on_toggle_mono_icons.clone();
    let cb_r0 = on_set_radius.clone();
    let cb_r5 = on_set_radius.clone();
    let cb_r10 = on_set_radius.clone();
    let cb_r15 = on_set_radius.clone();
    let cb_d1 = on_set_density.clone();
    let cb_d2 = on_set_density.clone();
    let cb_d3 = on_set_density.clone();

    let appearance_card = section(
        tr(
            lang,
            "Appearance, Language, Corners & Density",
            "外观、语言、圆角与密度",
        ),
        div()
            .flex()
            .flex_col()
            .gap(px(10.0))
            .child(row(
                tr(lang, "Language / 界面语言", "界面语言 / Language"),
                tr(
                    lang,
                    "Switch UI language immediately (persisted locally in SQLCipher)",
                    "即时切换界面显示语言（本地加密保存在 SQLCipher）",
                ),
                div()
                    .flex()
                    .gap(px(6.0))
                    .child(
                        chip(
                            "set-lang-en",
                            "English".to_owned(),
                            lang == UiLanguage::En,
                        )
                        .on_click(cx.listener(move |this, _, win, cx| {
                            cb_lang_en(this, UiLanguage::En, win, cx)
                        })),
                    )
                    .child(
                        chip(
                            "set-lang-zh",
                            "简体中文".to_owned(),
                            lang == UiLanguage::ZhCn,
                        )
                        .on_click(cx.listener(move |this, _, win, cx| {
                            cb_lang_zh(this, UiLanguage::ZhCn, win, cx)
                        })),
                    ),
            ))
            .child(row(
                tr(lang, "Theme Mode", "主题模式"),
                tr(
                    lang,
                    "Follow System tracks Windows AppsUseLightTheme / Linux portal color-scheme",
                    "跟随系统将自动适配 Windows / Linux 深浅色设置",
                ),
                div()
                    .flex()
                    .gap(px(6.0))
                    .child(
                        chip(
                            "set-theme-system",
                            tr(lang, "Follow System", "跟随系统").to_owned(),
                            active_pref == ThemePreference::System,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            cb_theme_sys(this, ThemePreference::System, cx)
                        })),
                    )
                    .child(
                        chip(
                            "set-theme-light",
                            tr(lang, "Light", "浅色").to_owned(),
                            active_pref == ThemePreference::Light,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            cb_theme_light(this, ThemePreference::Light, cx)
                        })),
                    )
                    .child(
                        chip(
                            "set-theme-dark",
                            tr(lang, "Dark", "深色").to_owned(),
                            active_pref == ThemePreference::Dark,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            cb_theme_dark(this, ThemePreference::Dark, cx)
                        })),
                    )
                    .child(
                        chip(
                            "set-toggle-hc",
                            if settings.high_contrast {
                                tr(lang, "High Contrast ✓", "高对比度 ✓").to_owned()
                            } else {
                                tr(lang, "High Contrast (AAA)", "高对比度 (AAA)").to_owned()
                            },
                            settings.high_contrast,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| cb_hc(this, cx))),
                    ),
            ))
            .child(row(
                tr(lang, "Corner Radius (`radius.base`)", "圆角基准 (`radius.base`)"),
                tr(
                    lang,
                    "Derived uniformly via tokens.toml ratios (sm/md/lg/xl)",
                    "由 tokens.toml 统一按比例派生（sm/md/lg/xl）",
                ),
                div()
                    .flex()
                    .gap(px(6.0))
                    .child(
                        chip(
                            "set-rad-0",
                            tr(lang, "Square (0)", "直角 (0)").to_owned(),
                            settings.radius_base == 0,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| cb_r0(this, 0, cx))),
                    )
                    .child(
                        chip(
                            "set-rad-5",
                            tr(lang, "Small (5)", "小 (5)").to_owned(),
                            settings.radius_base == 5,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| cb_r5(this, 5, cx))),
                    )
                    .child(
                        chip(
                            "set-rad-10",
                            tr(lang, "Default (10)", "默认 (10)").to_owned(),
                            settings.radius_base == 10,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| cb_r10(this, 10, cx))),
                    )
                    .child(
                        chip(
                            "set-rad-15",
                            tr(lang, "Large (15)", "大 (15)").to_owned(),
                            settings.radius_base == 15,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| cb_r15(this, 15, cx))),
                    ),
            ))
            .child(row(
                tr(lang, "Sidebar Folder Icons", "侧边栏文件夹图标"),
                tr(
                    lang,
                    "Colorful icons vs neutral monochrome rail",
                    "彩色图标或中性单色图标",
                ),
                div().child(
                    chip(
                        "set-mono-icons",
                        if settings.monochrome_folder_icons {
                            tr(lang, "Monochrome", "单色").to_owned()
                        } else {
                            tr(lang, "Colorful", "彩色").to_owned()
                        },
                        settings.monochrome_folder_icons,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| cb_mono(this, cx))),
                ),
            ))
            .child(row(
                tr(lang, "Message List Density", "邮件列表密度"),
                tr(
                    lang,
                    "84 px Comfortable · 60 px Compact · 34 px List",
                    "84 px 舒适 · 60 px 紧凑 · 34 px 列表",
                ),
                div()
                    .flex()
                    .gap(px(6.0))
                    .child(
                        chip(
                            "set-dens-comf",
                            tr(lang, "Comfortable", "舒适").to_owned(),
                            density == MessageDensity::Comfortable,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            cb_d1(this, MessageDensity::Comfortable, cx);
                        })),
                    )
                    .child(
                        chip(
                            "set-dens-comp",
                            tr(lang, "Compact", "紧凑").to_owned(),
                            density == MessageDensity::Compact,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            cb_d2(this, MessageDensity::Compact, cx);
                        })),
                    )
                    .child(
                        chip(
                            "set-dens-list",
                            tr(lang, "List", "列表").to_owned(),
                            density == MessageDensity::List,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            cb_d3(this, MessageDensity::List, cx);
                        })),
                    ),
            ))
            .child(row(
                tr(lang, "UI Scale (`Ctrl+Shift+=/-`)", "界面缩放 (`Ctrl+Shift+=/-`)"),
                tr(
                    lang,
                    "Independent of HTML message body zoom (90% - 150%)",
                    "独立于 HTML 邮件正文缩放（90% - 150%）",
                ),
                {
                    let mut zoom_row = div().flex().flex_wrap().gap(px(6.0));
                    for &pct in UI_ZOOM_STEPS {
                        let cb_z = on_set_ui_zoom.clone();
                        let chip_id = match pct {
                            90 => "set-uizoom-90",
                            100 => "set-uizoom-100",
                            110 => "set-uizoom-110",
                            125 => "set-uizoom-125",
                            _ => "set-uizoom-150",
                        };
                        zoom_row = zoom_row.child(
                            chip(
                                chip_id,
                                format!("{pct}%"),
                                settings.ui_zoom_percent == pct,
                            )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cb_z(this, pct, cx);
                            })),
                        );
                    }
                    zoom_row
                },
            ))
            .child(row(
                tr(lang, "Reading Pane & Column Widths", "阅读窗格与列宽"),
                tr(
                    lang,
                    "Right / Bottom / Off (`Ctrl+Shift+B`); drag splitters or reset widths",
                    "右侧 / 底部 / 关闭（`Ctrl+Shift+B`）；可拖拽分隔线或重置列宽",
                ),
                {
                    let cb_pr = on_set_reading_pane.clone();
                    let cb_pb = on_set_reading_pane.clone();
                    let cb_po = on_set_reading_pane.clone();
                    let cb_rst = on_reset_pane_widths.clone();
                    div()
                        .flex()
                        .flex_wrap()
                        .gap(px(6.0))
                        .child(
                            chip(
                                "set-pane-right",
                                tr(lang, "Right", "右侧").to_owned(),
                                settings.reading_pane_layout == ReadingPaneLayout::Right,
                            )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cb_pr(this, ReadingPaneLayout::Right, cx);
                            })),
                        )
                        .child(
                            chip(
                                "set-pane-bottom",
                                tr(lang, "Bottom", "底部").to_owned(),
                                settings.reading_pane_layout == ReadingPaneLayout::Bottom,
                            )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cb_pb(this, ReadingPaneLayout::Bottom, cx);
                            })),
                        )
                        .child(
                            chip(
                                "set-pane-off",
                                tr(lang, "Off", "关闭").to_owned(),
                                settings.reading_pane_layout == ReadingPaneLayout::Off,
                            )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cb_po(this, ReadingPaneLayout::Off, cx);
                            })),
                        )
                        .child(
                            chip(
                                "set-pane-reset",
                                format!(
                                    "{} ({}/{})",
                                    tr(lang, "Reset Widths", "重置列宽"),
                                    settings.sidebar_width_px,
                                    settings.list_width_px
                                ),
                                false,
                            )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cb_rst(this, cx);
                            })),
                        )
                },
            ))
            .child(row(
                tr(
                    lang,
                    "Window Titlebar & Persisted Size (Restart for Chrome)",
                    "窗口标题栏与启动尺寸（切换边框需重启）",
                ),
                tr(
                    lang,
                    "Use native OS titlebar fallback or restore default 1280×820 window bounds",
                    "可回退至系统原生标题栏，或恢复默认 1280×820 窗口尺寸",
                ),
                div()
                    .flex()
                    .flex_wrap()
                    .gap(px(6.0))
                    .child(
                        chip(
                            "set-system-titlebar",
                            if settings.use_system_titlebar {
                                tr(
                                    lang,
                                    "System Titlebar: ON (Restart)",
                                    "系统标题栏：开（需重启）",
                                )
                                .to_owned()
                            } else {
                                tr(lang, "Custom Titlebar (Default)", "自绘标题栏（默认）")
                                    .to_owned()
                            },
                            settings.use_system_titlebar,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            on_toggle_system_titlebar(this, cx);
                        })),
                    )
                    .child(
                        chip(
                            "set-win-size-reset",
                            format!(
                                "{} ({}×{}{})",
                                tr(lang, "Reset Window", "重置窗口"),
                                settings.window_width_px,
                                settings.window_height_px,
                                if settings.window_maximized {
                                    tr(lang, ", Max", "，最大化")
                                } else {
                                    ""
                                }
                            ),
                            false,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            on_reset_window_size(this, cx);
                        })),
                    ),
            ))
            .child({
                let cb_rem = on_set_window_startup_mode.clone();
                let cb_max = on_set_window_startup_mode.clone();
                let cb_def = on_set_window_startup_mode;
                let pos_summary = match (settings.window_x_px, settings.window_y_px) {
                    (Some(x), Some(y)) if lang.is_zh() => {
                        format!(
                            "当前记忆：{}×{}，位置 ({x}, {y}){}（下次启动生效）",
                            settings.window_width_px,
                            settings.window_height_px,
                            if settings.window_maximized {
                                "，上次最大化"
                            } else {
                                ""
                            }
                        )
                    }
                    (Some(x), Some(y)) => {
                        format!(
                            "Saved: {}×{} at ({x}, {y}){} (applies on next launch)",
                            settings.window_width_px,
                            settings.window_height_px,
                            if settings.window_maximized {
                                ", maximized"
                            } else {
                                ""
                            }
                        )
                    }
                    _ => tr(
                        lang,
                        "Remember last size/position/maximized state, or always launch maximized",
                        "记忆上次关闭时的窗口大小、位置与最大化状态，或每次启动自动最大化",
                    )
                    .to_owned(),
                };
                row(
                    tr(
                        lang,
                        "Window Memory & Startup Mode",
                        "窗体记忆与启动模式",
                    ),
                    &pos_summary,
                    div()
                        .flex()
                        .flex_wrap()
                        .gap(px(6.0))
                        .child(
                            chip(
                                "set-win-mode-remember",
                                tr(lang, "Remember Size & Position", "记住上次大小与位置")
                                    .to_owned(),
                                settings.window_startup_mode == WindowStartupMode::RememberLast,
                            )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cb_rem(this, WindowStartupMode::RememberLast, cx);
                            })),
                        )
                        .child(
                            chip(
                                "set-win-mode-maximized",
                                tr(lang, "Always Start Maximized", "每次打开最大化").to_owned(),
                                settings.window_startup_mode == WindowStartupMode::AlwaysMaximized,
                            )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cb_max(this, WindowStartupMode::AlwaysMaximized, cx);
                            })),
                        )
                        .child(
                            chip(
                                "set-win-mode-default",
                                tr(lang, "Default (1280×820)", "固定默认大小 (1280×820)")
                                    .to_owned(),
                                settings.window_startup_mode == WindowStartupMode::DefaultSize,
                            )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cb_def(this, WindowStartupMode::DefaultSize, cx);
                            })),
                        ),
                )
            }),
    );

    let cb_sc_def = on_set_shortcut_scheme.clone();
    let cb_sc_gm = on_set_shortcut_scheme.clone();
    let mut shortcut_preview = div().flex().flex_wrap().gap(px(6.0));
    for spec in DEFAULT_SHORTCUTS.iter().take(8) {
        let key_str = shortcut_label_for(settings.shortcut_scheme, spec.action);
        shortcut_preview = shortcut_preview.child(
            div()
                .px(px(7.0))
                .py(px(2.0))
                .rounded(p.r_sm)
                .bg(p.list)
                .border_1()
                .border_color(p.border_subtle)
                .text_size(px(11.0))
                .text_color(p.text_secondary)
                .child(format!("{}: {key_str}", shortcut_name_localized(lang, spec.action))),
        );
    }

    let shortcuts_card = section(
        tr(
            lang,
            "Keyboard Shortcuts & Composer Layout",
            "快捷键与写信布局",
        ),
        div()
            .flex()
            .flex_col()
            .gap(px(10.0))
            .child(row(
                tr(lang, "Shortcut Scheme", "快捷键方案"),
                tr(
                    lang,
                    "Standard desktop Ctrl combos vs Gmail single-key mode",
                    "标准桌面 Ctrl 组合键或 Gmail 单键模式",
                ),
                div()
                    .flex()
                    .gap(px(6.0))
                    .child(
                        chip(
                            "set-key-default",
                            tr(lang, "Standard (Ctrl)", "标准 (Ctrl)").to_owned(),
                            settings.shortcut_scheme == ShortcutScheme::Default,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            cb_sc_def(this, ShortcutScheme::Default, cx);
                        })),
                    )
                    .child(
                        chip(
                            "set-key-gmail",
                            tr(
                                lang,
                                "Gmail Mode (c / r / e / # / /)",
                                "Gmail 模式 (c / r / e / # / /)",
                            )
                            .to_owned(),
                            settings.shortcut_scheme == ShortcutScheme::Gmail,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            cb_sc_gm(this, ShortcutScheme::Gmail, cx);
                        })),
                    ),
            ))
            .child(row(
                tr(lang, "Composer Hosting Mode", "写信窗口模式"),
                tr(
                    lang,
                    "Embedded main-window tab vs separate-window preference",
                    "主窗口内嵌标签页或独立写信窗口",
                ),
                div().child(
                    chip(
                        "set-compose-tab",
                        if settings.compose_in_tab {
                            tr(lang, "Embedded Workspace Tab ✓", "主窗口内嵌标签页 ✓").to_owned()
                        } else {
                            tr(lang, "Window Mode Pref Saved", "独立窗口模式").to_owned()
                        },
                        settings.compose_in_tab,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        on_toggle_compose_in_tab(this, cx);
                    })),
                ),
            ))
            .child(shortcut_preview),
    );

    let cb_u0 = on_set_undo_delay.clone();
    let cb_u5 = on_set_undo_delay.clone();
    let cb_u15 = on_set_undo_delay.clone();
    let cb_u30 = on_set_undo_delay.clone();

    let privacy_card = section(
        tr(
            lang,
            "Outbound Privacy, Notifications, FTS5 Precache & Memory",
            "外发隐私、通知、FTS5 预缓存与内存",
        ),
        div()
            .flex()
            .flex_col()
            .gap(px(10.0))
            .child(row(
                tr(lang, "Undo Send Window", "撤销发送等待时间"),
                tr(
                    lang,
                    "Local pre-SMTP hold timer (0-30 s)",
                    "SMTP 发出前的本地缓冲时长（0–30 秒）",
                ),
                div()
                    .flex()
                    .gap(px(6.0))
                    .child(
                        chip(
                            "set-undo-0",
                            if lang.is_zh() { "0秒".to_owned() } else { "0s".to_owned() },
                            settings.undo_send_delay_secs == 0,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| cb_u0(this, 0, cx))),
                    )
                    .child(
                        chip(
                            "set-undo-5",
                            if lang.is_zh() { "5秒".to_owned() } else { "5s".to_owned() },
                            settings.undo_send_delay_secs == 5,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| cb_u5(this, 5, cx))),
                    )
                    .child(
                        chip(
                            "set-undo-15",
                            if lang.is_zh() { "15秒".to_owned() } else { "15s".to_owned() },
                            settings.undo_send_delay_secs == 15,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| cb_u15(this, 15, cx))),
                    )
                    .child(
                        chip(
                            "set-undo-30",
                            if lang.is_zh() { "30秒".to_owned() } else { "30s".to_owned() },
                            settings.undo_send_delay_secs == 30,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| cb_u30(this, 30, cx))),
                    ),
            ))
            .child(row(
                tr(lang, "Outbound Header & EXIF Hygiene", "外发邮件头与 EXIF 隐私剥离"),
                tr(
                    lang,
                    "Prevent local timezone/client fingerprint & GPS photo leaks",
                    "防止泄露本地时区、客户端指纹与照片 GPS 元数据",
                ),
                div()
                    .flex()
                    .flex_wrap()
                    .gap(px(6.0))
                    .child(
                        chip(
                            "set-priv-utc",
                            format!(
                                "{}: {}",
                                tr(lang, "UTC Date", "UTC 时间"),
                                if settings.utc_date_enabled {
                                    tr(lang, "ON", "开")
                                } else {
                                    tr(lang, "OFF", "关")
                                }
                            ),
                            settings.utc_date_enabled,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| on_toggle_utc_date(this, cx))),
                    )
                    .child(
                        chip(
                            "set-priv-mailer",
                            format!(
                                "{}: {}",
                                tr(lang, "Strip X-Mailer", "剥离 X-Mailer"),
                                if settings.strip_x_mailer {
                                    tr(lang, "ON", "开")
                                } else {
                                    tr(lang, "OFF", "关")
                                }
                            ),
                            settings.strip_x_mailer,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            on_toggle_strip_mailer(this, cx);
                        })),
                    )
                    .child(
                        chip(
                            "set-priv-exif",
                            format!(
                                "{}: {}",
                                tr(lang, "Strip EXIF Default", "默认剥离 EXIF"),
                                if settings.strip_exif_default {
                                    tr(lang, "ON", "开")
                                } else {
                                    tr(lang, "OFF", "关")
                                }
                            ),
                            settings.strip_exif_default,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            on_toggle_strip_exif(this, cx);
                        })),
                    ),
            ))
            .child(row(
                tr(lang, "Desktop Notification Privacy Mode", "桌面通知隐私模式"),
                tr(
                    lang,
                    "Hide sender & snippet (shows \"New email received\" only when ON)",
                    "开启后隐藏发件人与摘要，仅显示“收到新邮件”",
                ),
                div().child(
                    chip(
                        "set-priv-notif",
                        if settings.privacy_notifications {
                            tr(lang, "Privacy Redacted ✓", "已脱敏 ✓").to_owned()
                        } else {
                            tr(lang, "Show Sender/Subject", "显示发件人与主题").to_owned()
                        },
                        settings.privacy_notifications,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        on_toggle_privacy_notif(this, cx);
                    })),
                ),
            ))
            .child(row(
                tr(lang, "New Mail Toast & Sound", "新邮件系统气泡与提示音"),
                tr(
                    lang,
                    "Show OS toast bubble and play chime when new mail arrives",
                    "同步到新邮件时弹出系统气泡提示并播放提示音",
                ),
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.0))
                    .child(
                        chip(
                            "set-notif-popup",
                            if settings.notification_popup {
                                tr(lang, "Bubble: ON ✓", "系统气泡：开 ✓").to_owned()
                            } else {
                                tr(lang, "Bubble: OFF", "系统气泡：关").to_owned()
                            },
                            settings.notification_popup,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            on_toggle_notif_popup(this, cx);
                        })),
                    )
                    .child(
                        chip(
                            "set-notif-sound",
                            if settings.notification_sound {
                                tr(lang, "Sound: ON ✓", "提示音：开 ✓").to_owned()
                            } else {
                                tr(lang, "Sound: OFF", "提示音：关").to_owned()
                            },
                            settings.notification_sound,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            on_toggle_notif_sound(this, cx);
                        })),
                    ),
            ))
            .child(row(
                tr(
                    lang,
                    "Fullscreen Focus Mode (Games / Presentations)",
                    "全屏防打扰模式（游戏 / 演示）",
                ),
                tr(
                    lang,
                    "When another app is fullscreen, suppress toast bubbles and play sound only",
                    "检测到其他程序处于全屏模式时不弹系统气泡，仅播放提示音，避免打断游戏",
                ),
                div().child(
                    chip(
                        "set-notif-fullscreen-dnd",
                        if settings.notification_fullscreen_sound_only {
                            tr(lang, "Fullscreen: Sound Only ✓", "全屏仅提示音 ✓").to_owned()
                        } else {
                            tr(lang, "Fullscreen: Always Popup", "全屏仍弹气泡").to_owned()
                        },
                        settings.notification_fullscreen_sound_only,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        on_toggle_notif_fullscreen_sound_only(this, cx);
                    })),
                ),
            ))
            .child(row(
                tr(lang, "Verification Code Chip (Local Only)", "验证码快捷提取（仅本地）"),
                tr(
                    lang,
                    "Default OFF; locally extracts 4–8 digit OTP codes near verification keywords",
                    "默认关闭；仅在本地匹配关键词附近的 4–8 位验证码",
                ),
                div().child(
                    chip(
                        "set-extract-otp",
                        if settings.extract_verification_codes {
                            tr(lang, "OTP Chip: ON ✓", "验证码芯片：开 ✓").to_owned()
                        } else {
                            tr(lang, "OTP Chip: OFF (Default)", "验证码芯片：关（默认）").to_owned()
                        },
                        settings.extract_verification_codes,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        on_toggle_extract_otp(this, cx);
                    })),
                ),
            ))
            .child(row(
                tr(lang, "Background Auto-Sync (IMAP IDLE)", "后台自动同步（IMAP IDLE）"),
                tr(
                    lang,
                    "Default OFF (zero-egress startup); watches real configured INBOXes only",
                    "默认关闭（零启动外联）；仅监听已配置的真实收件箱",
                ),
                div().child(
                    chip(
                        "set-auto-sync-idle",
                        if settings.auto_sync_idle {
                            tr(lang, "IMAP IDLE: ON", "IMAP IDLE：开").to_owned()
                        } else {
                            tr(lang, "IMAP IDLE: OFF", "IMAP IDLE：关").to_owned()
                        },
                        settings.auto_sync_idle,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        on_toggle_auto_sync_idle(this, cx);
                    })),
                ),
            ))
            .child(row(
                tr(
                    lang,
                    "Pre-render New Mail on Sync (Instant Open)",
                    "同步新邮件时自动预绘制（点击秒开）",
                ),
                tr(
                    lang,
                    "Default OFF; fetches & pre-renders up to 8 newest unread inbox messages in the sandboxed worker on sync (96 MiB RAM cap; remote images stay blocked)",
                    "默认关闭；同步到新未读邮件时自动拉取加密正文并在沙箱内预绘制（最多最新 8 封，内存缓存上限 96 MiB，远程图片保持拦截），点击即可秒加载",
                ),
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(px(6.0))
                    .child(
                        chip(
                            "set-prerender-sync-toggle",
                            if settings.prerender_new_mail_on_sync {
                                tr(lang, "Pre-render on Sync: ON", "同步预绘制：开").to_owned()
                            } else {
                                tr(lang, "Pre-render on Sync: OFF", "同步预绘制：关").to_owned()
                            },
                            settings.prerender_new_mail_on_sync,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            on_toggle_prerender_new_mail(this, cx);
                        })),
                    )
                    .child(
                        chip(
                            "set-clear-render-cache",
                            if lang.is_zh() {
                                if prerender_in_flight {
                                    format!("清空预绘制缓存（已就绪 {prerender_cache_count} · 绘制中…）")
                                } else {
                                    format!("清空预绘制缓存（已就绪 {prerender_cache_count}）")
                                }
                            } else if prerender_in_flight {
                                format!("Clear Render Cache ({prerender_cache_count} ready · working…)")
                            } else {
                                format!("Clear Render Cache ({prerender_cache_count} ready)")
                            },
                            false,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            on_clear_render_cache(this, cx);
                        })),
                    ),
            ))
            .child(row(
                tr(lang, "Sandboxed Worker Body FTS5 Precache", "沙箱 Worker 正文 FTS5 预缓存"),
                tr(
                    lang,
                    "Default OFF; reading a message always indexes its Stage 1 text",
                    "默认关闭；阅读邮件时会自动索引其第一阶段纯文本",
                ),
                div()
                    .flex()
                    .gap(px(6.0))
                    .child(
                        chip(
                            "set-precache-toggle",
                            if settings.background_body_precache {
                                tr(lang, "Idle Precache: ON", "空闲预缓存：开").to_owned()
                            } else {
                                tr(lang, "Idle Precache: OFF", "空闲预缓存：关").to_owned()
                            },
                            settings.background_body_precache,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| on_toggle_precache(this, cx))),
                    )
                    .child(
                        chip(
                            "set-precache-now",
                            tr(lang, "Precache Batch (<=8)", "立即预缓存（最多 8 封）").to_owned(),
                            false,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            on_run_precache_batch(this, cx);
                        })),
                    )
                    .child(
                        chip(
                            "set-reclaim-mem",
                            tr(lang, "Reclaim Memory", "回收内存").to_owned(),
                            false,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            on_reclaim_memory(this, cx);
                        })),
                    ),
            ))
            .when_some(precache_note, |d, note| {
                d.child(
                    div()
                        .text_size(px(11.5))
                        .text_color(p.accent)
                        .child(note.to_owned()),
                )
            }),
    );

    let mut acct_rows = div().flex().flex_col().gap(px(8.0));
    if accounts.is_empty() {
        acct_rows = acct_rows.child(
            div()
                .text_size(px(12.0))
                .text_color(p.text_secondary)
                .child(tr(
                    lang,
                    "No accounts in vault. Click `+` in the Sidebar to add IMAP/SMTP or JMAP.",
                    "保险库中暂无账户。点击侧边栏“+ 账户”即可添加 IMAP/SMTP 或 JMAP 账户。",
                )),
        );
    } else {
        let (dang_bg, dang_fg, dang_bdr) = p.badge_colors(BadgeTone::Danger);
        for (idx, acct) in accounts.iter().enumerate() {
            let aid_col = acct.id.clone();
            let aid_edit = acct.id.clone();
            let aid_req = acct.id.clone();
            let aid_conf = acct.id.clone();
            let cb_col = on_cycle_account_color.clone();
            let cb_edit = on_edit_account.clone();
            let cb_req = on_request_delete_account.clone();
            let cb_conf = on_confirm_delete_account.clone();
            let cb_canc = on_cancel_delete_account.clone();
            let confirming = pending_delete_account_id == Some(acct.id.as_str());
            let is_configured = configured_endpoints.contains(&acct.id);
            let cursor = sync_cursors.iter().find(|c| c.account_id == acct.id);
            let fail_cnt = sync_failures
                .iter()
                .filter(|f| f.account_id == acct.id)
                .count();
            let health_text = match cursor {
                Some(c) if c.consecutive_failures > 0 => format!(
                    "{:?} · {} {}: {}",
                    c.protocol,
                    c.consecutive_failures,
                    tr(lang, "err(s)", "次错误"),
                    c.last_error
                        .as_deref()
                        .unwrap_or(tr(lang, "sync retry scheduled", "已计划重试同步"))
                ),
                Some(c) => format!(
                    "{:?} · {} (last_ms={})",
                    c.protocol,
                    tr(lang, "Synced", "已同步"),
                    c.last_sync_ms
                ),
                None if is_configured => format!(
                    "{} ({}) · {} {}",
                    tr(lang, "Configured", "已配置"),
                    acct.provider_id,
                    fail_cnt,
                    tr(lang, "queued failure(s)", "条待重试异常")
                ),
                None => tr(lang, "Local seed / cache only", "仅本地缓存").to_owned(),
            };
            let state_badge = match acct.sync_state {
                AccountSyncState::Synced => tr(lang, "Synced", "已同步"),
                AccountSyncState::Syncing => tr(lang, "Syncing", "同步中"),
                AccountSyncState::Offline => tr(lang, "Offline", "离线"),
                AccountSyncState::NeedsReauth => tr(lang, "Needs Re-auth", "需重新授权"),
            };
            let swatch = p.account_color(usize::from(acct.color_index));
            acct_rows = acct_rows.child(
                div()
                    .p(px(10.0))
                    .rounded(p.r_md)
                    .bg(p.list)
                    .border_1()
                    .border_color(if confirming { dang_bdr } else { p.border_subtle })
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(10.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .min_w_0()
                            .child(div().size(px(10.0)).rounded(p.r_pill).bg(swatch))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(2.0))
                                    .min_w_0()
                                    .child(
                                        div()
                                            .text_size(px(12.5))
                                            .text_color(p.text_primary)
                                            .child(format!("{} <{}> · {}", acct.label, acct.email, state_badge)),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .text_color(p.text_secondary)
                                            .child(health_text),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap(px(6.0))
                            .child(
                                settings_chip(
                                    p,
                                    ("set-acct-color", idx),
                                    tr(lang, "Color", "颜色").to_owned(),
                                    false,
                                )
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        cb_col(this, aid_col.clone(), cx)
                                    })),
                            )
                            .child(
                                settings_chip(
                                    p,
                                    ("set-acct-edit", idx),
                                    tr(lang, "Edit / Re-auth", "编辑 / 重新授权").to_owned(),
                                    false,
                                )
                                .on_click(cx.listener(move |this, _, win, cx| {
                                    cb_edit(this, aid_edit.clone(), win, cx);
                                })),
                            )
                            .when(!confirming, |d| {
                                d.child(
                                    settings_chip(
                                        p,
                                        ("set-acct-del", idx),
                                        tr(lang, "Remove", "移除").to_owned(),
                                        false,
                                    )
                                    .on_click(cx.listener(
                                        move |this, _, _, cx| cb_req(this, aid_req.clone(), cx),
                                    )),
                                )
                            })
                            .when(confirming, |d| {
                                d.child(
                                    div()
                                        .id(("set-acct-del-confirm", idx))
                                        .px(px(10.0))
                                        .py(px(4.0))
                                        .rounded(p.r_md)
                                        .bg(dang_bg)
                                        .border_1()
                                        .border_color(dang_bdr)
                                        .text_size(px(11.5))
                                        .text_color(dang_fg)
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            cb_conf(this, aid_conf.clone(), cx);
                                        }))
                                        .child(tr(lang, "Confirm Delete", "确认删除")),
                                )
                                .child(
                                    settings_chip(
                                        p,
                                        ("set-acct-del-cancel", idx),
                                        tr(lang, "Cancel", "取消").to_owned(),
                                        false,
                                    )
                                    .on_click(cx.listener(
                                        move |this, _, _, cx| cb_canc(this, cx),
                                    )),
                                )
                            }),
                    ),
            );
        }
    }
    let accounts_card = section(
        tr(
            lang,
            "Accounts & Sync Health (Local Purge · Zero Auto-Reseed)",
            "账户与同步健康（本地彻底清除 · 零自动回填）",
        ),
        acct_rows,
    );

    let matched_artifact = available_update.and_then(select_platform_artifact);
    let updates_card = section(
        tr(
            lang,
            "Signed Updates & Verification (Minisign + Anti-Downgrade + Rollback)",
            "签名更新与校验（Minisign + 防降级 + 回滚）",
        ),
        div()
            .flex()
            .flex_col()
            .gap(px(10.0))
            .child(
                div()
                    .text_size(px(11.5))
                    .text_color(p.text_secondary)
                    .child(if lang.is_zh() {
                        format!(
                            "当前安装：v{CURRENT_APP_VERSION}（release_seq={CURRENT_RELEASE_SEQ}）· 内置 Ed25519 公钥 ID：FE571AA803039183"
                        )
                    } else {
                        format!(
                            "Installed: v{CURRENT_APP_VERSION} (release_seq={CURRENT_RELEASE_SEQ}) · Embedded Ed25519 Key ID: FE571AA803039183"
                        )
                    }),
            )
            .child(
                div()
                    .id("set-update-url-input")
                    .px(p.sp(8.0))
                    .py(p.sp(4.0))
                    .rounded(p.r_md)
                    .bg(p.list)
                    .border_1()
                    .border_color(p.border_subtle)
                    .child(Input::new(update_url_input).small().appearance(false).bordered(false)),
            )
            .child(row(
                tr(lang, "Update Policy & Manual Check", "更新策略与手动检查"),
                tr(
                    lang,
                    "Default OFF (zero startup egress); all requests logged under ManualUpdateCheck",
                    "默认关闭（零启动外联）；所有请求均记入外联账本 ManualUpdateCheck",
                ),
                div()
                    .flex()
                    .gap(px(6.0))
                    .child(
                        chip(
                            "set-auto-update-toggle",
                            if settings.auto_check_updates {
                                tr(lang, "Auto-Check: ON", "自动检查：开").to_owned()
                            } else {
                                tr(lang, "Auto-Check: OFF", "自动检查：关").to_owned()
                            },
                            settings.auto_check_updates,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            on_toggle_auto_update(this, cx);
                        })),
                    )
                    .child(
                        chip(
                            "set-check-updates-now",
                            if update_checking {
                                tr(lang, "Checking...", "正在检查…").to_owned()
                            } else {
                                tr(lang, "Check for Updates Now", "立即检查更新").to_owned()
                            },
                            update_checking,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            on_check_updates_now(this, cx);
                        })),
                    )
                    .when_some(matched_artifact, |d, art| {
                        d.child(
                            chip(
                                "set-download-verified-update",
                                if update_downloading {
                                    tr(lang, "Downloading & Verifying...", "正在下载并校验…")
                                        .to_owned()
                                } else {
                                    format!(
                                        "{} {}…",
                                        tr(lang, "Download & Verify", "下载并校验"),
                                        art.filename
                                    )
                                },
                                true,
                            )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                on_download_verified_update(this, cx);
                            })),
                        )
                    }),
            ))
            .when_some(update_note, |d, note| {
                d.child(
                    div()
                        .text_size(px(11.5))
                        .text_color(p.accent)
                        .child(note.to_owned()),
                )
            }),
    );

    let (priv_bg, priv_fg, priv_bdr) = p.badge_colors(if vault_posture.user_master_password {
        BadgeTone::Privacy
    } else {
        BadgeTone::Info
    });
    let mut vault_body = div()
        .flex()
        .flex_col()
        .gap(px(10.0))
        .child(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .justify_between()
                .gap(px(8.0))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(3.0))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(8.0))
                                .child(
                                    div()
                                        .px(px(8.0))
                                        .py(px(2.0))
                                        .rounded(p.r_pill)
                                        .bg(priv_bg)
                                        .border_1()
                                        .border_color(priv_bdr)
                                        .text_size(px(11.0))
                                        .text_color(priv_fg)
                                        .child(mail_core::presentation::localized_vault_mode_label(
                                            lang,
                                            &vault_posture.mode_label,
                                        )),
                                ),
                        )
                        .child(
                            div()
                                .text_size(px(11.5))
                                .text_color(p.text_secondary)
                                .child(vault_posture.detail.clone()),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap(px(6.0))
                        .child(
                            settings_chip(
                                p,
                                "set-vault-pw-toggle",
                                if vault_pw_editor_open {
                                    tr(lang, "Close", "关闭").to_owned()
                                } else if vault_posture.user_master_password {
                                    tr(lang, "Change Master Password", "修改主密码").to_owned()
                                } else {
                                    tr(lang, "Set Master Password…", "设置主密码…").to_owned()
                                },
                                vault_pw_editor_open,
                            )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                on_toggle_vault_pw_editor(this, cx);
                            })),
                        )
                        .when(vault_posture.user_master_password, |d| {
                            let cb_lock = on_lock_vault_now.clone();
                            d.child(
                                settings_chip(
                                    p,
                                    "set-vault-lock-now",
                                    tr(lang, "Lock Vault Now", "立即锁定保险库").to_owned(),
                                    false,
                                )
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    cb_lock(this, cx);
                                })),
                            )
                        }),
                ),
        )
        .child(
            div()
                .text_size(px(11.0))
                .text_color(p.text_tertiary)
                .child(tr(
                    lang,
                    "Envelope Wrapping (Argon2id KEK + ChaCha20-Poly1305) protects SQLCipher & Blobs without rewriting files. Master passwords are never saved to OS Keyring and cannot be recovered if lost.",
                    "信封密钥封装（Argon2id KEK + ChaCha20-Poly1305）无需重写数据库即可保护 SQLCipher 与附件密文。主密码永不写入系统钥匙串，遗失后无法恢复。",
                )),
        );

    if vault_pw_editor_open {
        let mut form = div()
            .p(px(10.0))
            .rounded(p.r_md)
            .bg(p.list)
            .border_1()
            .border_color(p.border_subtle)
            .flex()
            .flex_col()
            .gap(px(8.0));
        if vault_posture.user_master_password {
            form = form.child(
                div()
                    .id("set-vault-cur-pw")
                    .px(px(8.0))
                    .py(px(3.0))
                    .rounded(p.r_sm)
                    .bg(p.raised)
                    .border_1()
                    .border_color(p.border_subtle)
                    .child(Input::new(vault_cur_pw_input).small().appearance(false).bordered(false)),
            );
        }
        form = form
            .child(
                div()
                    .id("set-vault-new-pw")
                    .px(px(8.0))
                    .py(px(3.0))
                    .rounded(p.r_sm)
                    .bg(p.raised)
                    .border_1()
                    .border_color(p.border_subtle)
                    .child(Input::new(vault_new_pw_input).small().appearance(false).bordered(false)),
            )
            .child(
                div()
                    .id("set-vault-confirm-pw")
                    .px(px(8.0))
                    .py(px(3.0))
                    .rounded(p.r_sm)
                    .bg(p.raised)
                    .border_1()
                    .border_color(p.border_subtle)
                    .child(Input::new(vault_confirm_pw_input).small().appearance(false).bordered(false)),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(px(6.0))
                    .child(
                        settings_chip(
                            p,
                            "set-vault-pw-show",
                            if vault_pw_show {
                                tr(lang, "Hide", "隐藏").to_owned()
                            } else {
                                tr(lang, "Show", "显示").to_owned()
                            },
                            vault_pw_show,
                        )
                        .on_click(cx.listener(move |this, _, win, cx| {
                            on_toggle_vault_pw_show(this, win, cx);
                        })),
                    )
                    .child(
                        div()
                            .id("set-vault-pw-submit")
                            .px(px(10.0))
                            .py(px(4.0))
                            .rounded(p.r_md)
                            .bg(p.accent)
                            .text_size(px(11.5))
                            .text_color(p.text_on_accent)
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, win, cx| {
                                on_submit_vault_pw(this, win, cx);
                            }))
                            .child(if vault_pw_busy {
                                tr(lang, "Applying Argon2id...", "正在应用 Argon2id…")
                            } else if vault_posture.user_master_password {
                                tr(lang, "Rotate Master Password", "更新主密码")
                            } else {
                                tr(
                                    lang,
                                    "Enable Master Password (Purge OS Keyring)",
                                    "启用主密码（并清除系统钥匙串）",
                                )
                            }),
                    )
                    .when(
                        vault_posture.user_master_password && vault_posture.os_keyring_available,
                        |d| {
                            let cb_kr = on_switch_vault_keyring.clone();
                            d.child(
                                settings_chip(
                                    p,
                                    "set-vault-switch-keyring",
                                    tr(lang, "Switch Back to OS Keyring", "切回系统钥匙串").to_owned(),
                                    false,
                                )
                                .on_click(cx.listener(move |this, _, win, cx| {
                                    cb_kr(this, win, cx);
                                })),
                            )
                        },
                    ),
            );
        vault_body = vault_body.child(form);
    }

    if let Some((tone, note)) = vault_pw_note {
        let (nbg, nfg, nbdr) = p.badge_colors(*tone);
        vault_body = vault_body.child(
            div()
                .p(px(8.0))
                .rounded(p.r_md)
                .bg(nbg)
                .border_1()
                .border_color(nbdr)
                .text_size(px(11.5))
                .text_color(nfg)
                .child(note.clone()),
        );
    }

    let vault_security_card = section(
        tr(
            lang,
            "Vault Encryption & Master Password (Argon2id · Mutual Exclusion)",
            "保险库加密与主密码（Argon2id · 互斥策略）",
        ),
        vault_body,
    );

    div()
        .relative()
        .flex_1()
        .min_w_0()
        .h_full()
        .bg(p.reader)
        .child(
            div()
                .id("settings-scroll")
                .overflow_y_scroll()
                .track_scroll(settings_scroll_handle)
                .size_full()
                .pt(px(20.0))
                .pb(px(20.0))
                .pl(px(20.0))
                .pr(px(24.0))
                .flex()
                .flex_col()
                .gap(px(14.0))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(2.0))
                        .child(
                            div()
                                .text_size(px(18.0))
                                .text_color(p.text_primary)
                                .child(tr(
                                    lang,
                                    "Tmail Preferences & Privacy Controls",
                                    "Tmail 偏好设置与隐私控制",
                                )),
                        )
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(p.text_secondary)
                                .child(tr(
                                    lang,
                                    "Encrypted locally in SQLCipher (`app_settings` table); zero telemetry egress.",
                                    "本地加密存储于 SQLCipher（`app_settings` 表）；零遥测外发。",
                                )),
                        ),
                )
                .child(vault_security_card)
                .child(accounts_card)
                .child(v24_cards_slot)
                .child(appearance_card)
                .child(shortcuts_card)
                .child(privacy_card)
                .child(updates_card),
        )
        .child(Scrollbar::vertical(settings_scroll_handle))
        .into_any_element()
}
