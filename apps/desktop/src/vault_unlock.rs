//! V2.3-C GPUI Startup & Session Vault Unlock Gate (`ui_design_plan_v1.1.md` §4.2 / §11).
//! Keeps SQLCipher closed until user enters the Argon2id master password, and supports
//! instant in-session locking that drops `TmailShell` so `ZeroizeOnDrop` clears all keys.

use crate::icons::{ICON_SHIELD, lucide_icon};
use crate::shell::{TmailShell, build_shell_entity};
use crate::theme::TmailPalette;
use gpui::{
    App, AppContext, Context, Entity, Focusable as _, InteractiveElement, IntoElement,
    ParentElement, Render, StatefulInteractiveElement, Styled, Subscription, Window,
    WindowAppearance, div, prelude::FluentBuilder as _, px,
};
use gpui_component::Root;
use gpui_component::Sizable as _;
use gpui_component::input::{Input, InputEvent, InputState};
use mail_app_host::storage_bridge::LocalMailVault;
use mail_core::domain::UiLanguage;
use mail_core::presentation::{BadgeTone, tr};
use mail_core::presentation::tokens::RADIUS_BASE_DEFAULT;
use mail_platform::detect_system_dark_mode;
use mail_storage::crypto::Zeroizing;
use std::sync::Arc;

#[derive(Clone, Copy)]
pub struct VaultGateOptions {
    pub initial_gallery: bool,
    pub cli_high_contrast: bool,
    pub persist_window_bounds: bool,
}

struct VaultUnlockState {
    password_input: Entity<InputState>,
    show_password: bool,
    unlocking: bool,
    error_note: Option<String>,
    _subscription: Subscription,
}

impl VaultUnlockState {
    fn new(lang: UiLanguage, window: &mut Window, cx: &mut Context<VaultGateHost>) -> Self {
        let password_input = cx.new(|cx| {
            InputState::new(window, cx)
                .masked(true)
                .placeholder(tr(lang, "Enter Master Password (Argon2id)...", "输入主密码（Argon2id）..."))
        });
        let sub = cx.subscribe_in(
            &password_input,
            window,
            |host, _state, ev, win, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    host.submit_unlock(win, cx);
                }
            },
        );
        password_input.read(cx).focus_handle(cx).focus(window, cx);
        Self {
            password_input,
            show_password: false,
            unlocking: false,
            error_note: None,
            _subscription: sub,
        }
    }
}

enum GatePhase {
    Locked(VaultUnlockState),
    Unlocked(Entity<TmailShell>),
}

/// Top-level GPUI view mounted inside `Root` that switches cleanly between the locked
/// Argon2id passphrase gate and the live unlocked `TmailShell`.
pub struct VaultGateHost {
    phase: GatePhase,
    opts: VaultGateOptions,
    language: UiLanguage,
    pending_unlocked_vault: Option<LocalMailVault>,
    lock_requested: bool,
}

impl VaultGateHost {
    pub fn build_root_locked(
        opts: VaultGateOptions,
        window: &mut Window,
        cx: &mut App,
    ) -> Entity<Root> {
        window.set_window_title("Tmail");
        let initial_lang = UiLanguage::En;
        let host = cx.new(|cx| Self {
            phase: GatePhase::Locked(VaultUnlockState::new(initial_lang, window, cx)),
            opts,
            language: initial_lang,
            pending_unlocked_vault: None,
            lock_requested: false,
        });
        cx.new(|cx| Root::new(host, window, cx))
    }

    pub fn build_root_unlocked(
        opts: VaultGateOptions,
        vault: LocalMailVault,
        window: &mut Window,
        cx: &mut App,
    ) -> Entity<Root> {
        window.set_window_title("Tmail");
        let language = vault.load_settings().language;
        let host = cx.new(|cx| {
            let shell = Self::spawn_shell_entity(&opts, vault, cx.entity(), window, cx);
            Self {
                phase: GatePhase::Unlocked(shell),
                opts,
                language,
                pending_unlocked_vault: None,
                lock_requested: false,
            }
        });
        cx.new(|cx| Root::new(host, window, cx))
    }

    fn spawn_shell_entity(
        opts: &VaultGateOptions,
        vault: LocalMailVault,
        host_entity: Entity<Self>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Entity<TmailShell> {
        let host_weak = host_entity.downgrade();
        let on_lock: Arc<dyn Fn(&mut App) + Send + Sync> = Arc::new(move |app| {
            let _ = host_weak.update(app, |host, cx| {
                host.lock_requested = true;
                cx.notify();
            });
        });
        build_shell_entity(
            opts.initial_gallery,
            opts.cli_high_contrast,
            opts.persist_window_bounds,
            vault,
            Some(on_lock),
            window,
            cx,
        )
    }

    fn mount_unlocked_shell(
        &mut self,
        vault: LocalMailVault,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let settings = vault.load_settings();
        self.language = settings.language;
        let sys_dark = matches!(
            window.appearance(),
            WindowAppearance::Dark | WindowAppearance::VibrantDark
        );
        let effective_dark =
            settings.effective_dark_mode(detect_system_dark_mode().unwrap_or(sys_dark));
        crate::theme::apply_theme_config_scaled(
            effective_dark,
            settings.high_contrast || self.opts.cli_high_contrast,
            f32::from(settings.radius_base),
            settings.ui_zoom_percent,
            Some(window),
            cx,
        );
        let shell = Self::spawn_shell_entity(&self.opts, vault, cx.entity(), window, cx);
        self.phase = GatePhase::Unlocked(shell);
        cx.notify();
    }

    fn lock_now(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        // Dropping `Entity<TmailShell>` releases its `LocalMailVault` handles so `ZeroizeOnDrop`
        // zeroes active `master_key`, `db_key`, `blob_key`, and `oauth_key` in memory.
        let lang = if let GatePhase::Unlocked(shell) = &self.phase {
            shell.read(cx).settings.language
        } else {
            self.language
        };
        self.language = lang;
        self.pending_unlocked_vault = None;
        self.phase = GatePhase::Locked(VaultUnlockState::new(lang, window, cx));
        cx.notify();
    }

    fn submit_unlock(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let GatePhase::Locked(st) = &mut self.phase else {
            return;
        };
        if st.unlocking {
            return;
        }
        let pw = Zeroizing::new(st.password_input.read(cx).value().to_string());
        if pw.is_empty() {
            st.error_note = Some(
                tr(
                    self.language,
                    "Enter your Master Password to unlock Tmail.",
                    "请输入主密码以解锁 Tmail。",
                )
                .to_owned(),
            );
            cx.notify();
            return;
        }
        st.unlocking = true;
        st.error_note = None;
        cx.notify();

        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { LocalMailVault::open_with_master_password(&pw) })
                .await;
            let _ = this.update(cx, |host, cx| match res {
                Ok(vault) => {
                    host.pending_unlocked_vault = Some(vault);
                    cx.notify();
                }
                Err(err) => {
                    if let GatePhase::Locked(st) = &mut host.phase {
                        st.unlocking = false;
                        st.error_note = Some(err);
                    }
                    cx.notify();
                }
            });
        })
        .detach();
    }
}

impl Render for VaultGateHost {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.lock_requested {
            self.lock_requested = false;
            self.lock_now(window, cx);
        }
        if let Some(vault) = self.pending_unlocked_vault.take() {
            self.mount_unlocked_shell(vault, window, cx);
        }

        match &self.phase {
            GatePhase::Unlocked(shell) => div().size_full().child(shell.clone()).into_any_element(),
            GatePhase::Locked(st) => {
                let sys_dark = matches!(
                    window.appearance(),
                    WindowAppearance::Dark | WindowAppearance::VibrantDark
                );
                let is_dark = detect_system_dark_mode().unwrap_or(sys_dark);
                let p = TmailPalette::from_config_scaled(
                    is_dark,
                    self.opts.cli_high_contrast,
                    RADIUS_BASE_DEFAULT,
                    100,
                );
                let (dang_bg, dang_fg, dang_bdr) = p.badge_colors(BadgeTone::Danger);
                let (priv_bg, priv_fg, priv_bdr) = p.badge_colors(BadgeTone::Privacy);
                let unlocking = st.unlocking;
                let show_pw = st.show_password;

                div()
                    .id("vault-unlock-gate")
                    .size_full()
                    .bg(p.chrome)
                    .flex()
                    .items_center()
                    .justify_center()
                    .p(p.sp(24.0))
                    .child(
                        div()
                            .w(px(440.0))
                            .max_w_full()
                            .p(p.sp(24.0))
                            .rounded(p.r_xl)
                            .bg(p.raised)
                            .border_1()
                            .border_color(p.border_subtle)
                            .flex()
                            .flex_col()
                            .gap(p.sp(14.0))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(p.sp(10.0))
                                    .child(
                                        div()
                                            .size(p.sp(36.0))
                                            .rounded(p.r_lg)
                                            .bg(priv_bg)
                                            .border_1()
                                            .border_color(priv_bdr)
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .child(lucide_icon(ICON_SHIELD, p.sp(18.0), priv_fg)),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .flex_col()
                                            .gap(p.sp(2.0))
                                            .child(
                                                div()
                                                    .text_size(p.sp(16.0))
                                                    .text_color(p.text_primary)
                                                    .child(tr(
                                                        self.language,
                                                        "Unlock Tmail Encrypted Vault",
                                                        "解锁 Tmail 加密保险库",
                                                    )),
                                            )
                                            .child(
                                                div()
                                                    .text_size(p.sp(11.5))
                                                    .text_color(p.text_secondary)
                                                    .child(tr(
                                                        self.language,
                                                        "Argon2id + ChaCha20-Poly1305 Envelope · SQLCipher 4 · Zero Egress",
                                                        "Argon2id + ChaCha20-Poly1305 信封加密 · SQLCipher 4 · 零外联",
                                                    )),
                                            ),
                                    ),
                            )
                            .child(
                                div()
                                    .text_size(p.sp(11.5))
                                    .text_color(p.text_secondary)
                                    .child(tr(
                                        self.language,
                                        "Master Password mode is active and OS keyring secrets have been purged. Enter your passphrase to derive decryption keys into memory.",
                                        "主密码模式已启用，系统钥匙串凭据已彻底清除。请输入主密码将解密密钥派生至内存。",
                                    )),
                            )
                            .child(
                                div()
                                    .id("vault-unlock-input-box")
                                    .w_full()
                                    .px(p.sp(10.0))
                                    .py(p.sp(5.0))
                                    .rounded(p.r_md)
                                    .bg(p.list)
                                    .border_1()
                                    .border_color(p.border_subtle)
                                    .flex()
                                    .items_center()
                                    .gap(p.sp(8.0))
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .child(
                                                Input::new(&st.password_input)
                                                    .small()
                                                    .appearance(false)
                                                    .bordered(false),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .id("vault-unlock-toggle-vis")
                                            .px(p.sp(6.0))
                                            .py(p.sp(2.0))
                                            .rounded(p.r_sm)
                                            .bg(p.subtle_fill)
                                            .text_size(p.sp(10.5))
                                            .text_color(p.text_secondary)
                                            .cursor_pointer()
                                            .on_click(cx.listener(|host, _, win, cx| {
                                                if let GatePhase::Locked(st) = &mut host.phase {
                                                    st.show_password = !st.show_password;
                                                    let masked = !st.show_password;
                                                    st.password_input.update(cx, |s, cx| {
                                                        s.set_masked(masked, win, cx);
                                                    });
                                                    cx.notify();
                                                }
                                            }))
                                            .child(if show_pw {
                                                tr(self.language, "Hide", "隐藏")
                                            } else {
                                                tr(self.language, "Show", "显示")
                                            }),
                                    ),
                            )
                            .when_some(st.error_note.as_ref(), |d, err| {
                                d.child(
                                    div()
                                        .p(p.sp(10.0))
                                        .rounded(p.r_md)
                                        .bg(dang_bg)
                                        .border_1()
                                        .border_color(dang_bdr)
                                        .text_size(p.sp(11.5))
                                        .text_color(dang_fg)
                                        .child(err.clone()),
                                )
                            })
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_end()
                                    .gap(p.sp(8.0))
                                    .child(
                                        div()
                                            .id("vault-unlock-lang")
                                            .px(p.sp(8.0))
                                            .py(p.sp(4.0))
                                            .rounded(p.r_md)
                                            .bg(p.subtle_fill)
                                            .border_1()
                                            .border_color(p.border_subtle)
                                            .text_size(p.sp(11.0))
                                            .text_color(p.text_secondary)
                                            .cursor_pointer()
                                            .on_click(cx.listener(|host, _, win, cx| {
                                                host.language = host.language.toggle();
                                                let ph = tr(
                                                    host.language,
                                                    "Enter Master Password (Argon2id)...",
                                                    "请输入主密码（Argon2id）…",
                                                );
                                                if let GatePhase::Locked(st) = &host.phase {
                                                    st.password_input.update(cx, |s, cx| {
                                                        s.set_placeholder(ph, win, cx);
                                                    });
                                                }
                                                cx.notify();
                                            }))
                                            .child(self.language.toggle().short_label()),
                                    )
                                    .child(
                                        div()
                                            .id("btn-vault-unlock")
                                            .px(p.sp(14.0))
                                            .py(p.sp(6.0))
                                            .rounded(p.r_md)
                                            .bg(p.accent)
                                            .text_size(p.sp(12.0))
                                            .text_color(p.text_on_accent)
                                            .cursor_pointer()
                                            .on_click(cx.listener(|host, _, win, cx| {
                                                host.submit_unlock(win, cx);
                                            }))
                                            .child(if unlocking {
                                                tr(
                                                    self.language,
                                                    "Deriving Argon2id Keys...",
                                                    "正在派生 Argon2id 密钥…",
                                                )
                                            } else {
                                                tr(self.language, "Unlock Vault", "解锁保险库")
                                            }),
                                    ),
                            ),
                    )
                    .into_any_element()
            }
        }
    }
}
