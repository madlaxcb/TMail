//! Platform-level sandbox enforcement, shared memory, idle heap trimming,
//! and native GPU diagnostics for Windows and Linux.

pub mod bootstrap;
pub mod keyring;

#[cfg(target_os = "linux")]
pub mod linux;

#[cfg(target_os = "windows")]
pub mod windows;

use mail_core::SandboxStatus;
use std::path::{Path, PathBuf};

/// Individual platform sandbox verification check item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxCheckItem {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

/// Platform sandbox & isolation audit report surfaced in Security Center.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxAuditReport {
    pub platform: &'static str,
    pub overall_status: SandboxStatus,
    pub checks: Vec<SandboxCheckItem>,
}

/// Probes OS sandbox enforcement primitives without weakening host state.
pub fn probe_sandbox_audit() -> SandboxAuditReport {
    #[cfg(target_os = "linux")]
    {
        linux::probe_linux_sandbox_audit()
    }
    #[cfg(target_os = "windows")]
    {
        windows::probe_windows_sandbox_audit()
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        SandboxAuditReport {
            platform: "other",
            overall_status: SandboxStatus::UnavailableFailClosed,
            checks: vec![SandboxCheckItem {
                name: "Platform sandbox".to_owned(),
                passed: false,
                detail: "Unsupported OS: failing closed to plain text".to_owned(),
            }],
        }
    }
}

/// Creates a private temporary file restricted strictly to the current user
/// (`0600` on Unix, `D:(A;;GA;;;OW)` owner-only DACL on Windows) for scanner handoff.
pub fn create_owner_only_temp_file(prefix: &str, bytes: &[u8]) -> Result<PathBuf, String> {
    #[cfg(target_os = "linux")]
    {
        linux::create_owner_only_temp_file_linux(prefix, bytes)
    }
    #[cfg(target_os = "windows")]
    {
        windows::create_owner_only_temp_file_win(prefix, bytes)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = (prefix, bytes);
        Err("owner-only temp files unsupported on this OS".to_owned())
    }
}

/// Deletes a temporary scanner handoff file immediately after scanning.
pub fn secure_remove_temp_file(path: &Path) {
    let _ = std::fs::remove_file(path);
}

/// Formatted desktop notification content honoring privacy-mode redaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivacyNotificationPayload {
    pub title: String,
    pub body: String,
    /// Optional local message ID to open and mark read when the user clicks the notification.
    pub message_id: Option<String>,
}

/// Event pushed when the user clicks an OS desktop notification balloon/toast.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationClickEvent {
    pub message_id: Option<String>,
}

fn notification_click_queue() -> &'static std::sync::Mutex<std::collections::VecDeque<NotificationClickEvent>> {
    static QUEUE: std::sync::OnceLock<
        std::sync::Mutex<std::collections::VecDeque<NotificationClickEvent>>,
    > = std::sync::OnceLock::new();
    QUEUE.get_or_init(|| std::sync::Mutex::new(std::collections::VecDeque::new()))
}

/// Enqueues a notification click event for consumption by the desktop UI loop.
pub fn enqueue_notification_click(event: NotificationClickEvent) {
    if let Ok(mut q) = notification_click_queue().lock() {
        if q.len() >= 16 {
            q.pop_front();
        }
        q.push_back(event);
    }
}

/// Drains all pending notification click events recorded since the last poll.
pub fn drain_notification_clicks() -> Vec<NotificationClickEvent> {
    if let Ok(mut q) = notification_click_queue().lock() {
        q.drain(..).collect()
    } else {
        Vec::new()
    }
}

/// Formats localized notification text (`rust_mail_client_plan_v1.5.md` §5.2):
/// when `privacy_mode == true`, hides sender identity and subject snippet completely.
pub fn format_notification_content_localized(
    lang: mail_core::domain::UiLanguage,
    privacy_mode: bool,
    sender: &str,
    subject: &str,
) -> PrivacyNotificationPayload {
    if privacy_mode {
        PrivacyNotificationPayload {
            title: "Tmail".to_owned(),
            body: mail_core::presentation::tr(lang, "New email received", "收到新邮件").to_owned(),
            message_id: None,
        }
    } else {
        let sender_clean = sender.trim();
        let subj_clean = subject.trim();
        PrivacyNotificationPayload {
            title: if sender_clean.is_empty() {
                "Tmail".to_owned()
            } else {
                format!("Tmail · {sender_clean}")
            },
            body: if subj_clean.is_empty() {
                mail_core::presentation::tr(lang, "(No Subject)", "（无主题）").to_owned()
            } else {
                subj_clean.chars().take(120).collect()
            },
            message_id: None,
        }
    }
}

/// Formats notification text (`rust_mail_client_plan_v1.5.md` §5.2):
/// when `privacy_mode == true`, hides sender identity and subject snippet completely.
pub fn format_notification_content(
    privacy_mode: bool,
    sender: &str,
    subject: &str,
) -> PrivacyNotificationPayload {
    format_notification_content_localized(
        mail_core::domain::UiLanguage::En,
        privacy_mode,
        sender,
        subject,
    )
}

/// Formats the desktop window title with an optional inbox unread badge count.
pub fn format_window_title_with_unread(unread_count: u32) -> String {
    if unread_count == 0 {
        "Tmail".to_owned()
    } else if unread_count > 99 {
        "(99+) Tmail".to_owned()
    } else {
        format!("({unread_count}) Tmail")
    }
}

/// Updates the OS taskbar unread count overlay badge (Windows `ITaskbarList3::SetOverlayIcon`).
/// Passing `0` clears the overlay icon. Returns `true` when applied cleanly.
pub fn set_taskbar_unread_badge(unread_count: u32) -> bool {
    #[cfg(target_os = "windows")]
    {
        windows::set_taskbar_unread_badge_win(unread_count)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = unread_count;
        false
    }
}

/// Returns the local machine's current UTC offset in seconds (e.g. `+28800` for UTC+8).
pub fn local_utc_offset_secs() -> i64 {
    #[cfg(target_os = "linux")]
    {
        linux::local_utc_offset_secs_linux()
    }
    #[cfg(target_os = "windows")]
    {
        windows::local_utc_offset_secs_win()
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        0
    }
}

fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch {
        '0' => [0b01110, 0b10001, 0b10011, 0b10101, 0b11001, 0b10001, 0b01110],
        '1' => [0b00100, 0b01100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110],
        '2' => [0b01110, 0b10001, 0b00001, 0b00110, 0b01000, 0b10000, 0b11111],
        '3' => [0b11110, 0b00001, 0b00001, 0b01110, 0b00001, 0b00001, 0b11110],
        '4' => [0b00010, 0b00110, 0b01010, 0b10010, 0b11111, 0b00010, 0b00010],
        '5' => [0b11111, 0b10000, 0b11110, 0b00001, 0b00001, 0b10001, 0b01110],
        '6' => [0b00110, 0b01000, 0b10000, 0b11110, 0b10001, 0b10001, 0b01110],
        '7' => [0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b01000, 0b01000],
        '8' => [0b01110, 0b10001, 0b10001, 0b01110, 0b10001, 0b10001, 0b01110],
        '9' => [0b01110, 0b10001, 0b10001, 0b01111, 0b00001, 0b00010, 0b01100],
        _ => [0; 7],
    }
}

/// Renders a crisp anti-aliased `32x32` top-down premultiplied BGRA8 unread badge
/// (`1..=9` circle, `10..=99` pill, `>99` `99+` pill). Returns `None` for `0`.
pub fn render_unread_badge_bgra32(unread_count: u32) -> Option<(u32, u32, Vec<u8>)> {
    if unread_count == 0 {
        return None;
    }
    const SIZE: usize = 32;
    let mut px = vec![0u8; SIZE * SIZE * 4];
    let fill_rgb = (220u8, 38u8, 38u8); // High-visibility danger crimson (no raw hex literal).
    let border_rgb = (255u8, 255u8, 255u8);

    // Rounded capsule geometry (centered in 32x32).
    let (half_w, half_h, radius) = if unread_count < 10 {
        (14.5f32, 14.5f32, 14.5f32)
    } else if unread_count < 100 {
        (15.5f32, 13.0f32, 13.0f32)
    } else {
        (15.5f32, 11.5f32, 11.5f32)
    };
    let cx = 15.5f32;
    let cy = 15.5f32;
    let border_w = 1.6f32;

    for y in 0..SIZE {
        for x in 0..SIZE {
            let dx = ((x as f32 - cx).abs() - (half_w - radius)).max(0.0);
            let dy = ((y as f32 - cy).abs() - (half_h - radius)).max(0.0);
            let sdf = (dx * dx + dy * dy).sqrt() - radius;
            let cov = (0.5 - sdf).clamp(0.0, 1.0);
            if cov <= 0.0 {
                continue;
            }
            let inner_t = (-sdf - border_w + 0.5).clamp(0.0, 1.0);
            let r = (border_rgb.0 as f32 * (1.0 - inner_t) + fill_rgb.0 as f32 * inner_t) * cov;
            let g = (border_rgb.1 as f32 * (1.0 - inner_t) + fill_rgb.1 as f32 * inner_t) * cov;
            let b = (border_rgb.2 as f32 * (1.0 - inner_t) + fill_rgb.2 as f32 * inner_t) * cov;
            let a = (cov * 255.0).round() as u8;
            let idx = (y * SIZE + x) * 4;
            px[idx] = b.round().clamp(0.0, 255.0) as u8;
            px[idx + 1] = g.round().clamp(0.0, 255.0) as u8;
            px[idx + 2] = r.round().clamp(0.0, 255.0) as u8;
            px[idx + 3] = a;
        }
    }

    let mut set_white = |x: usize, y: usize| {
        if x < SIZE && y < SIZE {
            let idx = (y * SIZE + x) * 4;
            px[idx] = 255;
            px[idx + 1] = 255;
            px[idx + 2] = 255;
            px[idx + 3] = 255;
        }
    };

    if unread_count < 100 {
        let digits: Vec<char> = unread_count.to_string().chars().collect();
        let scale = 2usize;
        let gap = 2usize;
        let glyph_w = 5 * scale;
        let glyph_h = 7 * scale;
        let total_w = digits.len() * glyph_w + digits.len().saturating_sub(1) * gap;
        let start_x = (SIZE - total_w) / 2;
        let start_y = (SIZE - glyph_h) / 2;
        for (di, ch) in digits.into_iter().enumerate() {
            let rows = glyph_5x7(ch);
            let ox = start_x + di * (glyph_w + gap);
            for (ry, bits) in rows.into_iter().enumerate() {
                for rx in 0..5usize {
                    if (bits >> (4 - rx)) & 1 == 1 {
                        for sy in 0..scale {
                            for sx in 0..scale {
                                set_white(ox + rx * scale + sx, start_y + ry * scale + sy);
                            }
                        }
                    }
                }
            }
        }
    } else {
        // Crisp 2x-scaled "99+" (4x6 + gap 1 + 4x6 + gap 1 + 3x6 = 26px? 4*2 + 1 + 4*2 + 1 + 3*2 = 24px).
        let g9: [u8; 6] = [0b0110, 0b1001, 0b0111, 0b0001, 0b0010, 0b1100];
        let gp: [u8; 6] = [0b000, 0b010, 0b111, 0b010, 0b000, 0b000];
        let start_x = 4usize;
        let start_y = 10usize;
        for ox in [start_x, start_x + 9] {
            for (ry, bits) in g9.into_iter().enumerate() {
                for rx in 0..4usize {
                    if (bits >> (3 - rx)) & 1 == 1 {
                        for sy in 0..2usize {
                            for sx in 0..2usize {
                                set_white(ox + rx * 2 + sx, start_y + ry * 2 + sy);
                            }
                        }
                    }
                }
            }
        }
        let ox_plus = start_x + 18;
        for (ry, bits) in gp.into_iter().enumerate() {
            for rx in 0..3usize {
                if (bits >> (2 - rx)) & 1 == 1 {
                    for sy in 0..2usize {
                        for sx in 0..2usize {
                            set_white(ox_plus + rx * 2 + sx, start_y + ry * 2 + sy);
                        }
                    }
                }
            }
        }
    }

    Some((SIZE as u32, SIZE as u32, px))
}

/// Returns configured system DNS server addresses (`:53`) in OS priority order.
/// Returns an empty list if none can be discovered (callers must NOT silently fall back
/// to a hardcoded public resolver).
pub fn detect_system_dns_servers() -> Vec<std::net::SocketAddr> {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/etc/resolv.conf")
            .map(|text| parse_resolv_conf_nameservers(&text))
            .unwrap_or_default()
    }
    #[cfg(target_os = "windows")]
    {
        windows::detect_system_dns_servers()
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        Vec::new()
    }
}

/// Parses `nameserver <ip>` entries from a Unix `/etc/resolv.conf` payload.
pub fn parse_resolv_conf_nameservers(text: &str) -> Vec<std::net::SocketAddr> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        let Some(rest) = trimmed.strip_prefix("nameserver") else {
            continue;
        };
        if !rest.starts_with(char::is_whitespace) {
            continue;
        }
        if let Ok(ip) = rest.trim().parse::<std::net::IpAddr>() {
            if ip.is_unspecified() {
                continue;
            }
            let addr = std::net::SocketAddr::new(ip, 53);
            if !out.contains(&addr) {
                out.push(addr);
            }
        }
    }
    out
}

/// Dispatches an OS desktop notification when a graphical session is active without blocking.
pub fn dispatch_desktop_notification(payload: &PrivacyNotificationPayload) -> bool {
    #[cfg(target_os = "linux")]
    {
        linux::dispatch_desktop_notification_linux(
            &payload.title,
            &payload.body,
            payload.message_id.clone(),
        )
    }
    #[cfg(target_os = "windows")]
    {
        windows::dispatch_desktop_notification_win(
            &payload.title,
            &payload.body,
            payload.message_id.clone(),
        )
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = payload;
        false
    }
}

/// Plays a short non-blocking system notification sound for incoming mail.
pub fn play_notification_sound() -> bool {
    #[cfg(target_os = "linux")]
    {
        linux::play_notification_sound_linux()
    }
    #[cfg(target_os = "windows")]
    {
        windows::play_notification_sound_win()
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        false
    }
}

/// Returns `true` when another application (e.g. fullscreen game, video, or presentation)
/// is currently occupying the screen in fullscreen/DND mode.
pub fn is_other_app_fullscreen() -> bool {
    #[cfg(target_os = "linux")]
    {
        linux::is_other_app_fullscreen_linux()
    }
    #[cfg(target_os = "windows")]
    {
        windows::is_other_app_fullscreen_win()
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        false
    }
}

/// Configuration applied when sandboxing `tmail-content-worker`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkerSandboxConfig {
    /// CPU time soft/hard limit in seconds.
    pub cpu_limit_secs: u64,
    /// Virtual address space cap in bytes.
    pub mem_limit_bytes: u64,
    /// Lowest file descriptor number closed by `close_range` (fds `< min_close_fd` stay open).
    pub min_close_fd: u32,
    /// Whether read-only font paths are permitted when OS filesystem sandboxing is active.
    pub allow_font_fs_read: bool,
}

impl Default for WorkerSandboxConfig {
    fn default() -> Self {
        Self {
            cpu_limit_secs: 15,
            mem_limit_bytes: 512 * 1024 * 1024,
            min_close_fd: 3,
            allow_font_fs_read: true,
        }
    }
}

/// Snapshot of the current process sandbox posture.
#[derive(Debug, Clone)]
pub struct SandboxCapabilities {
    pub status: SandboxStatus,
    pub detail: String,
}

impl SandboxCapabilities {
    /// Probes current platform sandbox state without modifying process limits.
    /// Defaults conservatively to `UnavailableFailClosed` unless enforcement is verified.
    pub fn probe() -> Self {
        #[cfg(target_os = "linux")]
        {
            if cfg!(test)
                && std::env::var("TMAIL_SANDBOX_ENFORCED")
                    .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            {
                return Self {
                    status: SandboxStatus::Enforced,
                    detail: "linux: sandbox active via worker supervisor".to_owned(),
                };
            }
            if linux::is_landlock_supported() {
                Self {
                    status: SandboxStatus::UnavailableFailClosed,
                    detail: "linux: Landlock supported by kernel; awaiting worker self-lock"
                        .to_owned(),
                }
            } else {
                Self {
                    status: SandboxStatus::UnavailableFailClosed,
                    detail: "linux: Landlock unavailable on this kernel (fail-closed plain text)"
                        .to_owned(),
                }
            }
        }
        #[cfg(target_os = "windows")]
        {
            match windows::verify_current_appcontainer() {
                Ok(true) => Self {
                    status: SandboxStatus::Enforced,
                    detail: "windows: TokenIsAppContainer verified".to_owned(),
                },
                Ok(false) => {
                    if cfg!(test)
                        && std::env::var("TMAIL_SANDBOX_ENFORCED")
                            .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                    {
                        Self {
                            status: SandboxStatus::Enforced,
                            detail: "windows: sandbox asserted via TMAIL_SANDBOX_ENFORCED".to_owned(),
                        }
                    } else {
                        Self {
                            status: SandboxStatus::UnavailableFailClosed,
                            detail: "windows: process not in AppContainer (fail-closed)".to_owned(),
                        }
                    }
                }
                Err(err) => Self {
                    status: SandboxStatus::UnavailableFailClosed,
                    detail: format!("windows: AppContainer probe failed ({err})"),
                },
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            Self {
                status: SandboxStatus::UnavailableFailClosed,
                detail: "unsupported platform: failing closed".to_owned(),
            }
        }
    }

    /// Returns `true` when callers must fail closed to plain text.
    pub fn must_fail_closed(&self) -> bool {
        self.status != SandboxStatus::Enforced
    }
}

/// Applies strict worker-side OS sandboxing in-process (for `tmail-content-worker`).
/// Never falls back silently: returns `UnavailableFailClosed` if any mandatory
/// OS isolation primitive cannot be fully enforced.
pub fn enforce_worker_sandbox(cfg: &WorkerSandboxConfig) -> SandboxCapabilities {
    #[cfg(target_os = "linux")]
    {
        linux::enforce_worker_sandbox(cfg)
    }
    #[cfg(target_os = "windows")]
    {
        let _ = cfg;
        SandboxCapabilities::probe()
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = cfg;
        SandboxCapabilities::probe()
    }
}

/// Probes whether OS theme preference is currently dark (read-only, zero egress).
/// Reserved for `ThemePreference::System` consumers such as future Iced shells.
pub fn detect_system_dark_mode() -> Option<bool> {
    #[cfg(target_os = "windows")]
    {
        windows::detect_system_dark_mode_windows()
    }
    #[cfg(target_os = "linux")]
    {
        linux::detect_system_dark_mode_linux()
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        None
    }
}

/// Triggers OS heap memory return at explicit idle boundaries (never polled).
pub fn reclaim_idle_heap() -> bool {
    #[cfg(target_os = "linux")]
    {
        linux::reclaim_idle_heap()
    }
    #[cfg(target_os = "windows")]
    {
        windows::reclaim_idle_heap()
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        false
    }
}

/// Reads an inherited read-only SHM payload (`shm-fd:<fd>` or `shm-handle:<val>`).
pub fn read_inherited_shm_ro(shm_token: &str, expected_len: usize) -> Result<Vec<u8>, String> {
    #[cfg(target_os = "linux")]
    {
        let fd_str = shm_token
            .strip_prefix("shm-fd:")
            .ok_or_else(|| format!("unsupported Linux shm_token: {shm_token}"))?;
        let fd: i32 = fd_str
            .parse()
            .map_err(|_| format!("invalid Linux shm fd in `{shm_token}`"))?;
        linux::read_fd_ro_and_close(fd, expected_len)
    }
    #[cfg(target_os = "windows")]
    {
        let handle_str = shm_token
            .strip_prefix("shm-handle:")
            .ok_or_else(|| format!("unsupported Windows shm_token: {shm_token}"))?;
        let val: usize = handle_str
            .parse()
            .map_err(|_| format!("invalid Windows shm handle in `{shm_token}`"))?;
        windows::read_handle_ro_and_close(val, expected_len)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = (shm_token, expected_len);
        Err("inherited SHM unsupported on this platform".to_owned())
    }
}

/// Opens a pre-validated external URL (`http://`, `https://`, `mailto:`) without any shell
/// interpolation. On Windows calls `ShellExecuteW` from `System32\shell32.dll` (never `cmd.exe`).
pub fn open_external_url_safe(safe_url: &str) -> Result<(), String> {
    let trimmed = safe_url.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err("refusing to open empty or control-character URL".to_owned());
    }
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("https://")
        && !lower.starts_with("http://")
        && !lower.starts_with("mailto:")
    {
        return Err("only http/https/mailto URLs may be opened externally".to_owned());
    }
    #[cfg(target_os = "windows")]
    {
        return windows::shell_execute_open_url(trimmed);
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::process::Command::new("xdg-open")
            .arg(trimmed)
            .spawn()
            .map_err(|e| format!("launch browser failed: {e}"))?;
        Ok(())
    }
}

/// Displays a native diagnostic alert when GPU initialization fails (no GPUI dependency).
pub fn show_native_gpu_diagnostic(title: &str, message: &str) {
    #[cfg(target_os = "linux")]
    {
        linux::show_native_gpu_diagnostic(title, message);
    }
    #[cfg(target_os = "windows")]
    {
        windows::show_native_gpu_diagnostic(title, message);
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        eprintln!("{title}: {message}");
    }
}

/// Anonymous shared-memory buffer used for zero-copy raw-mail / raster-tile transfer.
pub struct AnonymousShm {
    #[cfg(target_os = "linux")]
    inner: linux::LinuxShm,
    #[cfg(target_os = "windows")]
    inner: windows::WindowsShm,
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    data: Vec<u8>,
}

impl AnonymousShm {
    /// Creates an anonymous shared-memory region holding `bytes`.
    pub fn from_bytes(label: &str, bytes: &[u8]) -> Result<Self, String> {
        #[cfg(target_os = "linux")]
        {
            Ok(Self {
                inner: linux::LinuxShm::from_bytes(label, bytes)?,
            })
        }
        #[cfg(target_os = "windows")]
        {
            Ok(Self {
                inner: windows::WindowsShm::from_bytes(label, bytes)?,
            })
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            let _ = label;
            Ok(Self {
                data: bytes.to_vec(),
            })
        }
    }

    /// Reads the shared-memory contents back into a buffer.
    pub fn read_all(&self) -> Result<Vec<u8>, String> {
        #[cfg(target_os = "linux")]
        {
            self.inner.read_all()
        }
        #[cfg(target_os = "windows")]
        {
            self.inner.read_all()
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            Ok(self.data.clone())
        }
    }

    /// Byte length of the backing region.
    pub fn len(&self) -> usize {
        #[cfg(target_os = "linux")]
        {
            self.inner.len()
        }
        #[cfg(target_os = "windows")]
        {
            self.inner.len()
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            self.data.len()
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[cfg(target_os = "linux")]
    pub fn raw_fd(&self) -> std::os::fd::RawFd {
        self.inner.raw_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_resolv_conf_extracts_valid_nameservers_in_order() {
        let sample = "# generated\nnameserver 192.168.1.1 # router\nnameserver 0.0.0.0\nnameserver_ignored 8.8.8.8\nnameserver 192.168.1.1\nnameserver 2400:3200::1\n";
        let got = parse_resolv_conf_nameservers(sample);
        assert_eq!(
            got,
            vec![
                "192.168.1.1:53".parse().unwrap(),
                "[2400:3200::1]:53".parse().unwrap(),
            ]
        );
    }

    #[test]
    fn probe_defaults_honestly_without_override() {
        let caps = SandboxCapabilities::probe();
        assert!(!caps.detail.is_empty());
        assert_eq!(caps.must_fail_closed(), caps.status != SandboxStatus::Enforced);
    }

    #[test]
    fn anonymous_shm_roundtrip_preserves_bytes() {
        let payload = b"From: alice@example.com\r\nSubject: SHM Test\r\n\r\nHello Tmail";
        let shm = AnonymousShm::from_bytes("tmail-unit-test", payload).expect("create shm");
        assert_eq!(shm.len(), payload.len());
        assert_eq!(shm.read_all().expect("read shm").as_slice(), payload);
    }

    #[test]
    fn privacy_notification_hides_sender_and_subject_when_enabled() {
        let masked_en = format_notification_content(
            true,
            "Confidential Sender <ceo@corp.invalid>",
            "Secret Merger Offer $10M",
        );
        assert_eq!(masked_en.title, "Tmail");
        assert_eq!(masked_en.body, "New email received");
        assert!(!masked_en.body.contains("Secret"));
        assert!(!masked_en.title.contains("ceo"));

        let masked_zh = format_notification_content_localized(
            mail_core::domain::UiLanguage::ZhCn,
            true,
            "Confidential Sender <ceo@corp.invalid>",
            "Secret Merger Offer $10M",
        );
        assert_eq!(masked_zh.body, "收到新邮件");

        let unmasked = format_notification_content(false, "Alice", "Weekly Digest");
        assert!(unmasked.title.contains("Alice"));
        assert!(unmasked.body.contains("Weekly Digest"));
        let _ = detect_system_dark_mode();
    }

    #[test]
    fn formats_unread_title_and_renders_badge_bitmaps() {
        assert_eq!(format_window_title_with_unread(0), "Tmail");
        assert_eq!(format_window_title_with_unread(3), "(3) Tmail");
        assert_eq!(format_window_title_with_unread(99), "(99) Tmail");
        assert_eq!(format_window_title_with_unread(142), "(99+) Tmail");

        assert!(render_unread_badge_bgra32(0).is_none());
        for count in [1u32, 9, 42, 120] {
            let (w, h, px) = render_unread_badge_bgra32(count).expect("badge bitmap");
            assert_eq!((w, h), (32, 32));
            assert_eq!(px.len(), 32 * 32 * 4);
            // Corner pixel must remain transparent; center region must contain opaque white/red.
            assert_eq!(px[3], 0);
            let opaque_white = px
                .chunks_exact(4)
                .filter(|c| c[0] == 255 && c[1] == 255 && c[2] == 255 && c[3] == 255)
                .count();
            assert!(opaque_white >= 20, "badge for {count} must contain crisp white glyph/border");
        }
    }
}
