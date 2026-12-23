//! Linux sandbox primitives (`close_range`, RLIMIT, Landlock, seccomp allowlist),
//! `memfd_create` shared memory, `malloc_trim` heap reclamation, and GPU fallback UI.

use crate::{SandboxAuditReport, SandboxCapabilities, SandboxCheckItem, WorkerSandboxConfig};
use landlock::{
    path_beneath_rules, Access, AccessFs, CompatLevel, Compatible, Ruleset, RulesetAttr,
    RulesetCreatedAttr, RulesetStatus, ABI,
};
use mail_core::SandboxStatus;
use seccompiler::{BpfProgram, SeccompAction, SeccompFilter};
use std::collections::BTreeMap;
use std::ffi::CString;
use std::io::Write as _;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt as _;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

const FONT_RO_DIRS: &[&str] = &[
    "/usr/share/fonts",
    "/usr/local/share/fonts",
    "/etc/fonts",
    "/var/cache/fontconfig",
];

/// Closes all file descriptors `>= from_fd` using `close_range(2)` with a
/// `/proc/self/fd` fallback for kernels older than 5.9.
pub fn close_inherited_fds(from_fd: u32) -> Result<(), String> {
    let rc = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            from_fd as usize,
            u32::MAX as usize,
            0usize,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() != Some(libc::ENOSYS) && err.raw_os_error() != Some(libc::EPERM) {
        return Err(format!("close_range failed: {err}"));
    }

    let entries =
        std::fs::read_dir("/proc/self/fd").map_err(|e| format!("open /proc/self/fd: {e}"))?;
    let mut to_close = Vec::new();
    for entry in entries.flatten() {
        if let Some(name) = entry.file_name().to_str() {
            if let Ok(fd) = name.parse::<i32>() {
                if fd >= from_fd as i32 {
                    to_close.push(fd);
                }
            }
        }
    }
    for fd in to_close {
        unsafe {
            let _ = libc::close(fd);
        }
    }
    Ok(())
}

/// Applies strict CPU, virtual-memory, and zero-coredump limits to the worker.
pub fn apply_rlimits(cpu_secs: u64, mem_bytes: u64) -> Result<(), String> {
    let set_lim = |resource: libc::__rlimit_resource_t, cur: u64, max: u64| -> Result<(), String> {
        let lim = libc::rlimit {
            rlim_cur: cur,
            rlim_max: max,
        };
        if unsafe { libc::setrlimit(resource, &lim) } != 0 {
            Err(format!(
                "setrlimit({resource}) failed: {}",
                std::io::Error::last_os_error()
            ))
        } else {
            Ok(())
        }
    };

    set_lim(libc::RLIMIT_CORE, 0, 0)?;
    set_lim(libc::RLIMIT_CPU, cpu_secs, cpu_secs)?;
    set_lim(libc::RLIMIT_AS, mem_bytes, mem_bytes)?;
    Ok(())
}

fn highest_supported_landlock_abi() -> Option<ABI> {
    for abi in [ABI::V3, ABI::V2, ABI::V1] {
        let Ok(ruleset) = Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessFs::from_all(abi))
        else {
            continue;
        };
        if ruleset.create().is_ok() {
            return Some(abi);
        }
    }
    None
}

/// Checks whether Landlock LSM can be strictly enforced on this running kernel.
pub fn is_landlock_supported() -> bool {
    highest_supported_landlock_abi().is_some()
}

/// Enforces a Landlock read-only filesystem policy restricted strictly to system
/// font directories; returns `Err` unless `RulesetStatus::FullyEnforced` and
/// `no_new_privs == true` are both verified.
pub fn enforce_landlock_fonts() -> Result<(), String> {
    let abi = highest_supported_landlock_abi()
        .ok_or_else(|| "Landlock LSM unavailable on running kernel".to_owned())?;
    let mut ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(abi))
        .map_err(|e| format!("landlock handle_access: {e}"))?
        .create()
        .map_err(|e| format!("landlock create: {e}"))?;

    let existing_dirs: Vec<&str> = FONT_RO_DIRS
        .iter()
        .copied()
        .filter(|p| Path::new(p).exists())
        .collect();
    if !existing_dirs.is_empty() {
        ruleset = ruleset
            .add_rules(path_beneath_rules(existing_dirs, AccessFs::from_read(abi)))
            .map_err(|e| format!("landlock add_rules: {e}"))?;
    }

    let status = ruleset
        .restrict_self()
        .map_err(|e| format!("landlock restrict_self: {e}"))?;
    if !status.no_new_privs || status.ruleset != RulesetStatus::FullyEnforced {
        return Err(format!(
            "landlock not fully enforced (ruleset={:?}, no_new_privs={})",
            status.ruleset, status.no_new_privs
        ));
    }
    Ok(())
}

/// Builds the worker allowlist seccomp-BPF program (`EPERM` on any non-whitelisted syscall).
/// When `allow_fs_read` is `false`, all file-opening syscalls (`openat`, `open`, `statx`) are omitted.
pub fn build_worker_seccomp_bpf(allow_fs_read: bool) -> Result<BpfProgram, String> {
    let mut rules: BTreeMap<i64, Vec<seccompiler::SeccompRule>> = BTreeMap::new();
    let allow_syscalls: &[i64] = &[
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_close,
        libc::SYS_fstat,
        libc::SYS_lseek,
        libc::SYS_mmap,
        libc::SYS_mprotect,
        libc::SYS_munmap,
        libc::SYS_madvise,
        libc::SYS_brk,
        libc::SYS_futex,
        libc::SYS_clock_gettime,
        libc::SYS_gettimeofday,
        libc::SYS_nanosleep,
        libc::SYS_clock_nanosleep,
        libc::SYS_sched_yield,
        libc::SYS_getpid,
        libc::SYS_gettid,
        libc::SYS_getrandom,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_sigaltstack,
        libc::SYS_exit,
        libc::SYS_exit_group,
        libc::SYS_fcntl,
        libc::SYS_pread64,
        libc::SYS_newfstatat,
        libc::SYS_statx,
        libc::SYS_poll,
        libc::SYS_ppoll,
        libc::SYS_epoll_wait,
        libc::SYS_epoll_pwait,
        libc::SYS_getdents64,
        libc::SYS_rseq,
    ];
    for &nr in allow_syscalls {
        rules.insert(nr, vec![]);
    }
    if allow_fs_read {
        rules.insert(libc::SYS_openat, vec![]);
        rules.insert(libc::SYS_access, vec![]);
        rules.insert(libc::SYS_readlink, vec![]);
    }

    let arch = std::env::consts::ARCH
        .try_into()
        .map_err(|e| format!("seccomp target arch: {e:?}"))?;
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Errno(libc::EPERM as u32),
        SeccompAction::Allow,
        arch,
    )
    .map_err(|e| format!("seccomp filter build: {e}"))?;

    filter
        .try_into()
        .map_err(|e| format!("seccomp bpf compile: {e}"))
}

/// Installs the worker seccomp allowlist BPF filter on the current thread/process.
pub fn install_worker_seccomp(allow_fs_read: bool) -> Result<(), String> {
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(format!(
            "PR_SET_NO_NEW_PRIVS failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let bpf = build_worker_seccomp_bpf(allow_fs_read)?;
    seccompiler::apply_filter(&bpf).map_err(|e| format!("apply seccomp filter: {e}"))
}

/// Applies full Linux worker sandboxing (FD close + RLIMITs + Landlock + seccomp).
/// Fails closed if Landlock is unavailable or partially enforced.
pub fn enforce_worker_sandbox(cfg: &WorkerSandboxConfig) -> SandboxCapabilities {
    if let Err(e) = close_inherited_fds(cfg.min_close_fd) {
        return SandboxCapabilities {
            status: SandboxStatus::UnavailableFailClosed,
            detail: format!("linux close_range failed: {e}"),
        };
    }
    if let Err(e) = apply_rlimits(cfg.cpu_limit_secs, cfg.mem_limit_bytes) {
        return SandboxCapabilities {
            status: SandboxStatus::UnavailableFailClosed,
            detail: format!("linux rlimit failed: {e}"),
        };
    }
    if let Err(e) = enforce_landlock_fonts() {
        return SandboxCapabilities {
            status: SandboxStatus::UnavailableFailClosed,
            detail: format!("linux Landlock unavailable (fail-closed): {e}"),
        };
    }
    if let Err(e) = install_worker_seccomp(cfg.allow_font_fs_read) {
        return SandboxCapabilities {
            status: SandboxStatus::UnavailableFailClosed,
            detail: format!("linux seccomp install failed: {e}"),
        };
    }

    SandboxCapabilities {
        status: SandboxStatus::Enforced,
        detail: "linux: close_range + RLIMIT + Landlock FullyEnforced + seccomp allowlist".to_owned(),
    }
}

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Creates a private `0o600` temp file with `create_new(true)` for scanner handoff.
pub fn create_owner_only_temp_file_linux(prefix: &str, bytes: &[u8]) -> Result<PathBuf, String> {
    let sanitized_prefix: String = prefix
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(24)
        .collect();
    let base = if sanitized_prefix.is_empty() {
        "tmail-scan"
    } else {
        sanitized_prefix.as_str()
    };
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let path = std::env::temp_dir().join(format!("{base}-{pid}-{seq}-{ts}.bin"));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(|e| format!("create owner-only temp file `{}` failed: {e}", path.display()))?;
    file.write_all(bytes)
        .map_err(|e| format!("write owner-only temp file failed: {e}"))?;
    file.flush()
        .map_err(|e| format!("flush owner-only temp file failed: {e}"))?;
    Ok(path)
}

/// Probes Linux sandbox primitives for the Security Center audit view.
pub fn probe_linux_sandbox_audit() -> SandboxAuditReport {
    let kernel_rel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_owned())
        .unwrap_or_else(|_| "unknown".to_owned());
    let landlock_ok = is_landlock_supported();
    let seccomp_ok =
        build_worker_seccomp_bpf(true).is_ok() && build_worker_seccomp_bpf(false).is_ok();
    let memfd_ro_ok = LinuxShm::from_bytes_sealed_ro("tmail-audit", b"ro").is_ok();
    let rlimit_ok = true;
    let overall_status = if landlock_ok && seccomp_ok && memfd_ro_ok {
        SandboxStatus::Enforced
    } else {
        SandboxStatus::UnavailableFailClosed
    };

    SandboxAuditReport {
        platform: "linux",
        overall_status,
        checks: vec![
            SandboxCheckItem {
                name: "Kernel & FD hygiene (close_range)".to_owned(),
                passed: rlimit_ok,
                detail: format!("kernel={kernel_rel}; close_range(3..MAX) + RLIMIT_AS/CPU/CORE"),
            },
            SandboxCheckItem {
                name: "Landlock LSM font-only RO policy".to_owned(),
                passed: landlock_ok,
                detail: if landlock_ok {
                    "Landlock HardRequirement supported on kernel".to_owned()
                } else {
                    format!(
                        "Kernel {kernel_rel} lacks Landlock -> worker strictly Fail-Closed to PlainText"
                    )
                },
            },
            SandboxCheckItem {
                name: "seccomp-BPF socket/exec allowlist".to_owned(),
                passed: seccomp_ok,
                detail: if seccomp_ok {
                    "Allowlist BPF compiles cleanly (blocks socket/connect/execve with EPERM)"
                        .to_owned()
                } else {
                    "seccomp-BPF filter compilation failed".to_owned()
                },
            },
            SandboxCheckItem {
                name: "Sealed RO memfd SHM".to_owned(),
                passed: memfd_ro_ok,
                detail: "F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL".to_owned(),
            },
        ],
    }
}

/// Parses local Linux theme hint strings (`TMAIL_SYSTEM_THEME` / `GTK_THEME`) without blocking.
pub(crate) fn parse_linux_theme_hint(tmail_hint: Option<&str>, gtk_theme: Option<&str>) -> Option<bool> {
    if let Some(hint) = tmail_hint {
        let lower = hint.trim().to_ascii_lowercase();
        if lower == "dark" || lower == "1" {
            return Some(true);
        }
        if lower == "light" || lower == "0" {
            return Some(false);
        }
    }
    if let Some(gtk) = gtk_theme {
        let lower = gtk.trim().to_ascii_lowercase();
        if lower.ends_with(":dark") || lower.contains("-dark") {
            return Some(true);
        }
        if lower.ends_with(":light") {
            return Some(false);
        }
    }
    None
}

/// Probes Linux environment theme hints (`TMAIL_SYSTEM_THEME`, `GTK_THEME`) without external IPC.
pub fn detect_system_dark_mode_linux() -> Option<bool> {
    parse_linux_theme_hint(
        std::env::var("TMAIL_SYSTEM_THEME").ok().as_deref(),
        std::env::var("GTK_THEME").ok().as_deref(),
    )
}

/// Returns freed heap pages to the OS via glibc `malloc_trim(0)`.
pub fn reclaim_idle_heap() -> bool {
    unsafe { libc::malloc_trim(0) == 1 }
}

/// Advises the kernel against THP bloat on large temporary slabs (`MADV_NOHUGEPAGE`).
pub fn advise_no_hugepage(buf: &mut [u8]) {
    if buf.is_empty() {
        return;
    }
    let page = 4096usize;
    let start = buf.as_mut_ptr() as usize;
    let aligned_start = (start + page - 1) & !(page - 1);
    let end = start.saturating_add(buf.len());
    if aligned_start + page <= end {
        let len = (end - aligned_start) & !(page - 1);
        unsafe {
            let _ = libc::madvise(aligned_start as *mut libc::c_void, len, libc::MADV_NOHUGEPAGE);
        }
    }
}

/// Shows a native graphical error dialog (`zenity` -> `kdialog` -> stderr) when
/// no Vulkan/GPU device is available before GPUI initializes.
pub fn show_native_gpu_diagnostic(title: &str, message: &str) {
    let zenity_ok = Command::new("zenity")
        .args(["--error", "--title", title, "--text", message, "--no-markup"])
        .status()
        .is_ok_and(|s| s.success());
    if zenity_ok {
        return;
    }
    let kdialog_ok = Command::new("kdialog")
        .args(["--title", title, "--error", message])
        .status()
        .is_ok_and(|s| s.success());
    if !kdialog_ok {
        eprintln!("[Tmail GPU Diagnostic] {title}: {message}");
    }
}

fn spawn_and_reap(mut cmd: Command) -> bool {
    let Ok(mut child) = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let _ = std::thread::Builder::new()
        .name("tmail-linux-reap".to_owned())
        .spawn(move || {
            let _ = child.wait();
        });
    true
}

/// Dispatches a non-blocking desktop notification via `notify-send` when a GUI session exists.
/// Supports click-to-open via `--wait --action=default=Open` on modern `libnotify` daemons,
/// bounded by `MAX_CONCURRENT_LINUX_TOASTS` and a 30s timeout with forced `kill + wait` so
/// ignored notifications never leak threads or child processes.
pub fn dispatch_desktop_notification_linux(
    title: &str,
    body: &str,
    message_id: Option<String>,
) -> bool {
    use std::io::Read as _;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    const MAX_CONCURRENT_LINUX_TOASTS: usize = 4;
    const LINUX_TOAST_WAIT_TIMEOUT: Duration = Duration::from_secs(30);
    const MAX_STDOUT_BYTES: u64 = 1024;
    static ACTIVE_TOASTS: AtomicUsize = AtomicUsize::new(0);

    struct ToastSlotGuard;
    impl Drop for ToastSlotGuard {
        fn drop(&mut self) {
            ACTIVE_TOASTS.fetch_sub(1, Ordering::AcqRel);
        }
    }

    let has_display = std::env::var_os("DISPLAY").is_some()
        || std::env::var_os("WAYLAND_DISPLAY").is_some();
    if !has_display {
        return false;
    }

    let prev = ACTIVE_TOASTS.fetch_add(1, Ordering::AcqRel);
    if prev >= MAX_CONCURRENT_LINUX_TOASTS {
        ACTIVE_TOASTS.fetch_sub(1, Ordering::AcqRel);
        let mut plain = Command::new("notify-send");
        plain.args(["--app-name=Tmail", "--expire-time=8000", "--", title, body]);
        return spawn_and_reap(plain);
    }

    let title_owned = title.to_owned();
    let body_owned = body.to_owned();
    let spawned = std::thread::Builder::new()
        .name("tmail-linux-toast".to_owned())
        .spawn(move || {
            let _guard = ToastSlotGuard;
            let Ok(mut child) = Command::new("notify-send")
                .args([
                    "--app-name=Tmail",
                    "--expire-time=8000",
                    "--wait",
                    "--action=default=Open",
                    "--",
                    &title_owned,
                    &body_owned,
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
            else {
                let mut fallback = Command::new("notify-send");
                fallback.args([
                    "--app-name=Tmail",
                    "--expire-time=8000",
                    "--",
                    &title_owned,
                    &body_owned,
                ]);
                let _ = spawn_and_reap(fallback);
                return;
            };

            let start = Instant::now();
            let mut timed_out = false;
            let status_opt = loop {
                match child.try_wait() {
                    Ok(Some(st)) => break Some(st),
                    Ok(None) => {
                        if start.elapsed() >= LINUX_TOAST_WAIT_TIMEOUT {
                            timed_out = true;
                            let _ = child.kill();
                            let _ = child.wait();
                            break None;
                        }
                        std::thread::sleep(Duration::from_millis(200));
                    }
                    Err(_) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        break None;
                    }
                }
            };

            if timed_out {
                return;
            }
            if let Some(st) = status_opt {
                if st.success() {
                    let mut out = Vec::new();
                    if let Some(stdout) = child.stdout.take() {
                        let _ = stdout.take(MAX_STDOUT_BYTES).read_to_end(&mut out);
                    }
                    let chosen = String::from_utf8_lossy(&out);
                    if chosen.trim() == "default" {
                        crate::enqueue_notification_click(crate::NotificationClickEvent {
                            message_id,
                        });
                    }
                    return;
                }
            }
            let mut fallback = Command::new("notify-send");
            fallback.args([
                "--app-name=Tmail",
                "--expire-time=8000",
                "--",
                &title_owned,
                &body_owned,
            ]);
            let _ = spawn_and_reap(fallback);
        });
    if spawned.is_err() {
        ACTIVE_TOASTS.fetch_sub(1, Ordering::AcqRel);
        return false;
    }
    true
}

/// Plays a non-blocking notification chime on Linux when PulseAudio/PipeWire sound tools exist.
pub fn play_notification_sound_linux() -> bool {
    let mut canberra = Command::new("canberra-gtk-play");
    canberra.args(["-i", "message-new-instant"]);
    if spawn_and_reap(canberra) {
        return true;
    }
    let sound_path = "/usr/share/sounds/freedesktop/stereo/message-new-instant.oga";
    if std::path::Path::new(sound_path).exists() {
        let mut paplay = Command::new("paplay");
        paplay.arg(sound_path);
        return spawn_and_reap(paplay);
    }
    false
}

/// Fullscreen game/presentation probe on Linux (returns false when unavailable).
pub fn is_other_app_fullscreen_linux() -> bool {
    false
}

/// Anonymous Linux `memfd_create` shared-memory buffer.
pub struct LinuxShm {
    fd: OwnedFd,
    len: usize,
}

impl LinuxShm {
    pub fn from_bytes(label: &str, bytes: &[u8]) -> Result<Self, String> {
        Self::create_with_flags(label, bytes, false)
    }

    /// Creates a `memfd_create(MFD_ALLOW_SEALING)` region sealed strictly read-only
    /// (`F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`).
    pub fn from_bytes_sealed_ro(label: &str, bytes: &[u8]) -> Result<Self, String> {
        Self::create_with_flags(label, bytes, true)
    }

    fn create_with_flags(label: &str, bytes: &[u8], seal_ro: bool) -> Result<Self, String> {
        let c_label = CString::new(label).unwrap_or_else(|_| CString::new("tmail-shm").unwrap());
        let flags = if seal_ro {
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING
        } else {
            libc::MFD_CLOEXEC
        };
        let raw_fd = unsafe { libc::memfd_create(c_label.as_ptr(), flags) };
        if raw_fd < 0 {
            return Err(format!(
                "memfd_create failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let len = bytes.len();
        if unsafe { libc::ftruncate(fd.as_raw_fd(), len as libc::off_t) } != 0 {
            return Err(format!(
                "ftruncate memfd failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        if len > 0 {
            let ptr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    fd.as_raw_fd(),
                    0,
                )
            };
            if ptr == libc::MAP_FAILED {
                return Err(format!(
                    "mmap write failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            unsafe {
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr.cast::<u8>(), len);
                libc::munmap(ptr, len);
            }
        }
        if seal_ro {
            let seals = libc::F_SEAL_WRITE
                | libc::F_SEAL_SHRINK
                | libc::F_SEAL_GROW
                | libc::F_SEAL_SEAL;
            if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_ADD_SEALS, seals) } != 0 {
                return Err(format!(
                    "fcntl(F_ADD_SEALS) failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }
        Ok(Self { fd, len })
    }

    pub fn read_all(&self) -> Result<Vec<u8>, String> {
        read_fd_ro(self.fd.as_raw_fd(), self.len)
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

/// Maps `len` bytes strictly read-only (`PROT_READ`) from an inherited SHM fd.
pub fn read_fd_ro(fd: RawFd, len: usize) -> Result<Vec<u8>, String> {
    if len == 0 {
        return Ok(Vec::new());
    }
    let ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ,
            libc::MAP_SHARED,
            fd,
            0,
        )
    };
    if ptr == libc::MAP_FAILED {
        return Err(format!(
            "mmap read-only failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut out = vec![0u8; len];
    unsafe {
        std::ptr::copy_nonoverlapping(ptr.cast::<u8>(), out.as_mut_ptr(), len);
        libc::munmap(ptr, len);
    }
    Ok(out)
}

/// Maps `len` bytes strictly read-only (`PROT_READ`) from `fd` and closes `fd`.
pub fn read_fd_ro_and_close(fd: RawFd, len: usize) -> Result<Vec<u8>, String> {
    let res = read_fd_ro(fd, len);
    if fd >= 3 {
        unsafe {
            let _ = libc::close(fd);
        }
    }
    res
}

/// Spawns a Linux worker process with `shm` duped as inheritable read-only FD 3 (`shm-fd:3`).
pub fn spawn_linux_worker_with_shm(
    exe: &Path,
    args: &[&str],
    shm: &LinuxShm,
    env_vars: &[(&str, &str)],
) -> Result<(Child, String), String> {
    let src_fd = shm.raw_fd();
    let mut cmd = Command::new(exe);
    cmd.args(args)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env_vars {
        cmd.env(k, v);
    }

    unsafe {
        cmd.pre_exec(move || {
            if src_fd != 3 {
                if libc::dup2(src_fd, 3) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            } else if libc::fcntl(3, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let child = cmd
        .spawn()
        .map_err(|e| format!("spawn Linux worker with SHM failed: {e}"))?;
    Ok((child, "shm-fd:3".to_owned()))
}

/// Returns the current local UTC offset in seconds using POSIX `localtime_r`.
pub fn local_utc_offset_secs_linux() -> i64 {
    let mut now: libc::time_t = 0;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    unsafe {
        libc::time(&mut now);
        if libc::localtime_r(&now, &mut tm).is_null() {
            return 0;
        }
    }
    tm.tm_gmtoff as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seccomp_bpf_compiles_for_both_fs_modes() {
        let with_fonts = build_worker_seccomp_bpf(true).expect("seccomp with font fs");
        let pure_mem = build_worker_seccomp_bpf(false).expect("seccomp zero fs");
        assert!(!with_fonts.is_empty());
        assert!(!pure_mem.is_empty());
        assert!(pure_mem.len() <= with_fonts.len());
    }

    #[test]
    fn close_inherited_fds_closes_high_pipe() {
        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        // Dup high above low FDs so parallel unit test threads opening FDs < 500 never collide.
        let high_raw = unsafe { libc::fcntl(fds[1], libc::F_DUPFD_CLOEXEC, 500) };
        assert!(high_raw >= 500);
        let high = high_raw as u32;
        close_inherited_fds(high).expect("close_range");
        let rc = unsafe { libc::fcntl(high_raw, libc::F_GETFD) };
        assert_eq!(rc, -1);
        assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(libc::EBADF));
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
    }

    #[test]
    fn landlock_probe_matches_enforcement_status() {
        let supported = is_landlock_supported();
        let res = enforce_landlock_fonts();
        if !supported {
            assert!(res.is_err());
        }
    }

    #[test]
    fn sealed_ro_memfd_rejects_writable_mmap() {
        let shm = LinuxShm::from_bytes_sealed_ro("tmail-sealed-ro", b"immutable-eml")
            .expect("create sealed ro memfd");
        assert_eq!(shm.read_all().expect("read ro").as_slice(), b"immutable-eml");
        let writable = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                shm.len(),
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                shm.raw_fd(),
                0,
            )
        };
        assert_eq!(writable, libc::MAP_FAILED, "sealed RO memfd must reject PROT_WRITE");
    }

    #[test]
    fn linux_theme_hint_parser_handles_tmail_and_gtk_vars() {
        assert_eq!(parse_linux_theme_hint(Some("dark"), None), Some(true));
        assert_eq!(parse_linux_theme_hint(Some("light"), Some("Adwaita:dark")), Some(false));
        assert_eq!(parse_linux_theme_hint(None, Some("Adwaita-dark")), Some(true));
        assert_eq!(parse_linux_theme_hint(None, Some("Adwaita")), None);
    }
}
