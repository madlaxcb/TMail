//! Windows AppContainer launcher, Job Object UI limits, CurrentUserOnly Named
//! Pipe verification, anonymous SHM (`CreateFileMappingW`), heap trimming, and
//! native `MessageBoxW` GPU diagnostic UI.

use crate::{SandboxAuditReport, SandboxCheckItem};
use mail_core::SandboxStatus;
use std::ffi::{c_void, OsStr};
use std::fs::File;
use std::io::Write as _;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{FromRawHandle, RawHandle};
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use windows_sys::core::{BOOL, PCSTR};
use windows_sys::Win32::Foundation::{
    CloseHandle, DuplicateHandle, FreeLibrary, GetLastError, LocalFree, SetHandleInformation,
    HANDLE, HANDLE_FLAG_INHERIT, HLOCAL, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN,
};
use windows_sys::Win32::Security::Isolation::DeriveAppContainerSidFromAppContainerName;
use windows_sys::Win32::Security::{
    EqualSid, FreeSid, GetTokenInformation, TokenIsAppContainer, TokenUser, PSECURITY_DESCRIPTOR,
    PSID, SECURITY_ATTRIBUTES, SECURITY_CAPABILITIES, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, GetProcessHeap, HeapSetInformation, MapViewOfFile, UnmapViewOfFile,
    FILE_MAP_READ, FILE_MAP_WRITE, HeapOptimizeResources, PAGE_READWRITE, SECTION_MAP_READ,
};
use windows_sys::Win32::System::Pipes::{
    CreateNamedPipeW, CreatePipe, GetNamedPipeClientProcessId, GetNamedPipeServerProcessId,
    PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
    KEY_READ, REG_DWORD,
};
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetCurrentProcess, GetCurrentProcessId,
    GetExitCodeProcess, InitializeProcThreadAttributeList, OpenProcess, OpenProcessToken,
    ResumeThread, TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
    CREATE_SUSPENDED, EXTENDED_STARTUPINFO_PRESENT, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicUIRestrictions,
    JobObjectExtendedLimitInformation, SetInformationJobObject, JOBOBJECT_BASIC_UI_RESTRICTIONS,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
    JOB_OBJECT_UILIMIT_DESKTOP, JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_READCLIPBOARD,
    JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};

const SDDL_REVISION_1: u32 = 1;
const PROC_THREAD_ATTRIBUTE_HANDLE_LIST_ATTR: usize = 0x0002_0002;
const PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES_ATTR: usize = 0x0002_0009;
const FILE_FLAG_FIRST_PIPE_INSTANCE_FLAG: u32 = 0x0008_0000;

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

/// Checks whether the current process token is running inside an AppContainer.
pub fn verify_current_appcontainer() -> Result<bool, String> {
    verify_process_appcontainer(unsafe { GetCurrentProcess() })
}

/// Checks `TokenIsAppContainer` on `process_handle` before resuming suspended workers.
pub fn verify_process_appcontainer(process_handle: HANDLE) -> Result<bool, String> {
    let mut token: HANDLE = null_mut();
    let ok = unsafe { OpenProcessToken(process_handle, TOKEN_QUERY, &mut token) };
    if ok == 0 {
        return Err(format!("OpenProcessToken failed: {}", unsafe { GetLastError() }));
    }
    let mut is_ac: u32 = 0;
    let mut returned: u32 = 0;
    let res = unsafe {
        GetTokenInformation(
            token,
            TokenIsAppContainer,
            (&mut is_ac as *mut u32).cast(),
            size_of::<u32>() as u32,
            &mut returned,
        )
    };
    let err = unsafe { GetLastError() };
    unsafe { CloseHandle(token) };
    if res == 0 {
        return Err(format!("GetTokenInformation(TokenIsAppContainer) failed: {err}"));
    }
    Ok(is_ac != 0)
}

/// Child process running inside a zero-capability AppContainer with anonymous stdio pipes.
pub struct SandboxedStdioProcess {
    process: HANDLE,
    job: HANDLE,
    pub stdin: Option<File>,
    pub stdout: File,
    pub stderr: File,
}

impl SandboxedStdioProcess {
    /// Waits up to `timeout` for the child to exit cleanly, terminating it on timeout.
    pub fn wait_timeout(&mut self, timeout: Duration) -> Result<u32, String> {
        let ms = timeout.as_millis().min(u32::MAX as u128 - 1) as u32;
        let wait_res = unsafe { WaitForSingleObject(self.process, ms) };
        if wait_res != WAIT_OBJECT_0 {
            self.kill();
            return Err("AppContainer worker timed out".to_owned());
        }
        let mut exit_code: u32 = 1;
        if unsafe { GetExitCodeProcess(self.process, &mut exit_code) } == 0 {
            return Err(format!("GetExitCodeProcess failed: {}", unsafe { GetLastError() }));
        }
        Ok(exit_code)
    }

    /// Terminates the worker process immediately.
    pub fn kill(&mut self) {
        if !self.process.is_null() {
            unsafe { TerminateProcess(self.process, 1) };
        }
    }
}

impl Drop for SandboxedStdioProcess {
    fn drop(&mut self) {
        let _ = self.stdin.take();
        if !self.process.is_null() {
            unsafe {
                TerminateProcess(self.process, 1);
                CloseHandle(self.process);
            }
            self.process = null_mut();
        }
        if !self.job.is_null() {
            unsafe { CloseHandle(self.job) };
            self.job = null_mut();
        }
    }
}

/// Launches `exe_path` in a zero-capability AppContainer with anonymous stdin/stdout/stderr
/// pipes passed via `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, Job limits, and `TokenIsAppContainer` check.
pub fn spawn_appcontainer_stdio_worker(
    app_container_name: &str,
    exe_path: &str,
    args: &str,
    mem_limit_bytes: usize,
) -> Result<SandboxedStdioProcess, String> {
    spawn_appcontainer_stdio_inner(app_container_name, exe_path, args, None, mem_limit_bytes)
}

/// Launches an AppContainer stdio worker inheriting a read-only duplicated section handle (`shm-handle:<val>`).
pub fn spawn_appcontainer_stdio_worker_with_shm(
    app_container_name: &str,
    exe_path: &str,
    args: &str,
    shm: &WindowsShm,
    mem_limit_bytes: usize,
) -> Result<(SandboxedStdioProcess, String), String> {
    let ro_handle = shm.duplicate_ro_inheritable()?;
    let token = format!("shm-handle:{}", ro_handle as usize);
    let proc = spawn_appcontainer_stdio_inner(
        app_container_name,
        exe_path,
        args,
        Some(ro_handle),
        mem_limit_bytes,
    );
    unsafe { CloseHandle(ro_handle) };
    proc.map(|p| (p, token))
}

fn spawn_appcontainer_stdio_inner(
    app_container_name: &str,
    exe_path: &str,
    args: &str,
    extra_ro_handle: Option<HANDLE>,
    mem_limit_bytes: usize,
) -> Result<SandboxedStdioProcess, String> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 1,
    };
    let make_pipe = || -> Result<(HANDLE, HANDLE), String> {
        let mut r: HANDLE = null_mut();
        let mut w: HANDLE = null_mut();
        if unsafe { CreatePipe(&mut r, &mut w, &sa, 0) } == 0 {
            return Err(format!("CreatePipe failed: {}", unsafe { GetLastError() }));
        }
        Ok((r, w))
    };

    let (stdin_r, stdin_w) = make_pipe()?;
    let (stdout_r, stdout_w) = make_pipe()?;
    let (stderr_r, stderr_w) = make_pipe()?;

    // Ensure parent pipe ends are NOT inherited by the AppContainer worker.
    for h in [stdin_w, stdout_r, stderr_r] {
        unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0) };
    }

    let mut inherited = vec![stdin_r, stdout_w, stderr_w];
    if let Some(h) = extra_ro_handle {
        inherited.push(h);
    }
    let res = launch_appcontainer_internal(
        app_container_name,
        exe_path,
        args,
        &mut inherited,
        Some((stdin_r, stdout_w, stderr_w)),
        mem_limit_bytes,
    );

    // Parent closes the child ends unconditionally after CreateProcessW.
    unsafe {
        CloseHandle(stdin_r);
        CloseHandle(stdout_w);
        CloseHandle(stderr_w);
    }

    match res {
        Ok((process, job)) => Ok(SandboxedStdioProcess {
            process,
            job,
            stdin: Some(unsafe { File::from_raw_handle(stdin_w as RawHandle) }),
            stdout: unsafe { File::from_raw_handle(stdout_r as RawHandle) },
            stderr: unsafe { File::from_raw_handle(stderr_r as RawHandle) },
        }),
        Err(err) => {
            unsafe {
                CloseHandle(stdin_w);
                CloseHandle(stdout_r);
                CloseHandle(stderr_r);
            }
            Err(err)
        }
    }
}

/// Launches `exe_path` in a zero-capability AppContainer suspended, binds a strict
/// UI-restricted Job Object, verifies `TokenIsAppContainer`, and only then resumes it.
pub fn launch_appcontainer_worker(
    app_container_name: &str,
    exe_path: &str,
    args: &str,
    inherited_handles: &mut [HANDLE],
    mem_limit_bytes: usize,
) -> Result<(HANDLE, HANDLE), String> {
    launch_appcontainer_internal(
        app_container_name,
        exe_path,
        args,
        inherited_handles,
        None,
        mem_limit_bytes,
    )
}

/// Ensures the zero-capability AppContainer profile exists via `System32\userenv.dll`
/// (`CreateAppContainerProfile`), falling back to `DeriveAppContainerSidFromAppContainerName`
/// when `HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)` (`0x8007_00B7`) is returned.
fn ensure_appcontainer_sid(app_container_name: &str) -> Result<PSID, String> {
    type FnCreateAppContainerProfile = unsafe extern "system" fn(
        *const u16,
        *const u16,
        *const u16,
        *const c_void,
        u32,
        *mut PSID,
    ) -> i32;
    const HR_ALREADY_EXISTS: i32 = 0x8007_00B7_u32 as i32;

    let ac_name_w = to_wide_null(app_container_name);
    let display_w = to_wide_null("Tmail Sandboxed Content Worker");
    let desc_w = to_wide_null("Zero-capability isolated HTML/MIME renderer for Tmail");

    let userenv_path = system32_dll_path("userenv.dll");
    let module = unsafe { LoadLibraryW(userenv_path.as_ptr()) };
    if !module.is_null() {
        if let Some(proc_addr) =
            unsafe { GetProcAddress(module, b"CreateAppContainerProfile\0".as_ptr()) }
        {
            let create_profile: FnCreateAppContainerProfile =
                unsafe { std::mem::transmute(proc_addr) };
            let mut ac_sid: PSID = null_mut();
            let hr = unsafe {
                create_profile(
                    ac_name_w.as_ptr(),
                    display_w.as_ptr(),
                    desc_w.as_ptr(),
                    null(),
                    0,
                    &mut ac_sid,
                )
            };
            unsafe { FreeLibrary(module) };
            if hr >= 0 && !ac_sid.is_null() {
                return Ok(ac_sid);
            }
            if hr != HR_ALREADY_EXISTS {
                return Err(format!("CreateAppContainerProfile failed: 0x{hr:08x}"));
            }
        } else {
            unsafe { FreeLibrary(module) };
        }
    }

    let mut ac_sid: PSID = null_mut();
    let hr = unsafe { DeriveAppContainerSidFromAppContainerName(ac_name_w.as_ptr(), &mut ac_sid) };
    if hr < 0 || ac_sid.is_null() {
        return Err(format!("DeriveAppContainerSid failed: 0x{hr:08x}"));
    }
    Ok(ac_sid)
}

/// Grants minimal non-inheritable `FILE_GENERIC_READ | FILE_GENERIC_EXECUTE` ACL on
/// `exe_path` and its direct parent directory for `ac_sid` only (zero write rights,
/// zero recursion, zero external `icacls.exe` spawn).
fn ensure_appcontainer_worker_rx_acl(exe_path: &str, ac_sid: PSID) {
    #[repr(C)]
    struct TrusteeW {
        multiple_trustee: *mut c_void,
        multiple_trustee_op: i32,
        trustee_form: i32,
        trustee_type: i32,
        ptstr_name: *mut u16,
    }
    #[repr(C)]
    struct ExplicitAccessW {
        grf_access_permissions: u32,
        grf_access_mode: i32,
        grf_inheritance: u32,
        trustee: TrusteeW,
    }
    type FnGetNamedSecurityInfoW = unsafe extern "system" fn(
        *const u16,
        i32,
        u32,
        *mut PSID,
        *mut PSID,
        *mut *mut c_void,
        *mut *mut c_void,
        *mut PSECURITY_DESCRIPTOR,
    ) -> u32;
    type FnSetEntriesInAclW = unsafe extern "system" fn(
        u32,
        *const ExplicitAccessW,
        *const c_void,
        *mut *mut c_void,
    ) -> u32;
    type FnSetNamedSecurityInfoW = unsafe extern "system" fn(
        *mut u16,
        i32,
        u32,
        PSID,
        PSID,
        *const c_void,
        *const c_void,
    ) -> u32;

    const SE_FILE_OBJECT: i32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const GRANT_ACCESS: i32 = 1;
    const NO_INHERITANCE: u32 = 0;
    const TRUSTEE_IS_SID: i32 = 0;
    const TRUSTEE_IS_WELL_KNOWN_GROUP: i32 = 5;
    const FILE_GENERIC_EXECUTE: u32 = 0x0012_00A0;

    let advapi_path = system32_dll_path("advapi32.dll");
    let module = unsafe { LoadLibraryW(advapi_path.as_ptr()) };
    if module.is_null() {
        return;
    }
    let Some(get_sym) = (unsafe { GetProcAddress(module, b"GetNamedSecurityInfoW\0".as_ptr()) }) else {
        unsafe { FreeLibrary(module) };
        return;
    };
    let Some(set_entries_sym) = (unsafe { GetProcAddress(module, b"SetEntriesInAclW\0".as_ptr()) }) else {
        unsafe { FreeLibrary(module) };
        return;
    };
    let Some(set_sym) = (unsafe { GetProcAddress(module, b"SetNamedSecurityInfoW\0".as_ptr()) }) else {
        unsafe { FreeLibrary(module) };
        return;
    };
    let get_info: FnGetNamedSecurityInfoW = unsafe { std::mem::transmute(get_sym) };
    let set_entries: FnSetEntriesInAclW = unsafe { std::mem::transmute(set_entries_sym) };
    let set_info: FnSetNamedSecurityInfoW = unsafe { std::mem::transmute(set_sym) };

    let mut targets = vec![exe_path.to_owned()];
    if let Some(parent) = std::path::Path::new(exe_path).parent() {
        if let Some(p_str) = parent.to_str() {
            targets.push(p_str.to_owned());
        }
    }

    for target in targets {
        let mut target_w = to_wide_null(&target);
        let mut old_dacl: *mut c_void = null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        let rc = unsafe {
            get_info(
                target_w.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                &mut old_dacl,
                null_mut(),
                &mut sd,
            )
        };
        if rc != 0 {
            continue;
        }
        let ea = ExplicitAccessW {
            grf_access_permissions: FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
            grf_access_mode: GRANT_ACCESS,
            grf_inheritance: NO_INHERITANCE,
            trustee: TrusteeW {
                multiple_trustee: null_mut(),
                multiple_trustee_op: 0,
                trustee_form: TRUSTEE_IS_SID,
                trustee_type: TRUSTEE_IS_WELL_KNOWN_GROUP,
                ptstr_name: ac_sid.cast::<u16>(),
            },
        };
        let mut new_dacl: *mut c_void = null_mut();
        let acl_rc = unsafe { set_entries(1, &ea, old_dacl, &mut new_dacl) };
        if acl_rc == 0 && !new_dacl.is_null() {
            let _ = unsafe {
                set_info(
                    target_w.as_mut_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    new_dacl,
                    null(),
                )
            };
            unsafe { LocalFree(new_dacl as HLOCAL) };
        }
        if !sd.is_null() {
            unsafe { LocalFree(sd as HLOCAL) };
        }
    }
    unsafe { FreeLibrary(module) };
}

fn launch_appcontainer_internal(
    app_container_name: &str,
    exe_path: &str,
    args: &str,
    inherited_handles: &mut [HANDLE],
    stdio_handles: Option<(HANDLE, HANDLE, HANDLE)>,
    mem_limit_bytes: usize,
) -> Result<(HANDLE, HANDLE), String> {
    let ac_sid = ensure_appcontainer_sid(app_container_name)?;
    ensure_appcontainer_worker_rx_acl(exe_path, ac_sid);

    let sec_caps = SECURITY_CAPABILITIES {
        AppContainerSid: ac_sid,
        Capabilities: null_mut(),
        CapabilityCount: 0,
        Reserved: 0,
    };

    let mut attr_size: usize = 0;
    unsafe { InitializeProcThreadAttributeList(null_mut(), 2, 0, &mut attr_size) };
    let mut attr_buf = vec![0u8; attr_size.max(64)];
    let attr_list: LPPROC_THREAD_ATTRIBUTE_LIST = attr_buf.as_mut_ptr().cast();
    if unsafe { InitializeProcThreadAttributeList(attr_list, 2, 0, &mut attr_size) } == 0 {
        unsafe { FreeSid(ac_sid) };
        return Err(format!("InitializeProcThreadAttributeList failed: {}", unsafe { GetLastError() }));
    }

    let mut ok = unsafe {
        UpdateProcThreadAttribute(
            attr_list,
            0,
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES_ATTR,
            (&sec_caps as *const SECURITY_CAPABILITIES).cast(),
            size_of::<SECURITY_CAPABILITIES>(),
            null_mut(),
            null_mut(),
        )
    };
    if ok != 0 && !inherited_handles.is_empty() {
        ok = unsafe {
            UpdateProcThreadAttribute(
                attr_list,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST_ATTR,
                inherited_handles.as_mut_ptr().cast(),
                inherited_handles.len() * size_of::<HANDLE>(),
                null_mut(),
                null_mut(),
            )
        };
    }
    if ok == 0 {
        let err = unsafe { GetLastError() };
        unsafe {
            DeleteProcThreadAttributeList(attr_list);
            FreeSid(ac_sid);
        }
        return Err(format!("UpdateProcThreadAttribute failed: {err}"));
    }

    // Build minimal sorted environment block: LOCALAPPDATA and SystemRoot only.
    let mut env_pairs = Vec::new();
    for key in ["LOCALAPPDATA", "SystemRoot"] {
        if let Ok(val) = std::env::var(key) {
            env_pairs.push(format!("{key}={val}"));
        }
    }
    env_pairs.sort_by_key(|kv| kv.to_ascii_uppercase());
    let mut env_block: Vec<u16> = Vec::new();
    for kv in &env_pairs {
        env_block.extend(OsStr::new(kv).encode_wide());
        env_block.push(0);
    }
    env_block.push(0);

    let exe_w = to_wide_null(exe_path);
    let mut cmd_w = to_wide_null(&format!("\"{exe_path}\" {args}"));
    let mut si: STARTUPINFOEXW = unsafe { zeroed() };
    si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    if let Some((std_in, std_out, std_err)) = stdio_handles {
        si.StartupInfo.dwFlags |= STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput = std_in;
        si.StartupInfo.hStdOutput = std_out;
        si.StartupInfo.hStdError = std_err;
    }
    si.lpAttributeList = attr_list;
    let mut pi: PROCESS_INFORMATION = unsafe { zeroed() };

    let create_flags =
        CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT | 0x0000_0400 | 0x0800_0000; // CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW
    let created = unsafe {
        CreateProcessW(
            exe_w.as_ptr(),
            cmd_w.as_mut_ptr(),
            null(),
            null(),
            if inherited_handles.is_empty() { 0 } else { 1 },
            create_flags,
            env_block.as_ptr().cast(),
            null(),
            &si.StartupInfo,
            &mut pi,
        )
    };

    unsafe {
        DeleteProcThreadAttributeList(attr_list);
        FreeSid(ac_sid);
    }
    if created == 0 {
        return Err(format!("CreateProcessW suspended failed: {}", unsafe { GetLastError() }));
    }

    let abort_child = |msg: String| -> Result<(HANDLE, HANDLE), String> {
        unsafe {
            TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        Err(msg)
    };

    let job = unsafe { CreateJobObjectW(null(), null()) };
    if job.is_null() {
        return abort_child("CreateJobObjectW failed".to_owned());
    }
    let mut ext: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
    ext.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_PROCESS_MEMORY
        | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    ext.BasicLimitInformation.ActiveProcessLimit = 1;
    ext.ProcessMemoryLimit = mem_limit_bytes;
    if unsafe {
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&ext as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    } == 0
    {
        unsafe { CloseHandle(job) };
        return abort_child("SetInformationJobObject(ExtendedLimit) failed".to_owned());
    }

    let mut ui: JOBOBJECT_BASIC_UI_RESTRICTIONS = unsafe { zeroed() };
    ui.UIRestrictionsClass = JOB_OBJECT_UILIMIT_READCLIPBOARD
        | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
        | JOB_OBJECT_UILIMIT_DESKTOP
        | JOB_OBJECT_UILIMIT_GLOBALATOMS
        | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS;
    if unsafe {
        SetInformationJobObject(
            job,
            JobObjectBasicUIRestrictions,
            (&ui as *const JOBOBJECT_BASIC_UI_RESTRICTIONS).cast(),
            size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
        )
    } == 0
    {
        unsafe { CloseHandle(job) };
        return abort_child("SetInformationJobObject(BasicUIRestrictions) failed".to_owned());
    }

    if unsafe { AssignProcessToJobObject(job, pi.hProcess) } == 0 {
        unsafe { CloseHandle(job) };
        return abort_child("AssignProcessToJobObject failed".to_owned());
    }

    match verify_process_appcontainer(pi.hProcess) {
        Ok(true) => {}
        Ok(false) => {
            unsafe { CloseHandle(job) };
            return abort_child("TokenIsAppContainer verification returned false".to_owned());
        }
        Err(e) => {
            unsafe { CloseHandle(job) };
            return abort_child(e);
        }
    }

    if unsafe { ResumeThread(pi.hThread) } == u32::MAX {
        unsafe { CloseHandle(job) };
        return abort_child("ResumeThread failed".to_owned());
    }
    unsafe { CloseHandle(pi.hThread) };
    Ok((pi.hProcess, job))
}

/// Creates a Named Pipe locked down with `D:(A;;GA;;;OW)` (CurrentUser/Owner only)
/// and `FILE_FLAG_FIRST_PIPE_INSTANCE`.
pub fn create_current_user_named_pipe(pipe_name: &str) -> Result<HANDLE, String> {
    let sddl = to_wide_null("D:(A;;GA;;;OW)");
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    } == 0
    {
        return Err(format!("ConvertStringSecurityDescriptor failed: {}", unsafe {
            GetLastError()
        }));
    }

    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let name_w = to_wide_null(pipe_name);
    let handle = unsafe {
        CreateNamedPipeW(
            name_w.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE_FLAG,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1,
            64 * 1024,
            64 * 1024,
            0,
            &sa,
        )
    };
    let err = unsafe { GetLastError() };
    unsafe { LocalFree(sd as HLOCAL) };
    if handle == INVALID_HANDLE_VALUE {
        Err(format!("CreateNamedPipeW failed: {err}"))
    } else {
        Ok(handle)
    }
}

/// Verifies the connected peer of `pipe_handle` shares the current user SID and Session ID.
pub fn verify_pipe_peer_sid_and_session(
    pipe_handle: HANDLE,
    peer_is_client: bool,
) -> Result<(), String> {
    let mut peer_pid: u32 = 0;
    let ok: BOOL = if peer_is_client {
        unsafe { GetNamedPipeClientProcessId(pipe_handle, &mut peer_pid) }
    } else {
        unsafe { GetNamedPipeServerProcessId(pipe_handle, &mut peer_pid) }
    };
    if ok == 0 {
        return Err(format!("GetNamedPipe*ProcessId failed: {}", unsafe { GetLastError() }));
    }

    let mut my_sess: u32 = 0;
    let mut peer_sess: u32 = 0;
    if unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut my_sess) } == 0
        || unsafe { ProcessIdToSessionId(peer_pid, &mut peer_sess) } == 0
    {
        return Err("ProcessIdToSessionId failed".to_owned());
    }
    if my_sess != peer_sess {
        return Err(format!("pipe peer session mismatch ({peer_sess} != {my_sess})"));
    }

    let peer_proc = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, peer_pid) };
    if peer_proc.is_null() {
        return Err("OpenProcess on pipe peer failed".to_owned());
    }
    let sid_match = compare_process_user_sids(unsafe { GetCurrentProcess() }, peer_proc);
    unsafe { CloseHandle(peer_proc) };
    sid_match
}

fn read_process_user_sid(proc_handle: HANDLE) -> Result<Vec<u8>, String> {
    let mut token: HANDLE = null_mut();
    if unsafe { OpenProcessToken(proc_handle, TOKEN_QUERY, &mut token) } == 0 {
        return Err("OpenProcessToken failed".to_owned());
    }
    let mut needed: u32 = 0;
    unsafe { GetTokenInformation(token, TokenUser, null_mut(), 0, &mut needed) };
    let mut buf = vec![0u8; needed.max(64) as usize];
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
            &mut needed,
        )
    };
    unsafe { CloseHandle(token) };
    if ok == 0 {
        return Err("GetTokenInformation(TokenUser) failed".to_owned());
    }
    Ok(buf)
}

fn compare_process_user_sids(proc_a: HANDLE, proc_b: HANDLE) -> Result<(), String> {
    let buf_a = read_process_user_sid(proc_a)?;
    let buf_b = read_process_user_sid(proc_b)?;
    let user_a = unsafe { &*(buf_a.as_ptr().cast::<TOKEN_USER>()) };
    let user_b = unsafe { &*(buf_b.as_ptr().cast::<TOKEN_USER>()) };
    if unsafe { EqualSid(user_a.User.Sid, user_b.User.Sid) } == 0 {
        Err("pipe peer user SID mismatch".to_owned())
    } else {
        Ok(())
    }
}

/// Calls `HeapSetInformation(..., HeapOptimizeResources)` at idle boundaries.
pub fn reclaim_idle_heap() -> bool {
    let heap = unsafe { GetProcessHeap() };
    if heap.is_null() {
        return false;
    }
    let info: u32 = 1;
    unsafe {
        HeapSetInformation(
            heap,
            HeapOptimizeResources,
            (&info as *const u32).cast(),
            size_of::<u32>(),
        ) != 0
    }
}

/// Opens `safe_url` via `ShellExecuteW` loaded from `System32\shell32.dll` (zero `cmd.exe`
/// parsing / command-injection exposure).
pub(crate) fn shell_execute_open_url(safe_url: &str) -> Result<(), String> {
    type FnShellExecuteW = unsafe extern "system" fn(
        *mut c_void,
        *const u16,
        *const u16,
        *const u16,
        *const u16,
        i32,
    ) -> isize;
    let dll_path = system32_dll_path("shell32.dll");
    let module = unsafe { LoadLibraryW(dll_path.as_ptr()) };
    if module.is_null() {
        return Err(format!("LoadLibraryW(shell32.dll) failed: {}", unsafe {
            GetLastError()
        }));
    }
    let sym = unsafe { GetProcAddress(module, b"ShellExecuteW\0".as_ptr()) };
    let Some(proc_addr) = sym else {
        unsafe { FreeLibrary(module) };
        return Err("ShellExecuteW not found in shell32.dll".to_owned());
    };
    let shell_execute: FnShellExecuteW = unsafe { std::mem::transmute(proc_addr) };
    let op_w = to_wide_null("open");
    let url_w = to_wide_null(safe_url);
    let rc = unsafe { shell_execute(null_mut(), op_w.as_ptr(), url_w.as_ptr(), null(), null(), 1) };
    unsafe { FreeLibrary(module) };
    if rc <= 32 {
        Err(format!("ShellExecuteW failed with code {rc}"))
    } else {
        Ok(())
    }
}

/// Shows a native Windows `MessageBoxW` error dialog if GPU initialization fails.
pub fn show_native_gpu_diagnostic(title: &str, message: &str) {
    let title_w = to_wide_null(title);
    let msg_w = to_wide_null(message);
    unsafe {
        MessageBoxW(null_mut(), msg_w.as_ptr(), title_w.as_ptr(), MB_OK | MB_ICONERROR);
    }
}

/// Windows anonymous `CreateFileMappingW` shared-memory buffer.
pub struct WindowsShm {
    handle: HANDLE,
    len: usize,
}

impl WindowsShm {
    pub fn from_bytes(_label: &str, bytes: &[u8]) -> Result<Self, String> {
        let len = bytes.len().max(1);
        let handle = unsafe {
            CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                null(),
                PAGE_READWRITE,
                (len >> 32) as u32,
                len as u32,
                null(),
            )
        };
        if handle.is_null() {
            return Err(format!("CreateFileMappingW failed: {}", unsafe { GetLastError() }));
        }
        if !bytes.is_empty() {
            let view = unsafe { MapViewOfFile(handle, FILE_MAP_WRITE, 0, 0, bytes.len()) };
            if view.Value.is_null() {
                unsafe { CloseHandle(handle) };
                return Err("MapViewOfFile write failed".to_owned());
            }
            unsafe {
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), view.Value.cast::<u8>(), bytes.len());
                UnmapViewOfFile(view);
            }
        }
        Ok(Self {
            handle,
            len: bytes.len(),
        })
    }

    pub fn read_all(&self) -> Result<Vec<u8>, String> {
        if self.len == 0 {
            return Ok(Vec::new());
        }
        let view = unsafe { MapViewOfFile(self.handle, FILE_MAP_READ, 0, 0, self.len) };
        if view.Value.is_null() {
            return Err("MapViewOfFile read failed".to_owned());
        }
        let mut out = vec![0u8; self.len];
        unsafe {
            std::ptr::copy_nonoverlapping(view.Value.cast::<u8>(), out.as_mut_ptr(), self.len);
            UnmapViewOfFile(view);
        }
        Ok(out)
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Creates an inheritable read-only handle (`SECTION_MAP_READ`) for child processes.
    pub fn duplicate_ro_inheritable(&self) -> Result<HANDLE, String> {
        let mut ro_handle: HANDLE = null_mut();
        let ok = unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                self.handle,
                GetCurrentProcess(),
                &mut ro_handle,
                SECTION_MAP_READ,
                1,
                0,
            )
        };
        if ok == 0 || ro_handle.is_null() {
            return Err(format!("DuplicateHandle(SECTION_MAP_READ) failed: {}", unsafe {
                GetLastError()
            }));
        }
        Ok(ro_handle)
    }
}

/// Maps `len` bytes read-only from an inherited Windows section handle and closes it.
pub fn read_handle_ro_and_close(handle_val: usize, len: usize) -> Result<Vec<u8>, String> {
    let handle = handle_val as HANDLE;
    if handle.is_null() {
        return Err("null Windows SHM handle".to_owned());
    }
    if len == 0 {
        unsafe { CloseHandle(handle) };
        return Ok(Vec::new());
    }
    let view = unsafe { MapViewOfFile(handle, FILE_MAP_READ, 0, 0, len) };
    if view.Value.is_null() {
        let err = unsafe { GetLastError() };
        unsafe { CloseHandle(handle) };
        return Err(format!("MapViewOfFile(FILE_MAP_READ) failed: {err}"));
    }
    let mut out = vec![0u8; len];
    unsafe {
        std::ptr::copy_nonoverlapping(view.Value.cast::<u8>(), out.as_mut_ptr(), len);
        UnmapViewOfFile(view);
        CloseHandle(handle);
    }
    Ok(out)
}

/// Protects secret bytes with Windows DPAPI (`CRYPTPROTECT_UI_FORBIDDEN`).
pub fn dpapi_protect(plain: &[u8]) -> Result<Vec<u8>, String> {
    let mut in_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(plain.len()).map_err(|_| "DPAPI input too large".to_owned())?,
        pbData: plain.as_ptr().cast_mut(),
    };
    let mut out_blob: CRYPT_INTEGER_BLOB = unsafe { zeroed() };
    let ok = unsafe {
        CryptProtectData(
            &mut in_blob,
            null(),
            null(),
            null(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pbData.is_null() {
        return Err(format!("CryptProtectData failed: {}", unsafe { GetLastError() }));
    }
    let out = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) }.to_vec();
    unsafe { LocalFree(out_blob.pbData as HLOCAL) };
    Ok(out)
}

/// Unprotects DPAPI-encrypted bytes (`CRYPTPROTECT_UI_FORBIDDEN`).
pub fn dpapi_unprotect(cipher: &[u8]) -> Result<Vec<u8>, String> {
    let mut in_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(cipher.len()).map_err(|_| "DPAPI blob too large".to_owned())?,
        pbData: cipher.as_ptr().cast_mut(),
    };
    let mut out_blob: CRYPT_INTEGER_BLOB = unsafe { zeroed() };
    let ok = unsafe {
        CryptUnprotectData(
            &mut in_blob,
            null_mut(),
            null(),
            null(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pbData.is_null() {
        return Err(format!("CryptUnprotectData failed: {}", unsafe { GetLastError() }));
    }
    let out = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) }.to_vec();
    unsafe {
        std::ptr::write_bytes(out_blob.pbData, 0, out_blob.cbData as usize);
        LocalFree(out_blob.pbData as HLOCAL);
    }
    Ok(out)
}

impl Drop for WindowsShm {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe { CloseHandle(self.handle) };
        }
    }
}

/// Error raised when `amsi.dll` is missing, unregistered, or returns non-`S_OK` `HRESULT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AmsiNativeError {
    pub hresult: Option<i32>,
    pub reason: String,
}

type HamsiContext = *mut c_void;
type HamsiSession = *mut c_void;
type FnAmsiInitialize = unsafe extern "system" fn(*const u16, *mut HamsiContext) -> i32;
type FnAmsiUninitialize = unsafe extern "system" fn(HamsiContext);
type FnAmsiOpenSession = unsafe extern "system" fn(HamsiContext, *mut HamsiSession) -> i32;
type FnAmsiCloseSession = unsafe extern "system" fn(HamsiContext, HamsiSession);
type FnAmsiScanBuffer = unsafe extern "system" fn(
    HamsiContext,
    *const c_void,
    u32,
    *const u16,
    HamsiSession,
    *mut u32,
) -> i32;

/// Scans an in-memory text buffer via `amsi.dll`.
/// Any non-zero HRESULT (e.g. `0x80070015` when AV/AMSI provider is disabled) returns `Err`.
pub fn amsi_scan_buffer(
    app_name: &str,
    content_name: &str,
    data: &[u8],
) -> Result<u32, AmsiNativeError> {
    let dll_w = system32_dll_path("amsi.dll");
    let module = unsafe { LoadLibraryW(dll_w.as_ptr()) };
    if module.is_null() {
        return Err(AmsiNativeError {
            hresult: None,
            reason: format!("LoadLibraryW(amsi.dll) failed: {}", unsafe { GetLastError() }),
        });
    }

    let load_sym = |name: &'static [u8]| -> Result<*const c_void, AmsiNativeError> {
        let proc = unsafe { GetProcAddress(module, name.as_ptr() as PCSTR) };
        match proc {
            Some(p) => Ok(p as *const c_void),
            None => Err(AmsiNativeError {
                hresult: None,
                reason: "missing expected amsi.dll export".to_owned(),
            }),
        }
    };

    let res = (|| -> Result<u32, AmsiNativeError> {
        let init: FnAmsiInitialize = unsafe { std::mem::transmute(load_sym(b"AmsiInitialize\0")?) };
        let uninit: FnAmsiUninitialize =
            unsafe { std::mem::transmute(load_sym(b"AmsiUninitialize\0")?) };
        let open_sess: FnAmsiOpenSession =
            unsafe { std::mem::transmute(load_sym(b"AmsiOpenSession\0")?) };
        let close_sess: FnAmsiCloseSession =
            unsafe { std::mem::transmute(load_sym(b"AmsiCloseSession\0")?) };
        let scan_buf: FnAmsiScanBuffer =
            unsafe { std::mem::transmute(load_sym(b"AmsiScanBuffer\0")?) };

        let app_w = to_wide_null(app_name);
        let name_w = to_wide_null(content_name);
        let mut ctx: HamsiContext = null_mut();
        let hr = unsafe { init(app_w.as_ptr(), &mut ctx) };
        if hr < 0 || ctx.is_null() {
            return Err(AmsiNativeError {
                hresult: Some(hr),
                reason: format!("AmsiInitialize failed: HRESULT 0x{:08x}", hr as u32),
            });
        }

        let mut sess: HamsiSession = null_mut();
        let hr_sess = unsafe { open_sess(ctx, &mut sess) };
        if hr_sess < 0 || sess.is_null() {
            unsafe { uninit(ctx) };
            return Err(AmsiNativeError {
                hresult: Some(hr_sess),
                reason: format!("AmsiOpenSession failed: HRESULT 0x{:08x}", hr_sess as u32),
            });
        }

        let len_u32 = u32::try_from(data.len()).map_err(|_| AmsiNativeError {
            hresult: None,
            reason: "AMSI buffer exceeds u32 length".to_owned(),
        })?;
        let mut amsi_result: u32 = 0;
        let hr_scan = unsafe {
            scan_buf(
                ctx,
                data.as_ptr().cast(),
                len_u32,
                name_w.as_ptr(),
                sess,
                &mut amsi_result,
            )
        };
        unsafe {
            close_sess(ctx, sess);
            uninit(ctx);
        }
        if hr_scan < 0 {
            return Err(AmsiNativeError {
                hresult: Some(hr_scan),
                reason: format!("AmsiScanBuffer failed: HRESULT 0x{:08x}", hr_scan as u32),
            });
        }
        Ok(amsi_result)
    })();

    unsafe { FreeLibrary(module) };
    res
}

fn read_reg_dword(root: HKEY, subkey: &str, value_name: &str) -> Option<u32> {
    let subkey_w = to_wide_null(subkey);
    let val_w = to_wide_null(value_name);
    let mut hkey: HKEY = null_mut();
    let rc = unsafe { RegOpenKeyExW(root, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey) };
    if rc != 0 || hkey.is_null() {
        return None;
    }
    let mut reg_type: u32 = 0;
    let mut dword_val: u32 = 0;
    let mut size: u32 = size_of::<u32>() as u32;
    let qrc = unsafe {
        RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            null_mut(),
            &mut reg_type,
            (&mut dword_val as *mut u32).cast(),
            &mut size,
        )
    };
    unsafe { RegCloseKey(hkey) };
    if qrc == 0 && reg_type == REG_DWORD {
        Some(dword_val)
    } else {
        None
    }
}

/// Reads Windows `AppsUseLightTheme` (`0` = Dark, `1` = Light) from HKCU without network I/O.
pub fn detect_system_dark_mode_windows() -> Option<bool> {
    read_reg_dword(
        HKEY_CURRENT_USER,
        "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
        "AppsUseLightTheme",
    )
    .map(|v| v == 0)
}

fn read_defender_disable_dword(subkey: &str) -> Option<u32> {
    read_reg_dword(HKEY_LOCAL_MACHINE, subkey, "DisableRealtimeMonitoring")
}

/// Snapshot of Windows Defender vs third-party AV real-time protection posture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsAvEnvironment {
    pub defender_service_running: bool,
    pub defender_passive_mode: bool,
    pub third_party_av_active: bool,
    pub third_party_av_hint: Option<String>,
    pub realtime_protection_hint: bool,
}

#[repr(C)]
#[allow(non_snake_case)]
struct ServiceStatus {
    dwServiceType: u32,
    dwCurrentState: u32,
    dwControlsAccepted: u32,
    dwWin32ExitCode: u32,
    dwServiceSpecificExitCode: u32,
    dwCheckPoint: u32,
    dwWaitHint: u32,
}

type FnOpenSCManagerW = unsafe extern "system" fn(*const u16, *const u16, u32) -> *mut c_void;
type FnOpenServiceW = unsafe extern "system" fn(*mut c_void, *const u16, u32) -> *mut c_void;
type FnQueryServiceStatus = unsafe extern "system" fn(*mut c_void, *mut ServiceStatus) -> BOOL;
type FnCloseServiceHandle = unsafe extern "system" fn(*mut c_void) -> BOOL;

const SC_MANAGER_CONNECT_FLAG: u32 = 0x0001;
const SERVICE_QUERY_STATUS_FLAG: u32 = 0x0004;
const SERVICE_RUNNING_STATE: u32 = 4;

fn is_windows_service_running(service_name: &str) -> Option<bool> {
    let dll_w = to_wide_null("advapi32.dll");
    let module = unsafe { LoadLibraryW(dll_w.as_ptr()) };
    if module.is_null() {
        return None;
    }
    let result = (|| -> Option<bool> {
        let open_scm: FnOpenSCManagerW = unsafe {
            std::mem::transmute(GetProcAddress(module, b"OpenSCManagerW\0".as_ptr() as PCSTR)?)
        };
        let open_svc: FnOpenServiceW = unsafe {
            std::mem::transmute(GetProcAddress(module, b"OpenServiceW\0".as_ptr() as PCSTR)?)
        };
        let query_svc: FnQueryServiceStatus = unsafe {
            std::mem::transmute(GetProcAddress(module, b"QueryServiceStatus\0".as_ptr() as PCSTR)?)
        };
        let close_svc: FnCloseServiceHandle = unsafe {
            std::mem::transmute(GetProcAddress(module, b"CloseServiceHandle\0".as_ptr() as PCSTR)?)
        };

        let scm = unsafe { open_scm(null(), null(), SC_MANAGER_CONNECT_FLAG) };
        if scm.is_null() {
            return None;
        }
        let name_w = to_wide_null(service_name);
        let svc = unsafe { open_svc(scm, name_w.as_ptr(), SERVICE_QUERY_STATUS_FLAG) };
        if svc.is_null() {
            unsafe { close_svc(scm) };
            return Some(false);
        }
        let mut status: ServiceStatus = unsafe { zeroed() };
        let ok = unsafe { query_svc(svc, &mut status) };
        unsafe {
            close_svc(svc);
            close_svc(scm);
        }
        if ok == 0 {
            None
        } else {
            Some(status.dwCurrentState == SERVICE_RUNNING_STATE)
        }
    })();
    unsafe { FreeLibrary(module) };
    result
}

fn reg_key_exists(root: HKEY, subkey: &str) -> bool {
    let key_w = to_wide_null(subkey);
    let mut hkey: HKEY = null_mut();
    let rc = unsafe { RegOpenKeyExW(root, key_w.as_ptr(), 0, KEY_READ, &mut hkey) };
    if rc == 0 && !hkey.is_null() {
        unsafe { RegCloseKey(hkey) };
        true
    } else {
        false
    }
}

/// Probes Defender service state, passive mode, and common third-party real-time AV takeover
/// using read-only Win32 APIs (no subprocesses, no registry writes).
pub fn probe_windows_av_environment() -> WindowsAvEnvironment {
    let defender_disabled = read_defender_disable_dword(
        "SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection",
    ) == Some(1)
        || read_defender_disable_dword(
            "SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection",
        ) == Some(1);
    let defender_passive_mode = read_reg_dword(
        HKEY_LOCAL_MACHINE,
        "SOFTWARE\\Microsoft\\Windows Defender",
        "PassiveMode",
    )
    .is_some_and(|v| v != 0)
        || read_reg_dword(
            HKEY_LOCAL_MACHINE,
            "SOFTWARE\\Policies\\Microsoft\\Windows Defender",
            "PassiveMode",
        )
        .is_some_and(|v| v != 0);
    let defender_service_running =
        is_windows_service_running("WinDefend").unwrap_or(!defender_disabled && !defender_passive_mode);

    let known_third_party: &[(&str, &str)] = &[
        ("HipsDaemon", "Huorong Security"),
        ("HRWSCCtrl", "Huorong Security"),
        ("360Tray", "360 Security"),
        ("ZhuDongFangYu", "360 Security"),
        ("AVP", "Kaspersky"),
        ("ekrn", "ESET"),
        ("MBAMService", "Malwarebytes"),
        ("avast! Antivirus", "Avast"),
        ("AVG Antivirus", "AVG"),
        ("Sophos MCS Client", "Sophos"),
        ("vsserv", "Bitdefender"),
    ];
    let mut third_party_av_hint: Option<String> = None;
    for (svc, label) in known_third_party {
        if is_windows_service_running(svc) == Some(true) {
            third_party_av_hint = Some((*label).to_owned());
            break;
        }
    }
    if third_party_av_hint.is_none()
        && reg_key_exists(
            HKEY_LOCAL_MACHINE,
            "SOFTWARE\\Microsoft\\Security Center\\Provider\\Av",
        )
        && (!defender_service_running || defender_passive_mode)
    {
        third_party_av_hint = Some("Third-Party Windows Security Center AV".to_owned());
    }
    let third_party_av_active = third_party_av_hint.is_some();
    let realtime_protection_hint = (defender_service_running
        && !defender_disabled
        && !defender_passive_mode
        && reg_key_exists(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows Defender"))
        || third_party_av_active;

    WindowsAvEnvironment {
        defender_service_running,
        defender_passive_mode,
        third_party_av_active,
        third_party_av_hint,
        realtime_protection_hint,
    }
}

/// Probes whether Windows Defender or a registered third-party AV real-time protection appears enabled.
/// Never equates OS protection presence to per-file verification.
pub fn probe_windows_realtime_protection() -> bool {
    probe_windows_av_environment().realtime_protection_hint
}

static WIN_TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Creates a current-user-only (`D:(A;;GA;;;OW)`) temp file with `CREATE_NEW` for `MpCmdRun`.
pub fn create_owner_only_temp_file_win(prefix: &str, bytes: &[u8]) -> Result<PathBuf, String> {
    let sddl = to_wide_null("D:(A;;GA;;;OW)");
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    } == 0
    {
        return Err(format!(
            "ConvertStringSecurityDescriptor failed: {}",
            unsafe { GetLastError() }
        ));
    }

    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };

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
    let seq = WIN_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let path = std::env::temp_dir().join(format!("{base}-{pid}-{seq}-{ts}.bin"));
    let path_w = to_wide_null(&path.to_string_lossy());
    let handle = unsafe {
        CreateFileW(
            path_w.as_ptr(),
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            0,
            &sa,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    let err = unsafe { GetLastError() };
    unsafe { LocalFree(sd as HLOCAL) };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(format!("CreateFileW owner-only temp failed: {err}"));
    }
    let mut file = unsafe { File::from_raw_handle(handle as RawHandle) };
    file.write_all(bytes)
        .map_err(|e| format!("write owner-only temp file failed: {e}"))?;
    file.flush()
        .map_err(|e| format!("flush owner-only temp file failed: {e}"))?;
    Ok(path)
}

/// Reads Windows system DNS servers via `GetNetworkParams` (`System32\iphlpapi.dll`),
/// falling back to active registry `NameServer` / `DhcpNameServer` entries if needed.
/// Never returns a hardcoded public DNS address.
pub fn detect_system_dns_servers() -> Vec<std::net::SocketAddr> {
    let mut servers = query_network_params_dns();
    if servers.is_empty() {
        servers = query_registry_tcpip_dns();
    }
    servers
}

#[repr(C)]
struct IpAddressString {
    string: [u8; 16],
}

#[repr(C)]
struct IpAddrString {
    next: *mut IpAddrString,
    ip_address: IpAddressString,
    ip_mask: IpAddressString,
    context: u32,
}

#[repr(C)]
struct FixedInfoPartial {
    host_name: [u8; 132],
    domain_name: [u8; 132],
    current_dns_server: *mut IpAddrString,
    dns_server_list: IpAddrString,
}

fn cstr_bytes_to_str(bytes: &[u8]) -> &str {
    let len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    std::str::from_utf8(&bytes[..len]).unwrap_or("").trim()
}

fn push_dns_ip_str(out: &mut Vec<std::net::SocketAddr>, raw: &str) {
    for part in raw.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
        let token = part.trim();
        if token.is_empty() {
            continue;
        }
        if let Ok(ip) = token.parse::<std::net::IpAddr>() {
            if ip.is_unspecified() {
                continue;
            }
            let addr = std::net::SocketAddr::new(ip, 53);
            if !out.contains(&addr) {
                out.push(addr);
            }
        }
    }
}

fn query_network_params_dns() -> Vec<std::net::SocketAddr> {
    type FnGetNetworkParams = unsafe extern "system" fn(*mut c_void, *mut u32) -> u32;
    const ERROR_BUFFER_OVERFLOW: u32 = 111;

    let dll_path = system32_dll_path("iphlpapi.dll");
    let module = unsafe { LoadLibraryW(dll_path.as_ptr()) };
    if module.is_null() {
        return Vec::new();
    }
    let sym = unsafe { GetProcAddress(module, b"GetNetworkParams\0".as_ptr()) };
    let Some(proc_addr) = sym else {
        unsafe { FreeLibrary(module) };
        return Vec::new();
    };
    let get_network_params: FnGetNetworkParams = unsafe { std::mem::transmute(proc_addr) };

    let mut buf_len: u32 = size_of::<FixedInfoPartial>() as u32 + 512;
    let mut buf = vec![0u64; (buf_len as usize).div_ceil(8)];
    let mut rc = unsafe { get_network_params(buf.as_mut_ptr().cast(), &mut buf_len) };
    if rc == ERROR_BUFFER_OVERFLOW && buf_len > 0 && buf_len <= 1024 * 1024 {
        buf.resize((buf_len as usize).div_ceil(8), 0);
        rc = unsafe { get_network_params(buf.as_mut_ptr().cast(), &mut buf_len) };
    }

    let mut out = Vec::new();
    if rc == 0 && (buf.len() * 8) >= size_of::<FixedInfoPartial>() {
        let info = unsafe { &*(buf.as_ptr().cast::<FixedInfoPartial>()) };
        let mut node_ptr: *const IpAddrString = &info.dns_server_list;
        let mut hops = 0usize;
        let buf_start = buf.as_ptr() as usize;
        let buf_end = buf_start + buf.len() * 8;
        while !node_ptr.is_null() && hops < 32 {
            let addr_val = node_ptr as usize;
            if addr_val < buf_start || addr_val + size_of::<IpAddrString>() > buf_end {
                break;
            }
            let node = unsafe { &*node_ptr };
            let ip_str = cstr_bytes_to_str(&node.ip_address.string);
            push_dns_ip_str(&mut out, ip_str);
            node_ptr = node.next;
            hops += 1;
        }
    }

    unsafe { FreeLibrary(module) };
    out
}

fn query_registry_tcpip_dns() -> Vec<std::net::SocketAddr> {
    let mut out = Vec::new();
    let subkey = to_wide_null(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters");
    let mut hkey: HKEY = null_mut();
    if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.as_ptr(), 0, KEY_READ, &mut hkey) } != 0 {
        return out;
    }
    for name in ["NameServer", "DhcpNameServer"] {
        let val_w = to_wide_null(name);
        let mut ty: u32 = 0;
        let mut bytes = [0u16; 256];
        let mut byte_len: u32 = (bytes.len() * 2) as u32;
        let ok = unsafe {
            RegQueryValueExW(
                hkey,
                val_w.as_ptr(),
                null_mut(),
                &mut ty,
                bytes.as_mut_ptr().cast(),
                &mut byte_len,
            )
        };
        if ok == 0 && byte_len >= 2 {
            let chars = (byte_len as usize / 2).min(bytes.len());
            let end = bytes[..chars].iter().position(|&c| c == 0).unwrap_or(chars);
            let s = String::from_utf16_lossy(&bytes[..end]);
            push_dns_ip_str(&mut out, &s);
        }
    }
    unsafe { RegCloseKey(hkey) };
    out
}

/// Probes Windows sandbox primitives for the Security Center audit view.
pub fn probe_windows_sandbox_audit() -> SandboxAuditReport {
    let profile_res = ensure_appcontainer_sid("tmail.content.worker.v1");
    let profile_ok = match &profile_res {
        Ok(sid) => {
            unsafe { FreeSid(*sid) };
            true
        }
        Err(_) => false,
    };
    let ac_res = verify_current_appcontainer();
    let shm_ok = WindowsShm::from_bytes("tmail-audit", b"ro").is_ok();
    let rt_ok = probe_windows_realtime_protection();

    let overall_status = if profile_ok {
        SandboxStatus::Enforced
    } else {
        SandboxStatus::UnavailableFailClosed
    };

    SandboxAuditReport {
        platform: "windows",
        overall_status,
        checks: vec![
            SandboxCheckItem {
                name: "AppContainer zero-capability token".to_owned(),
                passed: profile_ok,
                detail: match (&profile_res, &ac_res) {
                    (Ok(_), Ok(true)) => {
                        "AppContainer profile ready & TokenIsAppContainer=1 verified".to_owned()
                    }
                    (Ok(_), _) => {
                        "Zero-capability AppContainer profile ready (`tmail.content.worker.v1`); worker spawns isolated with TokenIsAppContainer verification".to_owned()
                    }
                    (Err(e), _) => format!("AppContainer profile unavailable: {e}"),
                },
            },
            SandboxCheckItem {
                name: "Anonymous SECTION_MAP_READ SHM".to_owned(),
                passed: shm_ok,
                detail: "CreateFileMappingW + DuplicateHandle(SECTION_MAP_READ)".to_owned(),
            },
            SandboxCheckItem {
                name: "Windows Defender real-time protection".to_owned(),
                passed: rt_ok,
                detail: if rt_ok {
                    "Host real-time protection active (recorded neutrally as OSProtectionPresent)"
                        .to_owned()
                } else {
                    "Host real-time protection disabled or absent".to_owned()
                },
            },
        ],
    }
}

/// Resolves a system DLL path via `kernel32::GetSystemDirectoryW` instead of trusting `%SystemRoot%`.
fn system32_dll_path(dll_name: &str) -> Vec<u16> {
    use std::sync::OnceLock;
    static SYS32: OnceLock<String> = OnceLock::new();
    let dir = SYS32.get_or_init(|| {
        type FnGetSystemDirectoryW = unsafe extern "system" fn(*mut u16, u32) -> u32;
        let k32 = to_wide_null("kernel32.dll");
        let h = unsafe { LoadLibraryW(k32.as_ptr()) };
        if !h.is_null() {
            if let Some(p) = unsafe { GetProcAddress(h, b"GetSystemDirectoryW\0".as_ptr()) } {
                let get_sys: FnGetSystemDirectoryW = unsafe { std::mem::transmute(p) };
                let mut buf = [0u16; 260];
                let len = unsafe { get_sys(buf.as_mut_ptr(), buf.len() as u32) } as usize;
                unsafe { FreeLibrary(h) };
                if len > 0 && len < buf.len() {
                    return String::from_utf16_lossy(&buf[..len]);
                }
            } else {
                unsafe { FreeLibrary(h) };
            }
        }
        r"C:\Windows\System32".to_owned()
    });
    to_wide_null(&format!(r"{dir}\{dll_name}"))
}

/// Detects whether another Windows application (D3D fullscreen game, presentation, or
/// busy fullscreen app) is currently active via `shell32.dll::SHQueryUserNotificationState`.
pub fn is_other_app_fullscreen_win() -> bool {
    type FnSHQueryUserNotificationState = unsafe extern "system" fn(*mut u32) -> i32;
    // QUNS_BUSY = 2, QUNS_RUNNING_D3D_FULL_SCREEN = 3, QUNS_PRESENTATION_MODE = 4, QUNS_APP = 7
    // (6 is QUNS_QUIET_TIME, NOT fullscreen!)
    let dll_path = system32_dll_path("shell32.dll");
    let module = unsafe { LoadLibraryW(dll_path.as_ptr()) };
    if module.is_null() {
        return false;
    }
    let sym = unsafe { GetProcAddress(module, b"SHQueryUserNotificationState\0".as_ptr()) };
    let mut state: u32 = 0;
    let is_fs = if let Some(proc_addr) = sym {
        let query_fn: FnSHQueryUserNotificationState = unsafe { std::mem::transmute(proc_addr) };
        let hr = unsafe { query_fn(&mut state) };
        hr >= 0 && matches!(state, 2 | 3 | 4 | 7)
    } else {
        false
    };
    unsafe { FreeLibrary(module) };
    is_fs
}

/// Plays the Windows incoming-mail chime asynchronously via `winmm.dll::PlaySoundW("MailBeep")`,
/// falling back to `user32.dll::MessageBeep(MB_ICONASTERISK)`.
/// Retains `winmm.dll` via `OnceLock` so `SND_ASYNC` never unloads the module mid-playback.
pub fn play_notification_sound_win() -> bool {
    use std::sync::OnceLock;
    type FnPlaySoundW = unsafe extern "system" fn(*const u16, *mut c_void, u32) -> BOOL;
    type FnMessageBeep = unsafe extern "system" fn(u32) -> BOOL;
    const SND_ASYNC: u32 = 0x0001;
    const SND_NODEFAULT: u32 = 0x0002;
    const SND_ALIAS: u32 = 0x0001_0000;
    const MB_ICONASTERISK: u32 = 0x0000_0040;

    static PLAY_SOUND_FN: OnceLock<Option<FnPlaySoundW>> = OnceLock::new();
    let play_opt = *PLAY_SOUND_FN.get_or_init(|| {
        let winmm_path = system32_dll_path("winmm.dll");
        let winmm = unsafe { LoadLibraryW(winmm_path.as_ptr()) };
        if winmm.is_null() {
            return None;
        }
        let proc_addr = unsafe { GetProcAddress(winmm, b"PlaySoundW\0".as_ptr()) };
        match proc_addr {
            Some(p) => Some(unsafe { std::mem::transmute::<_, FnPlaySoundW>(p) }),
            None => {
                unsafe { FreeLibrary(winmm) };
                None
            }
        }
    });
    if let Some(play_fn) = play_opt {
        let alias = to_wide_null("MailBeep");
        let ok = unsafe { play_fn(alias.as_ptr(), null_mut(), SND_ALIAS | SND_ASYNC | SND_NODEFAULT) };
        if ok != 0 {
            return true;
        }
    }

    let user32_path = system32_dll_path("user32.dll");
    let user32 = unsafe { LoadLibraryW(user32_path.as_ptr()) };
    if user32.is_null() {
        return false;
    }
    let ok = if let Some(proc_addr) = unsafe { GetProcAddress(user32, b"MessageBeep\0".as_ptr()) } {
        let beep_fn: FnMessageBeep = unsafe { std::mem::transmute(proc_addr) };
        unsafe { beep_fn(MB_ICONASTERISK) != 0 }
    } else {
        false
    };
    unsafe { FreeLibrary(user32) };
    ok
}

/// Dispatches a native Windows 10/11 system tray balloon / Action Center toast via
/// `shell32.dll::Shell_NotifyIconW` on a message-pumping background thread (zero CMD/PowerShell spawn).
/// Registers a lightweight callback window so clicking the balloon restores Tmail and enqueues
/// `NotificationClickEvent { message_id }` for the UI loop.
pub fn dispatch_desktop_notification_win(
    title: &str,
    body: &str,
    message_id: Option<String>,
) -> bool {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};

    const WM_TMAIL_TRAY: u32 = 0x8000 + 0x41;
    const NIN_BALLOONHIDE: u32 = 0x0403;
    const NIN_BALLOONTIMEOUT: u32 = 0x0404;
    const NIN_BALLOONUSERCLICK: u32 = 0x0405;
    const NIF_MESSAGE: u32 = 0x0000_0001;
    const NIF_ICON: u32 = 0x0000_0002;
    const NIF_TIP: u32 = 0x0000_0004;
    const NIF_INFO: u32 = 0x0000_0010;
    const NIM_ADD: u32 = 0x0000_0000;
    const NIM_DELETE: u32 = 0x0000_0002;
    const NIIF_INFO: u32 = 0x0000_0001;
    const NIIF_NOSOUND: u32 = 0x0000_0010;
    const PM_REMOVE: u32 = 0x0001;
    const QS_ALLINPUT: u32 = 0x04FF;
    const SW_RESTORE: i32 = 9;
    const HWND_MESSAGE: *mut c_void = -3isize as *mut c_void;

    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[repr(C)]
    struct Msg {
        hwnd: *mut c_void,
        message: u32,
        w_param: usize,
        l_param: isize,
        time: u32,
        pt_x: i32,
        pt_y: i32,
    }

    #[repr(C)]
    struct WndClassW {
        style: u32,
        lpfn_wnd_proc: extern "system" fn(*mut c_void, u32, usize, isize) -> isize,
        cb_cls_extra: i32,
        cb_wnd_extra: i32,
        h_instance: *mut c_void,
        h_icon: *mut c_void,
        h_cursor: *mut c_void,
        hbr_background: *mut c_void,
        lpsz_menu_name: *const u16,
        lpsz_class_name: *const u16,
    }

    #[repr(C)]
    struct NotifyIconDataW {
        cb_size: u32,
        h_wnd: *mut c_void,
        u_id: u32,
        u_flags: u32,
        u_callback_message: u32,
        h_icon: *mut c_void,
        sz_tip: [u16; 128],
        dw_state: u32,
        dw_state_mask: u32,
        sz_info: [u16; 256],
        u_timeout_or_version: u32,
        sz_info_title: [u16; 64],
        dw_info_flags: u32,
        guid_item: Guid,
        h_balloon_icon: *mut c_void,
    }

    type FnShellNotifyIconW = unsafe extern "system" fn(u32, *const NotifyIconDataW) -> BOOL;
    type FnRegisterClassW = unsafe extern "system" fn(*const WndClassW) -> u16;
    type FnDefWindowProcW = unsafe extern "system" fn(*mut c_void, u32, usize, isize) -> isize;
    type FnCreateWindowExW = unsafe extern "system" fn(
        u32,
        *const u16,
        *const u16,
        u32,
        i32,
        i32,
        i32,
        i32,
        *mut c_void,
        *mut c_void,
        *mut c_void,
        *mut c_void,
    ) -> *mut c_void;
    type FnDestroyWindow = unsafe extern "system" fn(*mut c_void) -> BOOL;
    type FnLoadIconW = unsafe extern "system" fn(*mut c_void, *const u16) -> *mut c_void;
    type FnGetModuleHandleW = unsafe extern "system" fn(*const u16) -> *mut c_void;
    type FnPeekMessageW = unsafe extern "system" fn(*mut Msg, *mut c_void, u32, u32, u32) -> BOOL;
    type FnTranslateMessage = unsafe extern "system" fn(*const Msg) -> BOOL;
    type FnDispatchMessageW = unsafe extern "system" fn(*const Msg) -> isize;
    type FnMsgWaitForMultipleObjects =
        unsafe extern "system" fn(u32, *const *mut c_void, BOOL, u32, u32) -> u32;
    type FnEnumWindows =
        unsafe extern "system" fn(extern "system" fn(*mut c_void, isize) -> BOOL, isize) -> BOOL;
    type FnGetWindowThreadProcessId = unsafe extern "system" fn(*mut c_void, *mut u32) -> u32;
    type FnIsWindowVisible = unsafe extern "system" fn(*mut c_void) -> BOOL;
    type FnIsIconic = unsafe extern "system" fn(*mut c_void) -> BOOL;
    type FnShowWindow = unsafe extern "system" fn(*mut c_void, i32) -> BOOL;
    type FnSetForegroundWindow = unsafe extern "system" fn(*mut c_void) -> BOOL;
    type FnGetCurrentProcessId = unsafe extern "system" fn() -> u32;

    struct ToastState {
        message_id: Option<String>,
        closed: Arc<AtomicBool>,
    }

    fn toast_states() -> &'static Mutex<HashMap<usize, ToastState>> {
        static STATES: OnceLock<Mutex<HashMap<usize, ToastState>>> = OnceLock::new();
        STATES.get_or_init(|| Mutex::new(HashMap::new()))
    }

    static DEF_WND_PROC: AtomicUsize = AtomicUsize::new(0);
    static CLASS_REGISTERED: AtomicBool = AtomicBool::new(false);
    static CLASS_INIT_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

    fn restore_own_main_window() {
        type FnGetWindowTextW = unsafe extern "system" fn(*mut c_void, *mut u16, i32) -> i32;
        struct SearchCtx {
            pid: u32,
            found: *mut c_void,
            fallback: *mut c_void,
            get_pid: FnGetWindowThreadProcessId,
            is_visible: FnIsWindowVisible,
            get_text: FnGetWindowTextW,
        }
        extern "system" fn enum_cb(hwnd: *mut c_void, lparam: isize) -> BOOL {
            let ctx = unsafe { &mut *(lparam as *mut SearchCtx) };
            let mut win_pid = 0u32;
            unsafe { (ctx.get_pid)(hwnd, &mut win_pid) };
            if win_pid == ctx.pid && unsafe { (ctx.is_visible)(hwnd) } != 0 {
                let mut buf = [0u16; 128];
                let len = unsafe { (ctx.get_text)(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
                if len > 0 {
                    let title = String::from_utf16_lossy(&buf[..len as usize]);
                    if title.starts_with("Tmail —") {
                        return 1;
                    }
                    if title == "Tmail" || title.ends_with(" Tmail") {
                        ctx.found = hwnd;
                        return 0;
                    }
                }
                if ctx.fallback.is_null() {
                    ctx.fallback = hwnd;
                }
            }
            1
        }
        let user32_path = system32_dll_path("user32.dll");
        let k32_path = system32_dll_path("kernel32.dll");
        let user32 = unsafe { LoadLibraryW(user32_path.as_ptr()) };
        let k32 = unsafe { LoadLibraryW(k32_path.as_ptr()) };
        if !user32.is_null() && !k32.is_null() {
            if let (Some(e_p), Some(gp_p), Some(iv_p), Some(gt_p), Some(ii_p), Some(sw_p), Some(sf_p), Some(cp_p)) = unsafe {
                (
                    GetProcAddress(user32, b"EnumWindows\0".as_ptr()),
                    GetProcAddress(user32, b"GetWindowThreadProcessId\0".as_ptr()),
                    GetProcAddress(user32, b"IsWindowVisible\0".as_ptr()),
                    GetProcAddress(user32, b"GetWindowTextW\0".as_ptr()),
                    GetProcAddress(user32, b"IsIconic\0".as_ptr()),
                    GetProcAddress(user32, b"ShowWindow\0".as_ptr()),
                    GetProcAddress(user32, b"SetForegroundWindow\0".as_ptr()),
                    GetProcAddress(k32, b"GetCurrentProcessId\0".as_ptr()),
                )
            } {
                let enum_windows: FnEnumWindows = unsafe { std::mem::transmute(e_p) };
                let get_pid: FnGetWindowThreadProcessId = unsafe { std::mem::transmute(gp_p) };
                let is_visible: FnIsWindowVisible = unsafe { std::mem::transmute(iv_p) };
                let get_text: FnGetWindowTextW = unsafe { std::mem::transmute(gt_p) };
                let is_iconic: FnIsIconic = unsafe { std::mem::transmute(ii_p) };
                let show_window: FnShowWindow = unsafe { std::mem::transmute(sw_p) };
                let set_fg: FnSetForegroundWindow = unsafe { std::mem::transmute(sf_p) };
                let get_cur_pid: FnGetCurrentProcessId = unsafe { std::mem::transmute(cp_p) };
                let mut ctx = SearchCtx {
                    pid: unsafe { get_cur_pid() },
                    found: null_mut(),
                    fallback: null_mut(),
                    get_pid,
                    is_visible,
                    get_text,
                };
                unsafe {
                    enum_windows(enum_cb, (&mut ctx as *mut SearchCtx) as isize);
                    let target = if !ctx.found.is_null() {
                        ctx.found
                    } else {
                        ctx.fallback
                    };
                    if !target.is_null() {
                        if is_iconic(target) != 0 {
                            show_window(target, SW_RESTORE);
                        }
                        set_fg(target);
                    }
                }
            }
        }
        if !user32.is_null() {
            unsafe { FreeLibrary(user32) };
        }
        if !k32.is_null() {
            unsafe { FreeLibrary(k32) };
        }
    }

    extern "system" fn toast_wnd_proc(
        hwnd: *mut c_void,
        msg: u32,
        w_param: usize,
        l_param: isize,
    ) -> isize {
        if msg == WM_TMAIL_TRAY {
            let code = (l_param as usize & 0xFFFF) as u32;
            match code {
                NIN_BALLOONUSERCLICK => {
                    let mid = if let Ok(mut map) = toast_states().lock() {
                        if let Some(st) = map.remove(&(hwnd as usize)) {
                            st.closed.store(true, Ordering::Release);
                            st.message_id
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    crate::enqueue_notification_click(crate::NotificationClickEvent {
                        message_id: mid,
                    });
                    restore_own_main_window();
                    return 0;
                }
                NIN_BALLOONHIDE | NIN_BALLOONTIMEOUT => {
                    if let Ok(mut map) = toast_states().lock() {
                        if let Some(st) = map.remove(&(hwnd as usize)) {
                            st.closed.store(true, Ordering::Release);
                        }
                    }
                    return 0;
                }
                _ => {}
            }
        }
        let proc_ptr = DEF_WND_PROC.load(Ordering::Acquire);
        if proc_ptr != 0 {
            let def_proc: FnDefWindowProcW = unsafe { std::mem::transmute(proc_ptr) };
            unsafe { def_proc(hwnd, msg, w_param, l_param) }
        } else {
            0
        }
    }

    fn write_utf16_fixed<const N: usize>(dst: &mut [u16; N], text: &str) {
        let mut idx = 0usize;
        for u in text.encode_utf16() {
            if idx + 1 >= N {
                break;
            }
            dst[idx] = u;
            idx += 1;
        }
        // Avoid splitting a UTF-16 surrogate pair at the truncation boundary.
        if idx > 0 && (0xD800..=0xDBFF).contains(&dst[idx - 1]) {
            idx -= 1;
        }
        dst[idx] = 0;
    }

    let (tx, rx) = std::sync::mpsc::sync_channel::<bool>(1);
    let title_owned = title.to_owned();
    let body_owned = body.to_owned();
    let spawn_res = std::thread::Builder::new()
        .name("tmail-win-toast".to_owned())
        .spawn(move || {
            let shell32_path = system32_dll_path("shell32.dll");
            let user32_path = system32_dll_path("user32.dll");
            let k32_path = system32_dll_path("kernel32.dll");
            let shell32 = unsafe { LoadLibraryW(shell32_path.as_ptr()) };
            let user32 = unsafe { LoadLibraryW(user32_path.as_ptr()) };
            let k32 = unsafe { LoadLibraryW(k32_path.as_ptr()) };
            if shell32.is_null() || user32.is_null() || k32.is_null() {
                if !shell32.is_null() {
                    unsafe { FreeLibrary(shell32) };
                }
                if !user32.is_null() {
                    unsafe { FreeLibrary(user32) };
                }
                if !k32.is_null() {
                    unsafe { FreeLibrary(k32) };
                }
                let _ = tx.send(false);
                return;
            }

            let notify_sym = unsafe { GetProcAddress(shell32, b"Shell_NotifyIconW\0".as_ptr()) };
            let reg_sym = unsafe { GetProcAddress(user32, b"RegisterClassW\0".as_ptr()) };
            let def_sym = unsafe { GetProcAddress(user32, b"DefWindowProcW\0".as_ptr()) };
            let create_sym = unsafe { GetProcAddress(user32, b"CreateWindowExW\0".as_ptr()) };
            let destroy_sym = unsafe { GetProcAddress(user32, b"DestroyWindow\0".as_ptr()) };
            let load_icon_sym = unsafe { GetProcAddress(user32, b"LoadIconW\0".as_ptr()) };
            let peek_sym = unsafe { GetProcAddress(user32, b"PeekMessageW\0".as_ptr()) };
            let trans_sym = unsafe { GetProcAddress(user32, b"TranslateMessage\0".as_ptr()) };
            let disp_sym = unsafe { GetProcAddress(user32, b"DispatchMessageW\0".as_ptr()) };
            let wait_sym =
                unsafe { GetProcAddress(user32, b"MsgWaitForMultipleObjects\0".as_ptr()) };
            let mod_sym = unsafe { GetProcAddress(k32, b"GetModuleHandleW\0".as_ptr()) };

            let mut reported = false;
            if let (Some(n_p), Some(r_p), Some(df_p), Some(c_p), Some(d_p), Some(i_p), Some(m_p)) =
                (notify_sym, reg_sym, def_sym, create_sym, destroy_sym, load_icon_sym, mod_sym)
            {
                let shell_notify: FnShellNotifyIconW = unsafe { std::mem::transmute(n_p) };
                let reg_class: FnRegisterClassW = unsafe { std::mem::transmute(r_p) };
                let create_win: FnCreateWindowExW = unsafe { std::mem::transmute(c_p) };
                let destroy_win: FnDestroyWindow = unsafe { std::mem::transmute(d_p) };
                let load_icon: FnLoadIconW = unsafe { std::mem::transmute(i_p) };
                let get_mod: FnGetModuleHandleW = unsafe { std::mem::transmute(m_p) };
                let peek_opt: Option<FnPeekMessageW> =
                    peek_sym.map(|p| unsafe { std::mem::transmute(p) });
                let trans_opt: Option<FnTranslateMessage> =
                    trans_sym.map(|p| unsafe { std::mem::transmute(p) });
                let disp_opt: Option<FnDispatchMessageW> =
                    disp_sym.map(|p| unsafe { std::mem::transmute(p) });
                let wait_opt: Option<FnMsgWaitForMultipleObjects> =
                    wait_sym.map(|p| unsafe { std::mem::transmute(p) });

                DEF_WND_PROC.store(df_p as usize, Ordering::Release);
                let h_inst = unsafe { get_mod(null()) };
                let class_w = to_wide_null("TmailToastHostClass");
                {
                    let _g = CLASS_INIT_LOCK.get_or_init(|| Mutex::new(())).lock();
                    if !CLASS_REGISTERED.load(Ordering::Acquire) {
                        let wc = WndClassW {
                            style: 0,
                            lpfn_wnd_proc: toast_wnd_proc,
                            cb_cls_extra: 0,
                            cb_wnd_extra: 0,
                            h_instance: h_inst,
                            h_icon: null_mut(),
                            h_cursor: null_mut(),
                            hbr_background: null_mut(),
                            lpsz_menu_name: null(),
                            lpsz_class_name: class_w.as_ptr(),
                        };
                        let _ = unsafe { reg_class(&wc) };
                        CLASS_REGISTERED.store(true, Ordering::Release);
                    }
                }
                let name_w = to_wide_null("TmailToastHost");
                let hwnd = unsafe {
                    create_win(
                        0,
                        class_w.as_ptr(),
                        name_w.as_ptr(),
                        0,
                        0,
                        0,
                        0,
                        0,
                        HWND_MESSAGE,
                        null_mut(),
                        h_inst,
                        null_mut(),
                    )
                };
                if !hwnd.is_null() {
                    let closed_flag = Arc::new(AtomicBool::new(false));
                    if let Ok(mut map) = toast_states().lock() {
                        map.insert(
                            hwnd as usize,
                            ToastState {
                                message_id,
                                closed: Arc::clone(&closed_flag),
                            },
                        );
                    }
                    let mut h_icon = unsafe { load_icon(h_inst, 1usize as *const u16) };
                    if h_icon.is_null() {
                        // IDI_INFORMATION = 32516
                        h_icon = unsafe { load_icon(null_mut(), 32516usize as *const u16) };
                    }
                    let mut nid = NotifyIconDataW {
                        cb_size: size_of::<NotifyIconDataW>() as u32,
                        h_wnd: hwnd,
                        u_id: 0x544D_4149,
                        u_flags: NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_INFO,
                        u_callback_message: WM_TMAIL_TRAY,
                        h_icon,
                        sz_tip: [0u16; 128],
                        dw_state: 0,
                        dw_state_mask: 0,
                        sz_info: [0u16; 256],
                        u_timeout_or_version: 30_000,
                        sz_info_title: [0u16; 64],
                        dw_info_flags: NIIF_INFO | NIIF_NOSOUND,
                        guid_item: Guid {
                            data1: 0,
                            data2: 0,
                            data3: 0,
                            data4: [0; 8],
                        },
                        h_balloon_icon: null_mut(),
                    };
                    write_utf16_fixed(&mut nid.sz_tip, "Tmail");
                    write_utf16_fixed(&mut nid.sz_info_title, &title_owned);
                    write_utf16_fixed(&mut nid.sz_info, &body_owned);

                    let added = unsafe { shell_notify(NIM_ADD, &nid) } != 0;
                    let _ = tx.send(added);
                    reported = true;
                    if added {
                        // Pump messages up to 30s or until clicked/hidden/timed out so clicks are captured.
                        let deadline =
                            std::time::Instant::now() + std::time::Duration::from_secs(30);
                        while !closed_flag.load(Ordering::Acquire) {
                            let Some(rem) = deadline.checked_duration_since(std::time::Instant::now())
                            else {
                                break;
                            };
                            if let (Some(wait_fn), Some(peek_fn), Some(trans_fn), Some(disp_fn)) =
                                (wait_opt, peek_opt, trans_opt, disp_opt)
                            {
                                let ms = rem.as_millis().min(200) as u32;
                                unsafe { wait_fn(0, null(), 0, ms, QS_ALLINPUT) };
                                let mut msg = Msg {
                                    hwnd: null_mut(),
                                    message: 0,
                                    w_param: 0,
                                    l_param: 0,
                                    time: 0,
                                    pt_x: 0,
                                    pt_y: 0,
                                };
                                while unsafe { peek_fn(&mut msg, null_mut(), 0, 0, PM_REMOVE) } != 0
                                {
                                    unsafe {
                                        trans_fn(&msg);
                                        disp_fn(&msg);
                                    }
                                }
                            } else {
                                std::thread::sleep(rem.min(std::time::Duration::from_millis(200)));
                            }
                        }
                        unsafe {
                            shell_notify(NIM_DELETE, &nid);
                        }
                    }
                    if let Ok(mut map) = toast_states().lock() {
                        map.remove(&(hwnd as usize));
                    }
                    unsafe {
                        destroy_win(hwnd);
                    }
                }
            }
            if !reported {
                let _ = tx.send(false);
            }

            unsafe {
                FreeLibrary(shell32);
                FreeLibrary(user32);
                FreeLibrary(k32);
            }
        });
    if spawn_res.is_err() {
        return false;
    }
    rx.recv_timeout(std::time::Duration::from_millis(500))
        .unwrap_or(false)
}

/// Applies or clears a numeric unread count overlay badge on Tmail's main Windows
/// taskbar button via `ITaskbarList3::SetOverlayIcon` (vtable slot 18).
/// Uses pure System32 dynamic loading + GDI 32bpp DIB `HICON` (zero extra crates).
pub fn set_taskbar_unread_badge_win(unread_count: u32) -> bool {
    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[repr(C)]
    struct BitmapInfoHeader {
        bi_size: u32,
        bi_width: i32,
        bi_height: i32,
        bi_planes: u16,
        bi_bit_count: u16,
        bi_compression: u32,
        bi_size_image: u32,
        bi_x_pels_per_meter: i32,
        bi_y_pels_per_meter: i32,
        bi_clr_used: u32,
        bi_clr_important: u32,
    }

    #[repr(C)]
    struct BitmapInfo {
        bmi_header: BitmapInfoHeader,
        bmi_colors: [u32; 1],
    }

    #[repr(C)]
    struct IconInfo {
        f_icon: BOOL,
        x_hotspot: u32,
        y_hotspot: u32,
        hbm_mask: *mut c_void,
        hbm_color: *mut c_void,
    }

    // CLSID_TaskbarList = {56FDF344-FD6D-11D0-958A-006097C9A090}
    const CLSID_TASKBAR_LIST: Guid = Guid {
        data1: 0x56FD_F344,
        data2: 0xFD6D,
        data3: 0x11D0,
        data4: [0x95, 0x8A, 0x00, 0x60, 0x97, 0xC9, 0xA0, 0x90],
    };
    // IID_ITaskbarList3 = {EA1AFB91-9E28-4B86-90E9-9E9F8A5EEFAF}
    const IID_ITASKBAR_LIST3: Guid = Guid {
        data1: 0xEA1A_FB91,
        data2: 0x9E28,
        data3: 0x4B86,
        data4: [0x90, 0xE9, 0x9E, 0x9F, 0x8A, 0x5E, 0xEF, 0xAF],
    };
    const CLSCTX_INPROC_SERVER: u32 = 1;
    const COINIT_APARTMENTTHREADED: u32 = 2;
    const S_OK: i32 = 0;
    const S_FALSE: i32 = 1;
    const GW_OWNER: u32 = 4;
    const GWL_EXSTYLE: i32 = -20;
    const WS_EX_TOOLWINDOW: isize = 0x0000_0080;

    type FnGetCurrentProcessId = unsafe extern "system" fn() -> u32;
    type FnEnumWindows =
        unsafe extern "system" fn(unsafe extern "system" fn(*mut c_void, isize) -> BOOL, isize) -> BOOL;
    type FnGetWindowThreadProcessId = unsafe extern "system" fn(*mut c_void, *mut u32) -> u32;
    type FnGetWindow = unsafe extern "system" fn(*mut c_void, u32) -> *mut c_void;
    type FnGetWindowLongPtrW = unsafe extern "system" fn(*mut c_void, i32) -> isize;
    type FnGetWindowTextW = unsafe extern "system" fn(*mut c_void, *mut u16, i32) -> i32;
    type FnIsWindowVisible = unsafe extern "system" fn(*mut c_void) -> BOOL;
    type FnGetDC = unsafe extern "system" fn(*mut c_void) -> *mut c_void;
    type FnReleaseDC = unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32;
    type FnCreateIconIndirect = unsafe extern "system" fn(*const IconInfo) -> *mut c_void;
    type FnDestroyIcon = unsafe extern "system" fn(*mut c_void) -> BOOL;
    type FnCreateDibSection = unsafe extern "system" fn(
        *mut c_void,
        *const BitmapInfo,
        u32,
        *mut *mut c_void,
        *mut c_void,
        u32,
    ) -> *mut c_void;
    type FnCreateBitmap = unsafe extern "system" fn(i32, i32, u32, u32, *const c_void) -> *mut c_void;
    type FnDeleteObject = unsafe extern "system" fn(*mut c_void) -> BOOL;
    type FnCoInitializeEx = unsafe extern "system" fn(*mut c_void, u32) -> i32;
    type FnCoUninitialize = unsafe extern "system" fn();
    type FnCoCreateInstance = unsafe extern "system" fn(
        *const Guid,
        *mut c_void,
        u32,
        *const Guid,
        *mut *mut c_void,
    ) -> i32;
    type FnComRelease = unsafe extern "system" fn(*mut c_void) -> u32;
    type FnComHrInit = unsafe extern "system" fn(*mut c_void) -> i32;
    type FnComSetOverlayIcon =
        unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void, *const u16) -> i32;

    struct FindCtx {
        pid: u32,
        preferred: *mut c_void,
        fallback: *mut c_void,
        get_wtpid: FnGetWindowThreadProcessId,
        get_window: FnGetWindow,
        get_exstyle: FnGetWindowLongPtrW,
        get_text: FnGetWindowTextW,
        is_visible: FnIsWindowVisible,
    }

    unsafe extern "system" fn enum_proc(hwnd: *mut c_void, lparam: isize) -> BOOL {
        let ctx = unsafe { &mut *(lparam as *mut FindCtx) };
        let mut win_pid = 0u32;
        unsafe { (ctx.get_wtpid)(hwnd, &mut win_pid) };
        if win_pid != ctx.pid {
            return 1;
        }
        if unsafe { (ctx.is_visible)(hwnd) } == 0 {
            return 1;
        }
        if !unsafe { (ctx.get_window)(hwnd, GW_OWNER) }.is_null() {
            return 1;
        }
        let ex = unsafe { (ctx.get_exstyle)(hwnd, GWL_EXSTYLE) };
        if (ex & WS_EX_TOOLWINDOW) != 0 {
            return 1;
        }
        let mut buf = [0u16; 128];
        let len = unsafe { (ctx.get_text)(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
        if len > 0 {
            let title = String::from_utf16_lossy(&buf[..len as usize]);
            // Never attach unread badge overlays to detached composer windows.
            if title.starts_with("Tmail —") {
                return 1;
            }
            if title == "Tmail" || title.ends_with(" Tmail") {
                ctx.preferred = hwnd;
                return 0;
            }
        }
        if ctx.fallback.is_null() {
            ctx.fallback = hwnd;
        }
        1
    }

    let k32_p = system32_dll_path("kernel32.dll");
    let user32_p = system32_dll_path("user32.dll");
    let gdi32_p = system32_dll_path("gdi32.dll");
    let ole32_p = system32_dll_path("ole32.dll");
    let k32 = unsafe { LoadLibraryW(k32_p.as_ptr()) };
    let user32 = unsafe { LoadLibraryW(user32_p.as_ptr()) };
    let gdi32 = unsafe { LoadLibraryW(gdi32_p.as_ptr()) };
    let ole32 = unsafe { LoadLibraryW(ole32_p.as_ptr()) };

    let mut applied = false;
    if !k32.is_null() && !user32.is_null() && !gdi32.is_null() && !ole32.is_null() {
        let sym_pid = unsafe { GetProcAddress(k32, b"GetCurrentProcessId\0".as_ptr()) };
        let sym_enum = unsafe { GetProcAddress(user32, b"EnumWindows\0".as_ptr()) };
        let sym_wtpid = unsafe { GetProcAddress(user32, b"GetWindowThreadProcessId\0".as_ptr()) };
        let sym_getw = unsafe { GetProcAddress(user32, b"GetWindow\0".as_ptr()) };
        let sym_ex = unsafe { GetProcAddress(user32, b"GetWindowLongPtrW\0".as_ptr()) };
        let sym_txt = unsafe { GetProcAddress(user32, b"GetWindowTextW\0".as_ptr()) };
        let sym_vis = unsafe { GetProcAddress(user32, b"IsWindowVisible\0".as_ptr()) };
        let sym_getdc = unsafe { GetProcAddress(user32, b"GetDC\0".as_ptr()) };
        let sym_reldc = unsafe { GetProcAddress(user32, b"ReleaseDC\0".as_ptr()) };
        let sym_mkicon = unsafe { GetProcAddress(user32, b"CreateIconIndirect\0".as_ptr()) };
        let sym_rmicon = unsafe { GetProcAddress(user32, b"DestroyIcon\0".as_ptr()) };
        let sym_dib = unsafe { GetProcAddress(gdi32, b"CreateDIBSection\0".as_ptr()) };
        let sym_bmp = unsafe { GetProcAddress(gdi32, b"CreateBitmap\0".as_ptr()) };
        let sym_delobj = unsafe { GetProcAddress(gdi32, b"DeleteObject\0".as_ptr()) };
        let sym_coinit = unsafe { GetProcAddress(ole32, b"CoInitializeEx\0".as_ptr()) };
        let sym_couninit = unsafe { GetProcAddress(ole32, b"CoUninitialize\0".as_ptr()) };
        let sym_cocreate = unsafe { GetProcAddress(ole32, b"CoCreateInstance\0".as_ptr()) };

        if let (
            Some(p_pid),
            Some(p_enum),
            Some(p_wtpid),
            Some(p_getw),
            Some(p_ex),
            Some(p_txt),
            Some(p_vis),
            Some(p_getdc),
            Some(p_reldc),
            Some(p_mkicon),
            Some(p_rmicon),
            Some(p_dib),
            Some(p_bmp),
            Some(p_delobj),
            Some(p_coinit),
            Some(p_couninit),
            Some(p_cocreate),
        ) = (
            sym_pid, sym_enum, sym_wtpid, sym_getw, sym_ex, sym_txt, sym_vis, sym_getdc, sym_reldc,
            sym_mkicon, sym_rmicon, sym_dib, sym_bmp, sym_delobj, sym_coinit, sym_couninit,
            sym_cocreate,
        ) {
            let get_pid: FnGetCurrentProcessId = unsafe { std::mem::transmute(p_pid) };
            let enum_windows: FnEnumWindows = unsafe { std::mem::transmute(p_enum) };
            let get_dc: FnGetDC = unsafe { std::mem::transmute(p_getdc) };
            let release_dc: FnReleaseDC = unsafe { std::mem::transmute(p_reldc) };
            let create_icon: FnCreateIconIndirect = unsafe { std::mem::transmute(p_mkicon) };
            let destroy_icon: FnDestroyIcon = unsafe { std::mem::transmute(p_rmicon) };
            let create_dib: FnCreateDibSection = unsafe { std::mem::transmute(p_dib) };
            let create_bitmap: FnCreateBitmap = unsafe { std::mem::transmute(p_bmp) };
            let delete_object: FnDeleteObject = unsafe { std::mem::transmute(p_delobj) };
            let co_init: FnCoInitializeEx = unsafe { std::mem::transmute(p_coinit) };
            let co_uninit: FnCoUninitialize = unsafe { std::mem::transmute(p_couninit) };
            let co_create: FnCoCreateInstance = unsafe { std::mem::transmute(p_cocreate) };

            let mut fctx = FindCtx {
                pid: unsafe { get_pid() },
                preferred: null_mut(),
                fallback: null_mut(),
                get_wtpid: unsafe { std::mem::transmute(p_wtpid) },
                get_window: unsafe { std::mem::transmute(p_getw) },
                get_exstyle: unsafe { std::mem::transmute(p_ex) },
                get_text: unsafe { std::mem::transmute(p_txt) },
                is_visible: unsafe { std::mem::transmute(p_vis) },
            };
            unsafe {
                enum_windows(enum_proc, (&mut fctx as *mut FindCtx) as isize);
            }
            let hwnd = if !fctx.preferred.is_null() {
                fctx.preferred
            } else {
                fctx.fallback
            };

            if !hwnd.is_null() {
                let mut h_icon: *mut c_void = null_mut();
                if let Some((w, h, pixels)) = crate::render_unread_badge_bgra32(unread_count) {
                    let hdc = unsafe { get_dc(null_mut()) };
                    let bmi = BitmapInfo {
                        bmi_header: BitmapInfoHeader {
                            bi_size: size_of::<BitmapInfoHeader>() as u32,
                            bi_width: w as i32,
                            bi_height: -(h as i32), // Top-down DIB
                            bi_planes: 1,
                            bi_bit_count: 32,
                            bi_compression: 0, // BI_RGB
                            bi_size_image: (w * h * 4),
                            bi_x_pels_per_meter: 0,
                            bi_y_pels_per_meter: 0,
                            bi_clr_used: 0,
                            bi_clr_important: 0,
                        },
                        bmi_colors: [0],
                    };
                    let mut bits: *mut c_void = null_mut();
                    let hbm_color = unsafe { create_dib(hdc, &bmi, 0, &mut bits, null_mut(), 0) };
                    let mask_bytes = vec![0u8; ((w as usize) / 8) * (h as usize)];
                    let hbm_mask = unsafe {
                        create_bitmap(w as i32, h as i32, 1, 1, mask_bytes.as_ptr() as *const c_void)
                    };
                    if !hbm_color.is_null() && !bits.is_null() && !hbm_mask.is_null() {
                        unsafe {
                            std::ptr::copy_nonoverlapping(
                                pixels.as_ptr(),
                                bits as *mut u8,
                                pixels.len(),
                            );
                        }
                        let ii = IconInfo {
                            f_icon: 1,
                            x_hotspot: 0,
                            y_hotspot: 0,
                            hbm_mask,
                            hbm_color,
                        };
                        h_icon = unsafe { create_icon(&ii) };
                    }
                    if !hbm_color.is_null() {
                        unsafe { delete_object(hbm_color) };
                    }
                    if !hbm_mask.is_null() {
                        unsafe { delete_object(hbm_mask) };
                    }
                    if !hdc.is_null() {
                        unsafe { release_dc(null_mut(), hdc) };
                    }
                }

                // Only invoke COM if clearing (unread_count == 0) or icon creation succeeded.
                if unread_count == 0 || !h_icon.is_null() {
                    let hr_init = unsafe { co_init(null_mut(), COINIT_APARTMENTTHREADED) };
                    let need_uninit = hr_init == S_OK || hr_init == S_FALSE;
                    let mut obj: *mut c_void = null_mut();
                    let hr_create = unsafe {
                        co_create(
                            &CLSID_TASKBAR_LIST,
                            null_mut(),
                            CLSCTX_INPROC_SERVER,
                            &IID_ITASKBAR_LIST3,
                            &mut obj,
                        )
                    };
                    if hr_create >= 0 && !obj.is_null() {
                        let vtbl = unsafe { *(obj as *mut *const usize) };
                        let release_fn: FnComRelease = unsafe { std::mem::transmute(*vtbl.add(2)) };
                        let hrinit_fn: FnComHrInit = unsafe { std::mem::transmute(*vtbl.add(3)) };
                        let set_overlay_fn: FnComSetOverlayIcon =
                            unsafe { std::mem::transmute(*vtbl.add(18)) };
                        if unsafe { hrinit_fn(obj) } >= 0 {
                            let desc = if unread_count == 0 {
                                Vec::new()
                            } else {
                                to_wide_null(&format!("{unread_count} unread"))
                            };
                            let desc_ptr = if desc.is_empty() {
                                null()
                            } else {
                                desc.as_ptr()
                            };
                            if unsafe { set_overlay_fn(obj, hwnd, h_icon, desc_ptr) } >= 0 {
                                applied = true;
                            }
                        }
                        unsafe { release_fn(obj) };
                    }
                    if need_uninit {
                        unsafe { co_uninit() };
                    }
                }
                if !h_icon.is_null() {
                    unsafe { destroy_icon(h_icon) };
                }
            }
        }
    }

    for lib in [ole32, gdi32, user32, k32] {
        if !lib.is_null() {
            unsafe { FreeLibrary(lib) };
        }
    }
    applied
}

/// Returns the current local UTC offset in seconds via `kernel32.dll::GetTimeZoneInformation`.
pub fn local_utc_offset_secs_win() -> i64 {
    #[repr(C)]
    struct SystemTime {
        w_year: u16,
        w_month: u16,
        w_day_of_week: u16,
        w_day: u16,
        w_hour: u16,
        w_minute: u16,
        w_second: u16,
        w_milliseconds: u16,
    }
    #[repr(C)]
    struct TimeZoneInformation {
        bias: i32,
        standard_name: [u16; 32],
        standard_date: SystemTime,
        standard_bias: i32,
        daylight_name: [u16; 32],
        daylight_date: SystemTime,
        daylight_bias: i32,
    }
    type FnGetTimeZoneInformation = unsafe extern "system" fn(*mut TimeZoneInformation) -> u32;
    const TIME_ZONE_ID_STANDARD: u32 = 1;
    const TIME_ZONE_ID_DAYLIGHT: u32 = 2;

    let k32_p = system32_dll_path("kernel32.dll");
    let k32 = unsafe { LoadLibraryW(k32_p.as_ptr()) };
    if k32.is_null() {
        return 0;
    }
    let mut offset_secs = 0i64;
    if let Some(sym) = unsafe { GetProcAddress(k32, b"GetTimeZoneInformation\0".as_ptr()) } {
        let get_tzi: FnGetTimeZoneInformation = unsafe { std::mem::transmute(sym) };
        let mut tzi: TimeZoneInformation = unsafe { std::mem::zeroed() };
        let kind = unsafe { get_tzi(&mut tzi) };
        // Win32 defines `UTC = local + Bias`, so local offset from UTC is `-total_bias_mins * 60`.
        let total_bias_mins = if kind == TIME_ZONE_ID_DAYLIGHT {
            tzi.bias.saturating_add(tzi.daylight_bias)
        } else if kind == TIME_ZONE_ID_STANDARD {
            tzi.bias.saturating_add(tzi.standard_bias)
        } else {
            tzi.bias
        };
        offset_secs = -(total_bias_mins as i64) * 60;
    }
    unsafe { FreeLibrary(k32) };
    offset_secs
}
