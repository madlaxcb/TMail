use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=../../packaging/windows/tmail.ico");
    println!("cargo:rerun-if-changed=../../crates/mail-protocol/src/updater.rs");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let ico_src = manifest_dir.join("../../packaging/windows/tmail.ico");
    if !ico_src.is_file() {
        panic!("missing Windows application icon: {}", ico_src.display());
    }

    let (maj, min, pat, ver_str) = read_app_version(&manifest_dir);
    let ico_dst = out_dir.join("tmail.ico");
    fs::copy(&ico_src, &ico_dst).expect("copy tmail.ico into OUT_DIR");

    // Resource ID 1 matches `gpui-pre-windows` `LoadImageW(module, PCWSTR(1), IMAGE_ICON, ...)`
    // and serves as the default Explorer / shortcut / Task Manager icon.
    let rc_content = format!(
        r#"1 ICON "tmail.ico"

1 VERSIONINFO
FILEVERSION {maj},{min},{pat},0
PRODUCTVERSION {maj},{min},{pat},0
FILEFLAGSMASK 0x3fL
FILEFLAGS 0x0L
FILEOS 0x40004L
FILETYPE 0x1L
FILESUBTYPE 0x0L
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904B0"
        BEGIN
            VALUE "CompanyName", "Tmail Project\0"
            VALUE "FileDescription", "Tmail\0"
            VALUE "FileVersion", "{ver_str}\0"
            VALUE "InternalName", "tmail-desktop\0"
            VALUE "OriginalFilename", "tmail-desktop.exe\0"
            VALUE "ProductName", "Tmail\0"
            VALUE "ProductVersion", "{ver_str}\0"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x0409, 1200
    END
END
"#
    );

    let rc_path = out_dir.join("tmail.rc");
    let res_path = out_dir.join("tmail.res");
    fs::write(&rc_path, rc_content).expect("write tmail.rc");

    let compiled_with_llvm_rc = Command::new("llvm-rc")
        .current_dir(&out_dir)
        .args(["/FO", "tmail.res", "tmail.rc"])
        .status()
        .is_ok_and(|s| s.success());

    if compiled_with_llvm_rc {
        println!("cargo:rustc-link-arg-bins={}", res_path.display());
        return;
    }

    let obj_path = out_dir.join("tmail_res.o");
    let compiled_with_windres = Command::new("x86_64-w64-mingw32-windres")
        .current_dir(&out_dir)
        .args(["-i", "tmail.rc", "-O", "coff", "-o", "tmail_res.o"])
        .status()
        .is_ok_and(|s| s.success());

    if compiled_with_windres {
        println!("cargo:rustc-link-arg-bins={}", obj_path.display());
        return;
    }

    panic!("neither `llvm-rc` nor `x86_64-w64-mingw32-windres` succeeded when compiling tmail.rc");
}

fn read_app_version(manifest_dir: &std::path::Path) -> (u32, u32, u32, String) {
    let updater_path = manifest_dir.join("../../crates/mail-protocol/src/updater.rs");
    let text = fs::read_to_string(&updater_path).unwrap_or_default();
    let ver = text
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("pub const CURRENT_APP_VERSION: &str = \"")
                .and_then(|rest| rest.strip_suffix("\";"))
        })
        .unwrap_or("0.1.0");
    let mut parts = ver
        .split(['.', '-'])
        .filter_map(|p| p.parse::<u32>().ok());
    let maj = parts.next().unwrap_or(0);
    let min = parts.next().unwrap_or(1);
    let pat = parts.next().unwrap_or(0);
    (maj, min, pat, ver.to_owned())
}
