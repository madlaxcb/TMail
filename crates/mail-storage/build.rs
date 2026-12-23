//! Compiles SQLCipher's vendored LibTomCrypt C provider cleanly for both Linux and Windows MSVC.

fn main() {
    let dir = sqlcipher_src::source_dir();
    let inc = dir.join(sqlcipher_src::LIBTOMCRYPT_INCLUDE_DIR);

    let mut cfg = cc::Build::new();
    cfg.include(&inc)
        .define("LTC_SOURCE", None)
        .define("LTC_NO_ASM", None)
        .define("LTC_NO_TEST", None)
        .warnings(false);

    for rel in sqlcipher_src::LIBTOMCRYPT_SOURCES {
        let path = dir.join(rel);
        println!("cargo:rerun-if-changed={}", path.display());
        cfg.file(path);
    }
    println!("cargo:rerun-if-changed={}", inc.display());

    cfg.compile("tomcrypt");
}
