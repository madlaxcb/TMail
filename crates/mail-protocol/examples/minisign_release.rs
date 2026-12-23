//! Pure-Rust `minisign`-compatible Ed25519 keygen/sign/verify utility using `ring`.
//! Format implements Minisign legacy (`Ed` = pure Ed25519) public keys and `.minisig` files.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use mail_protocol::minisign::{SIG_ALG_ED, verify_minisig_files};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("Usage: minisign_release <keygen|sign|verify> ...");
        std::process::exit(2);
    }
    let res = match args[0].as_str() {
        "keygen" => cmd_keygen(&args[1..]),
        "sign" => cmd_sign(&args[1..]),
        "verify" => cmd_verify(&args[1..]),
        other => Err(format!("unknown subcommand `{other}`")),
    };
    if let Err(err) = res {
        eprintln!("minisign_release error: {err}");
        std::process::exit(1);
    }
}

fn flag_val<'a>(args: &'a [String], flag: &str) -> Result<&'a str, String> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].as_str())
        .ok_or_else(|| format!("missing required flag `{flag}`"))
}

fn cmd_keygen(args: &[String]) -> Result<(), String> {
    let priv_path = PathBuf::from(flag_val(args, "--priv")?);
    let pub_path = PathBuf::from(flag_val(args, "--pub")?);

    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| "Ed25519 key generation failed".to_owned())?;
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|e| format!("parse generated pkcs8 failed: {e}"))?;

    let mut key_id = [0u8; 8];
    getrandom::fill(&mut key_id).map_err(|e| format!("getrandom key_id failed: {e}"))?;

    let mut pub_payload = Vec::with_capacity(42);
    pub_payload.extend_from_slice(&SIG_ALG_ED);
    pub_payload.extend_from_slice(&key_id);
    pub_payload.extend_from_slice(pair.public_key().as_ref());

    let key_id_hex = hex_upper(&key_id);
    let pub_text = format!(
        "untrusted comment: minisign public key {key_id_hex}\n{}\n",
        B64.encode(&pub_payload)
    );
    let priv_text = format!(
        "untrusted comment: tmail ring ed25519 secret key {key_id_hex}\n{}\n{}\n",
        hex_upper(&key_id),
        B64.encode(pkcs8.as_ref())
    );

    if let Some(parent) = priv_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir priv parent: {e}"))?;
    }
    if let Some(parent) = pub_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir pub parent: {e}"))?;
    }
    fs::write(&priv_path, priv_text).map_err(|e| format!("write priv key: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&priv_path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod 0600 priv key: {e}"))?;
    }
    fs::write(&pub_path, pub_text).map_err(|e| format!("write pub key: {e}"))?;
    println!("Generated minisign keypair id={key_id_hex} -> {}", pub_path.display());
    Ok(())
}

fn cmd_sign(args: &[String]) -> Result<(), String> {
    let priv_path = PathBuf::from(flag_val(args, "--priv")?);
    let file_path = PathBuf::from(flag_val(args, "--file")?);
    let sig_path = PathBuf::from(flag_val(args, "--sig")?);

    let (key_id, pair) = load_private_key(&priv_path)?;
    let data = fs::read(&file_path).map_err(|e| format!("read {}: {e}", file_path.display()))?;
    let sig = pair.sign(&data);

    let mut sig_payload = Vec::with_capacity(74);
    sig_payload.extend_from_slice(&SIG_ALG_ED);
    sig_payload.extend_from_slice(&key_id);
    sig_payload.extend_from_slice(sig.as_ref());

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let name = file_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("artifact");
    let trusted_body = format!("timestamp:{ts}\tfile:{name}");

    let mut global_msg = Vec::with_capacity(64 + trusted_body.len());
    global_msg.extend_from_slice(sig.as_ref());
    global_msg.extend_from_slice(trusted_body.as_bytes());
    let global_sig = pair.sign(&global_msg);

    let key_id_hex = hex_upper(&key_id);
    let out = format!(
        "untrusted comment: signature from tmail release key {key_id_hex}\n{}\ntrusted comment: {trusted_body}\n{}\n",
        B64.encode(&sig_payload),
        B64.encode(global_sig.as_ref())
    );
    fs::write(&sig_path, out).map_err(|e| format!("write {}: {e}", sig_path.display()))?;
    Ok(())
}

fn cmd_verify(args: &[String]) -> Result<(), String> {
    let pub_path = PathBuf::from(flag_val(args, "--pub")?);
    let file_path = PathBuf::from(flag_val(args, "--file")?);
    let sig_path = PathBuf::from(flag_val(args, "--sig")?);

    let trusted_body = verify_minisig_files(&pub_path, &file_path, &sig_path)?;
    println!("VERIFIED {} ({trusted_body})", file_path.display());
    Ok(())
}

fn load_private_key(path: &Path) -> Result<([u8; 8], Ed25519KeyPair), String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let lines: Vec<&str> = raw.lines().collect();
    if lines.len() < 3 {
        return Err("invalid secret key format".to_owned());
    }
    let key_id = parse_hex8(lines[1].trim())?;
    let pkcs8 = B64
        .decode(lines[2].trim())
        .map_err(|e| format!("decode pkcs8: {e}"))?;
    let pair =
        Ed25519KeyPair::from_pkcs8(&pkcs8).map_err(|e| format!("parse Ed25519 pkcs8: {e}"))?;
    Ok((key_id, pair))
}

fn hex_upper(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

fn parse_hex8(s: &str) -> Result<[u8; 8], String> {
    if s.len() != 16 {
        return Err("expected 16 hex chars for key_id".to_owned());
    }
    let mut out = [0u8; 8];
    for i in 0..8 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
            .map_err(|e| format!("invalid hex key_id: {e}"))?;
    }
    Ok(out)
}
