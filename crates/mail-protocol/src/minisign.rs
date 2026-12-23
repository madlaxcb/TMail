//! Pure-Rust `minisign`-compatible Ed25519 signature verification (`ring`).
//! Supports legacy pure Ed25519 (`Ed`) public keys and `.minisig` signatures.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ring::signature::{ED25519, UnparsedPublicKey};
use std::fs;
use std::path::Path;

pub const SIG_ALG_ED: [u8; 2] = *b"Ed";

/// Embedded Tmail release verification public key (`packaging/keys/tmail-release.pub`).
pub const EMBEDDED_RELEASE_PUBKEY: &str =
    include_str!("../../../packaging/keys/tmail-release.pub");

/// Parses a `minisign` public key string into `(key_id, ed25519_public_bytes)`.
pub fn parse_public_key_str(pub_key_text: &str) -> Result<([u8; 8], [u8; 32]), String> {
    let lines: Vec<&str> = pub_key_text.lines().collect();
    if lines.len() < 2 {
        return Err("invalid minisign public key format (< 2 lines)".to_owned());
    }
    let payload = B64
        .decode(lines[1].trim())
        .map_err(|e| format!("decode minisign public key failed: {e}"))?;
    if payload.len() != 42 || payload[0..2] != SIG_ALG_ED {
        return Err("invalid minisign Ed25519 public key payload".to_owned());
    }
    let mut key_id = [0u8; 8];
    key_id.copy_from_slice(&payload[2..10]);
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&payload[10..42]);
    Ok((key_id, pk))
}

/// Verifies `data` against a `minisign` `.minisig` payload using `pub_key_text`.
/// Returns the verified `trusted comment` suffix on success.
pub fn verify_minisig_bytes(
    pub_key_text: &str,
    sig_text: &str,
    data: &[u8],
) -> Result<String, String> {
    let (pub_key_id, pub_bytes) = parse_public_key_str(pub_key_text)?;
    let lines: Vec<&str> = sig_text.lines().collect();
    if lines.len() < 4 {
        return Err("invalid minisig format (< 4 lines)".to_owned());
    }
    let sig_raw = B64
        .decode(lines[1].trim())
        .map_err(|e| format!("decode minisig payload failed: {e}"))?;
    if sig_raw.len() != 74 || sig_raw[0..2] != SIG_ALG_ED {
        return Err("unsupported or malformed minisig header".to_owned());
    }
    if sig_raw[2..10] != pub_key_id {
        return Err("minisig key id does not match trusted public key".to_owned());
    }
    let sig_bytes = &sig_raw[10..74];
    let trusted_body = lines[2]
        .strip_prefix("trusted comment: ")
        .ok_or_else(|| "missing trusted comment line in minisig".to_owned())?;
    let global_sig = B64
        .decode(lines[3].trim())
        .map_err(|e| format!("decode minisig global signature failed: {e}"))?;

    let verifier = UnparsedPublicKey::new(&ED25519, &pub_bytes);
    verifier
        .verify(data, sig_bytes)
        .map_err(|_| "Ed25519 artifact signature verification failed".to_owned())?;

    let mut global_msg = Vec::with_capacity(64 + trusted_body.len());
    global_msg.extend_from_slice(sig_bytes);
    global_msg.extend_from_slice(trusted_body.as_bytes());
    verifier
        .verify(&global_msg, &global_sig)
        .map_err(|_| "Ed25519 global trusted comment signature failed".to_owned())?;

    Ok(trusted_body.to_owned())
}

/// Convenience helper verifying files on disk (`pub_path`, `file_path`, `sig_path`).
pub fn verify_minisig_files(
    pub_path: &Path,
    file_path: &Path,
    sig_path: &Path,
) -> Result<String, String> {
    let pub_text =
        fs::read_to_string(pub_path).map_err(|e| format!("read {}: {e}", pub_path.display()))?;
    let sig_text =
        fs::read_to_string(sig_path).map_err(|e| format!("read {}: {e}", sig_path.display()))?;
    let data = fs::read(file_path).map_err(|e| format!("read {}: {e}", file_path.display()))?;
    verify_minisig_bytes(&pub_text, &sig_text, &data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_release_pubkey_parses_with_expected_key_id() {
        let (key_id, pk) = parse_public_key_str(EMBEDDED_RELEASE_PUBKEY).expect("valid pubkey");
        let hex: String = key_id.iter().map(|b| format!("{b:02X}")).collect();
        assert_eq!(hex, "FE571AA803039183");
        assert_eq!(pk.len(), 32);
    }
}
