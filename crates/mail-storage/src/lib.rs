//! Local encrypted mail storage: SQLCipher 4, contentless FTS5 with CJK Bigram,
//! per-object AEAD blob store, and mutually exclusive key management.

#![forbid(unsafe_code)]

pub mod backup_format;
pub mod blob_store;
pub mod credentials;
pub mod crypto;
pub mod db;
pub mod remote_image_cache;

/// Secret-protection backend for stored credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyringMode {
    /// Secret stored in the OS-provided keyring.
    OsKeyring,
    /// Secret wrapped by an Argon2id-derived master-password key.
    MasterPasswordArgon2id,
}

impl KeyringMode {
    /// True when switching to this mode requires purging the OS keyring entry.
    pub fn should_purge_os_keyring(&self) -> bool {
        matches!(self, KeyringMode::MasterPasswordArgon2id)
    }

    /// Enforce that only one secret-protection mechanism is active at a time.
    pub fn assert_mutually_exclusive(
        os_keyring_has_secret: bool,
        mode: KeyringMode,
    ) -> Result<(), &'static str> {
        if os_keyring_has_secret && mode.should_purge_os_keyring() {
            Err("OS keyring secret present while master-password mode selected; purge required")
        } else {
            Ok(())
        }
    }
}

/// Han unified ideograph range used for CJK tokenization.
fn is_han(ch: char) -> bool {
    ('\u{4E00}'..='\u{9FFF}').contains(&ch) || ('\u{3400}'..='\u{4DBF}').contains(&ch)
}

/// Tokenize `input` for search indexing.
///
/// ASCII alphanumeric runs become lowercased word tokens. Each Han character
/// yields a single-char token, and each adjacent Han pair within the same run
/// yields a 2-gram token. Any other character is a boundary.
pub fn cjk_bigram_tokens(input: &str) -> Vec<String> {
    let mut tokens: Vec<String> = Vec::new();
    let mut word = String::new();
    let mut prev_han: Option<char> = None;

    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() {
            word.push(ch.to_ascii_lowercase());
            prev_han = None;
            continue;
        }
        if !word.is_empty() {
            tokens.push(std::mem::take(&mut word));
        }
        if is_han(ch) {
            if let Some(prev) = prev_han {
                let mut bigram = String::with_capacity(8);
                bigram.push(prev);
                bigram.push(ch);
                tokens.push(bigram);
            }
            let mut single = String::with_capacity(4);
            single.push(ch);
            tokens.push(single);
            prev_han = Some(ch);
        } else {
            prev_han = None;
        }
    }
    if !word.is_empty() {
        tokens.push(word);
    }
    tokens
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn purge_only_for_master_password_mode() {
        assert!(!KeyringMode::OsKeyring.should_purge_os_keyring());
        assert!(KeyringMode::MasterPasswordArgon2id.should_purge_os_keyring());
    }

    #[test]
    fn compatible_combinations_are_ok() {
        assert_eq!(
            KeyringMode::assert_mutually_exclusive(true, KeyringMode::OsKeyring),
            Ok(())
        );
        assert_eq!(
            KeyringMode::assert_mutually_exclusive(false, KeyringMode::OsKeyring),
            Ok(())
        );
        assert_eq!(
            KeyringMode::assert_mutually_exclusive(false, KeyringMode::MasterPasswordArgon2id),
            Ok(())
        );
    }

    #[test]
    fn master_password_with_keyring_secret_conflicts() {
        assert!(KeyringMode::assert_mutually_exclusive(true, KeyringMode::MasterPasswordArgon2id).is_err());
    }

    #[test]
    fn ascii_words_are_lowercased() {
        assert_eq!(
            cjk_bigram_tokens("Hello World 42"),
            vec!["hello", "world", "42"]
        );
    }

    #[test]
    fn han_single_and_bigram_tokens() {
        assert_eq!(cjk_bigram_tokens("你好"), vec!["你", "你好", "好"]);
    }

    #[test]
    fn han_run_yields_sliding_bigrams() {
        assert_eq!(
            cjk_bigram_tokens("汉字检"),
            vec!["汉", "汉字", "字", "字检", "检"]
        );
    }

    #[test]
    fn boundary_blocks_bigram() {
        assert_eq!(cjk_bigram_tokens("中,文"), vec!["中", "文"]);
    }

    #[test]
    fn mixed_ascii_and_han() {
        assert_eq!(
            cjk_bigram_tokens("Email你好"),
            vec!["email", "你", "你好", "好"]
        );
    }

    #[test]
    fn non_han_is_boundary_only() {
        assert!(cjk_bigram_tokens("あいう -- !!").is_empty());
    }

    #[test]
    fn empty_input_yields_no_tokens() {
        assert!(cjk_bigram_tokens("").is_empty());
    }
}
