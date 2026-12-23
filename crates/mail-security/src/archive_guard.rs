//! Quota-bounded pure-Rust ZIP / GZIP / OOXML container inspector.
//!
//! Guards against ZIP Bombs (declared size + live inflated byte cap + compression ratio),
//! deep recursive archives, Zip-Slip path traversal (`../` / absolute paths / NUL),
//! Bidi override characters inside archive member filenames, encrypted archives,
//! and embedded OOXML VBA macros (`vbaProject.bin` / `activeX/`).

use flate2::read::{DeflateDecoder, GzDecoder};
use flate2::Crc as Crc32Hasher;
use std::io::{Cursor, Read};

/// Resource caps enforced while inspecting untrusted archive containers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveLimits {
    pub max_entries: usize,
    pub max_depth: usize,
    pub max_compression_ratio: u64,
    pub max_total_uncompressed_bytes: u64,
    pub max_member_bytes: u64,
}

impl Default for ArchiveLimits {
    fn default() -> Self {
        Self {
            max_entries: 512,
            max_depth: 3,
            max_compression_ratio: 100,
            max_total_uncompressed_bytes: 64 * 1024 * 1024,
            max_member_bytes: 32 * 1024 * 1024,
        }
    }
}

/// Structured inspection outcome from [`inspect_archive_bytes`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveVerdict {
    Clean {
        entry_count: usize,
        total_uncompressed_bytes: u64,
        has_ooxml_macros: bool,
        macro_paths: Vec<String>,
    },
    EncryptedArchive {
        entry_name: String,
    },
    QuotaExceeded {
        reason: String,
    },
    PathTraversalOrBidi {
        entry_name: String,
        reason: String,
    },
    MalformedArchive {
        reason: String,
    },
}

/// Inspects ZIP, OOXML (`PK\x03\x04` / `PK\x05\x06`), or GZIP (`\x1F\x8B`) containers
/// without ever unpacking unbounded payloads into memory.
pub fn inspect_archive_bytes(bytes: &[u8], limits: &ArchiveLimits) -> ArchiveVerdict {
    inspect_recursive(bytes, limits, 1)
}

fn inspect_recursive(bytes: &[u8], limits: &ArchiveLimits, depth: usize) -> ArchiveVerdict {
    if depth > limits.max_depth {
        return ArchiveVerdict::QuotaExceeded {
            reason: format!("archive recursion depth {depth} exceeds limit {}", limits.max_depth),
        };
    }

    if bytes.starts_with(b"\x1F\x8B") {
        return inspect_gzip_stream(bytes, limits, depth);
    }
    if bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(b"PK\x07\x08")
    {
        return inspect_zip_container(bytes, limits, depth);
    }

    ArchiveVerdict::MalformedArchive {
        reason: "unsupported or unrecognized container magic bytes".to_owned(),
    }
}

fn inspect_gzip_stream(bytes: &[u8], limits: &ArchiveLimits, depth: usize) -> ArchiveVerdict {
    let mut decoder = GzDecoder::new(Cursor::new(bytes));
    let mut buf = [0u8; 8192];
    let mut total: u64 = 0;
    let mut has_nested_magic = false;
    let max_nested_capture: usize = 8 * 1024 * 1024;
    let mut sample_prefix = Vec::with_capacity(64 * 1024);

    loop {
        match decoder.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total = total.saturating_add(n as u64);
                if total > limits.max_total_uncompressed_bytes {
                    return ArchiveVerdict::QuotaExceeded {
                        reason: format!(
                            "GZIP stream exceeds {} byte limit",
                            limits.max_total_uncompressed_bytes
                        ),
                    };
                }
                let compressed_base = (bytes.len() as u64).max(16);
                let ratio = total / compressed_base;
                if total > 64 * 1024 && ratio > limits.max_compression_ratio {
                    return ArchiveVerdict::QuotaExceeded {
                        reason: format!(
                            "GZIP compression ratio {ratio}:1 exceeds {}:1 bomb guard",
                            limits.max_compression_ratio
                        ),
                    };
                }
                let cap = limits.max_member_bytes.min(max_nested_capture as u64) as usize;
                if sample_prefix.len() < cap {
                    let take = cap.saturating_sub(sample_prefix.len()).min(n);
                    sample_prefix.extend_from_slice(&buf[..take]);
                    if !has_nested_magic && sample_prefix.len() >= 2 {
                        has_nested_magic = looks_like_archive_magic(&sample_prefix);
                    }
                } else if has_nested_magic {
                    return ArchiveVerdict::QuotaExceeded {
                        reason: "nested archive inside GZIP exceeds 8 MiB recursive inspection limit"
                            .to_owned(),
                    };
                }
            }
            Err(e) => {
                return ArchiveVerdict::MalformedArchive {
                    reason: format!("corrupt GZIP stream: {e}"),
                };
            }
        }
    }

    let mut nested_macros = Vec::new();
    if looks_like_archive_magic(&sample_prefix) {
        match inspect_recursive(&sample_prefix, limits, depth + 1) {
            ArchiveVerdict::Clean {
                has_ooxml_macros,
                macro_paths,
                ..
            } => {
                if has_ooxml_macros {
                    nested_macros = macro_paths;
                }
            }
            non_clean => return non_clean,
        }
    }

    ArchiveVerdict::Clean {
        entry_count: 1,
        total_uncompressed_bytes: total,
        has_ooxml_macros: !nested_macros.is_empty(),
        macro_paths: nested_macros,
    }
}

fn inspect_zip_container(bytes: &[u8], limits: &ArchiveLimits, depth: usize) -> ArchiveVerdict {
    if bytes.starts_with(b"PK\x05\x06") && bytes.len() <= 64 {
        return ArchiveVerdict::Clean {
            entry_count: 0,
            total_uncompressed_bytes: 0,
            has_ooxml_macros: false,
            macro_paths: Vec::new(),
        };
    }

    // Parse Local File Headers sequentially (bounded by limits) AND cross-check EOCD if present.
    let mut offset = 0usize;
    let mut entry_count = 0usize;
    let mut total_uncompressed: u64 = 0;
    let mut macro_paths = Vec::new();
    let mut saw_local_or_eocd = false;

    while offset + 4 <= bytes.len() {
        let sig = &bytes[offset..offset + 4];
        if sig == b"PK\x01\x02" || sig == b"PK\x05\x06" {
            saw_local_or_eocd = true;
            break;
        }
        if sig != b"PK\x03\x04" {
            if entry_count == 0 {
                return ArchiveVerdict::MalformedArchive {
                    reason: "invalid ZIP local file header signature".to_owned(),
                };
            }
            break;
        }
        saw_local_or_eocd = true;
        if offset + 30 > bytes.len() {
            return ArchiveVerdict::MalformedArchive {
                reason: "truncated ZIP local header".to_owned(),
            };
        }

        entry_count += 1;
        if entry_count > limits.max_entries {
            return ArchiveVerdict::QuotaExceeded {
                reason: format!(
                    "ZIP entry count exceeded limit ({})",
                    limits.max_entries
                ),
            };
        }

        let flags = u16::from_le_bytes([bytes[offset + 6], bytes[offset + 7]]);
        let method = u16::from_le_bytes([bytes[offset + 8], bytes[offset + 9]]);
        let expected_crc = u32::from_le_bytes([
            bytes[offset + 14],
            bytes[offset + 15],
            bytes[offset + 16],
            bytes[offset + 17],
        ]);
        let comp_size = u32::from_le_bytes([
            bytes[offset + 18],
            bytes[offset + 19],
            bytes[offset + 20],
            bytes[offset + 21],
        ]) as u64;
        let declared_uncomp = u32::from_le_bytes([
            bytes[offset + 22],
            bytes[offset + 23],
            bytes[offset + 24],
            bytes[offset + 25],
        ]) as u64;
        let name_len = u16::from_le_bytes([bytes[offset + 26], bytes[offset + 27]]) as usize;
        let extra_len = u16::from_le_bytes([bytes[offset + 28], bytes[offset + 29]]) as usize;

        let name_start = offset + 30;
        let name_end = name_start.saturating_add(name_len);
        let data_start = name_end.saturating_add(extra_len);
        if data_start > bytes.len() {
            return ArchiveVerdict::MalformedArchive {
                reason: "ZIP entry filename/extra exceeds archive length".to_owned(),
            };
        }

        let name = String::from_utf8_lossy(&bytes[name_start..name_end]).into_owned();
        if let Some(reason) = validate_member_name(&name) {
            return ArchiveVerdict::PathTraversalOrBidi {
                entry_name: name,
                reason,
            };
        }

        if flags & 0x0001 != 0 {
            return ArchiveVerdict::EncryptedArchive { entry_name: name };
        }

        if is_ooxml_macro_member(&name) {
            macro_paths.push(name.clone());
        }

        if declared_uncomp > limits.max_member_bytes {
            return ArchiveVerdict::QuotaExceeded {
                reason: format!(
                    "ZIP member `{name}` declared uncompressed size {declared_uncomp} exceeds limit {}",
                    limits.max_member_bytes
                ),
            };
        }
        if total_uncompressed.saturating_add(declared_uncomp) > limits.max_total_uncompressed_bytes
        {
            return ArchiveVerdict::QuotaExceeded {
                reason: format!(
                    "ZIP total declared bytes exceeds {} limit",
                    limits.max_total_uncompressed_bytes
                ),
            };
        }

        // Handle data descriptor flag (bit 3) conservatively when compressed size is 0.
        if (flags & 0x0008) != 0 && comp_size == 0 {
            return ArchiveVerdict::MalformedArchive {
                reason: format!("ZIP entry `{name}` uses streaming data descriptor without size"),
            };
        }

        let Some(data_end) = data_start.checked_add(comp_size as usize) else {
            return ArchiveVerdict::QuotaExceeded {
                reason: "ZIP member size integer overflow".to_owned(),
            };
        };
        if data_end > bytes.len() {
            return ArchiveVerdict::MalformedArchive {
                reason: format!("ZIP entry `{name}` compressed payload truncated"),
            };
        }
        let payload = &bytes[data_start..data_end];

        const MAX_NESTED_CAPTURE_BYTES: usize = 8 * 1024 * 1024;
        let mut nested_probe: Option<Vec<u8>> = None;
        let remaining_total = limits
            .max_total_uncompressed_bytes
            .saturating_sub(total_uncompressed);
        let member_cap = limits.max_member_bytes.min(remaining_total);

        let actual_uncomp = match method {
            0 => {
                // Stored (uncompressed)
                if comp_size > member_cap {
                    return ArchiveVerdict::QuotaExceeded {
                        reason: format!("stored ZIP member `{name}` exceeds quota"),
                    };
                }
                let mut hasher = Crc32Hasher::new();
                hasher.update(payload);
                if expected_crc != 0 && hasher.sum() != expected_crc {
                    return ArchiveVerdict::MalformedArchive {
                        reason: format!("stored ZIP member `{name}` CRC32 mismatch"),
                    };
                }
                // Detect nested archives by magic bytes regardless of filename extension.
                if looks_like_archive_magic(payload) {
                    if payload.len() > MAX_NESTED_CAPTURE_BYTES {
                        return ArchiveVerdict::QuotaExceeded {
                            reason: format!(
                                "nested archive member `{name}` exceeds 8 MiB recursive inspection limit"
                            ),
                        };
                    }
                    nested_probe = Some(payload.to_vec());
                }
                payload.len() as u64
            }
            8 => {
                // Deflate: stream chunk-by-chunk with strict live ratio & byte ceiling.
                let mut decoder = DeflateDecoder::new(Cursor::new(payload));
                let mut chunk = [0u8; 8192];
                let mut inflated: u64 = 0;
                let mut hasher = Crc32Hasher::new();
                let mut magic_checked = false;
                let mut is_nested_magic = false;
                let mut head_probe = Vec::with_capacity(4);
                let mut nested_buf = Vec::new();
                loop {
                    match decoder.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            inflated = inflated.saturating_add(n as u64);
                            if inflated > member_cap {
                                return ArchiveVerdict::QuotaExceeded {
                                    reason: format!(
                                        "inflated ZIP member `{name}` exceeds {} byte limit",
                                        limits.max_member_bytes
                                    ),
                                };
                            }
                            let ratio = inflated / comp_size.max(16);
                            if inflated > 64 * 1024 && ratio > limits.max_compression_ratio {
                                return ArchiveVerdict::QuotaExceeded {
                                    reason: format!(
                                        "ZIP member `{name}` compression ratio {ratio}:1 exceeds {}:1",
                                        limits.max_compression_ratio
                                    ),
                                };
                            }
                            hasher.update(&chunk[..n]);
                            if !magic_checked {
                                let need = 4usize.saturating_sub(head_probe.len()).min(n);
                                head_probe.extend_from_slice(&chunk[..need]);
                                if head_probe.len() >= 2 && looks_like_archive_magic(&head_probe) {
                                    magic_checked = true;
                                    is_nested_magic = true;
                                    nested_buf.extend_from_slice(&head_probe);
                                    let rest = &chunk[need..n];
                                    if nested_buf.len().saturating_add(rest.len()) > MAX_NESTED_CAPTURE_BYTES {
                                        return ArchiveVerdict::QuotaExceeded {
                                            reason: format!(
                                                "nested archive member `{name}` exceeds 8 MiB recursive inspection limit"
                                            ),
                                        };
                                    }
                                    nested_buf.extend_from_slice(rest);
                                } else if head_probe.len() >= 4 {
                                    magic_checked = true;
                                }
                            } else if is_nested_magic {
                                if nested_buf.len().saturating_add(n) > MAX_NESTED_CAPTURE_BYTES {
                                    return ArchiveVerdict::QuotaExceeded {
                                        reason: format!(
                                            "nested archive member `{name}` exceeds 8 MiB recursive inspection limit"
                                        ),
                                    };
                                }
                                nested_buf.extend_from_slice(&chunk[..n]);
                            }
                        }
                        Err(e) => {
                            return ArchiveVerdict::MalformedArchive {
                                reason: format!("deflate error in `{name}`: {e}"),
                            };
                        }
                    }
                }
                if expected_crc != 0 && hasher.sum() != expected_crc {
                    return ArchiveVerdict::MalformedArchive {
                        reason: format!("deflated ZIP member `{name}` CRC32 mismatch"),
                    };
                }
                if is_nested_magic {
                    nested_probe = Some(nested_buf);
                }
                inflated
            }
            other => {
                return ArchiveVerdict::MalformedArchive {
                    reason: format!("unsupported ZIP compression method {other} in `{name}`"),
                };
            }
        };

        total_uncompressed = total_uncompressed.saturating_add(actual_uncomp);
        if total_uncompressed > limits.max_total_uncompressed_bytes {
            return ArchiveVerdict::QuotaExceeded {
                reason: "ZIP total inflated bytes exceed quota".to_owned(),
            };
        }

        if let Some(child_bytes) = nested_probe {
            match inspect_recursive(&child_bytes, limits, depth + 1) {
                ArchiveVerdict::Clean {
                    has_ooxml_macros,
                    macro_paths: child_macros,
                    ..
                } => {
                    if has_ooxml_macros {
                        macro_paths.extend(child_macros);
                    }
                }
                non_clean => return non_clean,
            }
        }

        offset = data_end;
    }

    // Also inspect Central Directory headers if present to catch mismatch tricks (e.g. encrypted flags only in CD).
    if let Some(cd_verdict) = scan_zip_central_directory(bytes, limits) {
        return cd_verdict;
    }

    if !saw_local_or_eocd {
        return ArchiveVerdict::MalformedArchive {
            reason: "no ZIP structures found".to_owned(),
        };
    }

    ArchiveVerdict::Clean {
        entry_count,
        total_uncompressed_bytes: total_uncompressed,
        has_ooxml_macros: !macro_paths.is_empty(),
        macro_paths,
    }
}

fn scan_zip_central_directory(bytes: &[u8], limits: &ArchiveLimits) -> Option<ArchiveVerdict> {
    let mut pos = 0usize;
    let mut cd_entries = 0usize;
    while let Some(rel) = bytes[pos..].windows(4).position(|w| w == b"PK\x01\x02") {
        let idx = pos + rel;
        if idx + 46 > bytes.len() {
            return Some(ArchiveVerdict::MalformedArchive {
                reason: "truncated ZIP central directory header".to_owned(),
            });
        }
        cd_entries += 1;
        if cd_entries > limits.max_entries {
            return Some(ArchiveVerdict::QuotaExceeded {
                reason: format!("ZIP central directory count exceeds {}", limits.max_entries),
            });
        }
        let flags = u16::from_le_bytes([bytes[idx + 8], bytes[idx + 9]]);
        let name_len = u16::from_le_bytes([bytes[idx + 28], bytes[idx + 29]]) as usize;
        let extra_len = u16::from_le_bytes([bytes[idx + 30], bytes[idx + 31]]) as usize;
        let comment_len = u16::from_le_bytes([bytes[idx + 32], bytes[idx + 33]]) as usize;
        let name_start = idx + 46;
        let name_end = name_start.saturating_add(name_len);
        if name_end > bytes.len() {
            return Some(ArchiveVerdict::MalformedArchive {
                reason: "ZIP central directory filename out of bounds".to_owned(),
            });
        }
        let name = String::from_utf8_lossy(&bytes[name_start..name_end]).into_owned();
        if let Some(reason) = validate_member_name(&name) {
            return Some(ArchiveVerdict::PathTraversalOrBidi {
                entry_name: name,
                reason,
            });
        }
        if flags & 0x0001 != 0 {
            return Some(ArchiveVerdict::EncryptedArchive { entry_name: name });
        }
        let next = name_end
            .saturating_add(extra_len)
            .saturating_add(comment_len);
        if next <= idx {
            break;
        }
        pos = next.min(bytes.len());
    }
    None
}

fn validate_member_name(name: &str) -> Option<String> {
    if name.contains('\0') {
        return Some("NUL byte in archive member path".to_owned());
    }
    if name.starts_with('/') || name.starts_with('\\') {
        return Some("absolute path in archive member".to_owned());
    }
    // Windows drive prefix e.g. C:\ or C:
    let bytes = name.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Some("drive-letter path in archive member".to_owned());
    }
    for seg in name.split(['/', '\\']) {
        if seg == ".." {
            return Some("parent directory traversal (`..`) in archive member".to_owned());
        }
    }
    if crate::contains_bidi_control(name) {
        return Some("Bidi override control character in archive member filename".to_owned());
    }
    None
}

fn is_ooxml_macro_member(name: &str) -> bool {
    let lower = name.to_ascii_lowercase().replace('\\', "/");
    lower.ends_with("vbaproject.bin")
        || lower.contains("/activex/")
        || lower.starts_with("activex/")
}

fn looks_like_archive_magic(bytes: &[u8]) -> bool {
    bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(b"\x1F\x8B")
}

/// Test & caller helper: builds a minimal valid stored/deflated ZIP archive in memory.
pub fn build_test_zip(entries: &[(&str, &[u8], bool, u16)]) -> Vec<u8> {
    use flate2::write::DeflateEncoder;
    use flate2::Compression;
    use std::io::Write as _;

    let mut out = Vec::new();
    let mut central = Vec::new();

    for (name, data, deflate, flags) in entries {
        let local_offset = out.len() as u32;
        let mut crc = Crc32Hasher::new();
        crc.update(data);
        let crc_val = crc.sum();

        let (method, compressed) = if *deflate {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::best());
            enc.write_all(data).unwrap();
            (8u16, enc.finish().unwrap())
        } else {
            (0u16, (*data).to_vec())
        };

        let name_bytes = name.as_bytes();
        // Local file header (30 bytes)
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc_val.to_le_bytes());
        out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&compressed);

        // Central directory header (46 bytes)
        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&flags.to_le_bytes());
        central.extend_from_slice(&method.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc_val.to_le_bytes());
        central.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&local_offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }

    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);

    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_ooxml_embedded_vba_macros() {
        let zip = build_test_zip(&[
            ("[Content_Types].xml", b"<Types/>", true, 0),
            ("word/document.xml", b"<w:document/>", true, 0),
            ("word/vbaProject.bin", b"\xD0\xCF\x11\xE0fake-vba", true, 0),
        ]);
        let verdict = inspect_archive_bytes(&zip, &ArchiveLimits::default());
        assert!(matches!(
            verdict,
            ArchiveVerdict::Clean {
                has_ooxml_macros: true,
                ..
            }
        ));
    }

    #[test]
    fn blocks_zip_bomb_ratio_without_oom() {
        let zeroes = vec![b'A'; 512 * 1024]; // Highly compressible -> > 500:1 deflate ratio
        let bomb = build_test_zip(&[("bomb.txt", &zeroes, true, 0)]);
        let verdict = inspect_archive_bytes(&bomb, &ArchiveLimits::default());
        assert!(
            matches!(verdict, ArchiveVerdict::QuotaExceeded { .. }),
            "expected QuotaExceeded, got {verdict:?}"
        );
    }

    #[test]
    fn blocks_deep_nested_zip_path_traversal_bidi_and_encrypted_zip() {
        let traversal = build_test_zip(&[("../../evil.exe", b"payload", false, 0)]);
        assert!(matches!(
            inspect_archive_bytes(&traversal, &ArchiveLimits::default()),
            ArchiveVerdict::PathTraversalOrBidi { .. }
        ));

        let bidi = build_test_zip(&[("invoice\u{202E}cod.exe", b"payload", false, 0)]);
        assert!(matches!(
            inspect_archive_bytes(&bidi, &ArchiveLimits::default()),
            ArchiveVerdict::PathTraversalOrBidi { .. }
        ));

        let encrypted = build_test_zip(&[("secret.bin", b"cipher", false, 0x0001)]);
        assert!(matches!(
            inspect_archive_bytes(&encrypted, &ArchiveLimits::default()),
            ArchiveVerdict::EncryptedArchive { .. }
        ));

        // 4 levels nested ZIP (> max_depth = 3)
        let l4 = build_test_zip(&[("leaf.txt", b"hi", false, 0)]);
        let l3 = build_test_zip(&[("l4.zip", &l4, false, 0)]);
        let l2 = build_test_zip(&[("l3.zip", &l3, false, 0)]);
        let l1 = build_test_zip(&[("l2.zip", &l2, false, 0)]);
        assert!(matches!(
            inspect_archive_bytes(&l1, &ArchiveLimits::default()),
            ArchiveVerdict::QuotaExceeded { .. }
        ));
    }

    #[test]
    fn detects_renamed_nested_archive_and_ooxml_macro_by_magic_bytes() {
        let l4 = build_test_zip(&[("leaf.txt", b"hi", false, 0)]);
        let l3 = build_test_zip(&[("inner.bin", &l4, false, 0)]);
        let l2 = build_test_zip(&[("blob.dat", &l3, true, 0)]);
        let l1 = build_test_zip(&[("cover.txt", &l2, false, 0)]);
        assert!(matches!(
            inspect_archive_bytes(&l1, &ArchiveLimits::default()),
            ArchiveVerdict::QuotaExceeded { .. }
        ));

        let macro_doc = build_test_zip(&[
            ("[Content_Types].xml", b"<Types/>", true, 0),
            ("word/vbaProject.bin", b"macro", true, 0),
        ]);
        let disguised = build_test_zip(&[("notes.dat", &macro_doc, true, 0)]);
        match inspect_archive_bytes(&disguised, &ArchiveLimits::default()) {
            ArchiveVerdict::Clean {
                has_ooxml_macros,
                macro_paths,
                ..
            } => {
                assert!(has_ooxml_macros);
                assert!(!macro_paths.is_empty());
            }
            other => panic!("expected macro detection, got {other:?}"),
        }
    }
}
