//! Magic-byte routing of mail attachments, archive/OOXML bomb defense, OS AV
//! orchestration (`MpCmdRun`/AMSI/`ClamAV`), quarantine redlines, and link/sender
//! anti-phishing inspection.

#![forbid(unsafe_code)]

pub mod archive_guard;
pub mod attachment_policy;
pub mod openpgp;
pub mod phishing;
pub mod scanner;
pub mod smime;
pub mod spam_filter;
pub mod url_guard;

/// Maximum buffer size (16 MiB) routed to Windows AMSI before falling back to `MpCmdRun`.
pub const AMSI_MAX_BYTES: usize = 16 * 1024 * 1024;

/// Scanner lane selected for an attachment from its leading magic bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScannerRoute {
    /// Archive/container or binary: hand to the unpacking + binary scanner.
    ContainerOrBinaryScanner,
    /// Printable text: scan on the AMSI text lane.
    TextAmsiLane,
    /// Empty input: nothing to scan; treat as unscanned/blocked.
    UnscannedOrBlocked,
}

/// High-level file family inferred from leading magic bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MagicFamily {
    Empty,
    ZipOrOoxml,
    Ole2,
    PeExecutable,
    ElfExecutable,
    MachOExecutable,
    Gzip,
    SevenZip,
    Rar,
    Tar,
    Pdf,
    RasterImage,
    HtmlOrSvg,
    PrintableText,
    UnknownBinary,
}

/// Full magic-byte + filename spoofing assessment for an attachment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MagicRouteAssessment {
    pub route: ScannerRoute,
    pub magic_family: MagicFamily,
    pub extension_mismatch: bool,
    pub double_extension: bool,
    pub has_bidi_override: bool,
    pub exceeds_amsi_size: bool,
    pub detail: String,
}

/// Leading signatures for container formats and executable binaries.
const CONTAINER_MAGICS: &[&[u8]] = &[
    b"PK\x03\x04",                    // ZIP / OOXML local file header
    b"PK\x05\x06",                    // ZIP empty archive (end of central directory)
    b"PK\x07\x08",                    // ZIP spanned marker
    b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", // OLE2 (legacy Office)
    b"MZ",                            // PE / DOS executable
    b"\x7FELF",                       // ELF executable
    b"\x1F\x8B",                      // GZIP
    b"7z\xBC\xAF\x27\x1C",            // 7-Zip
    b"Rar!\x1A\x07",                  // RAR v4/v5
];

/// Returns `true` if `s` contains any Unicode bidirectional override/isolate control codepoint.
pub fn contains_bidi_control(s: &str) -> bool {
    s.chars().any(|ch| {
        matches!(
            ch,
            '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{061C}'
        )
    })
}

/// Replaces bidirectional control codepoints with explicit bracketed tags (`⟨RLO⟩`, etc.).
pub fn visualize_bidi_controls(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\u{202A}' => out.push_str("⟨LRE⟩"),
            '\u{202B}' => out.push_str("⟨RLE⟩"),
            '\u{202C}' => out.push_str("⟨PDF⟩"),
            '\u{202D}' => out.push_str("⟨LRO⟩"),
            '\u{202E}' => out.push_str("⟨RLO⟩"),
            '\u{2066}' => out.push_str("⟨LRI⟩"),
            '\u{2067}' => out.push_str("⟨RLI⟩"),
            '\u{2068}' => out.push_str("⟨FSI⟩"),
            '\u{2069}' => out.push_str("⟨PDI⟩"),
            '\u{200E}' => out.push_str("⟨LRM⟩"),
            '\u{200F}' => out.push_str("⟨RLM⟩"),
            '\u{061C}' => out.push_str("⟨ALM⟩"),
            other => out.push(other),
        }
    }
    out
}

/// Returns `true` when the slice is valid UTF-8 with only printable
/// characters (line breaks, tabs, and carriage returns allowed).
fn is_printable_utf8(bytes: &[u8]) -> bool {
    let prefix = &bytes[..bytes.len().min(64 * 1024)];
    match std::str::from_utf8(prefix) {
        Ok(text) => text
            .chars()
            .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t')),
        Err(e) => {
            // If prefix ended inside a multi-byte char at the 64 KiB cap, allow valid prefix.
            if bytes.len() > prefix.len() && e.error_len().is_none() {
                std::str::from_utf8(&prefix[..e.valid_up_to()])
                    .is_ok_and(|t| t.chars().all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t')))
            } else {
                false
            }
        }
    }
}

/// Classifies the file family solely from its leading magic bytes (never extension).
pub fn detect_magic_family(bytes: &[u8]) -> MagicFamily {
    if bytes.is_empty() {
        return MagicFamily::Empty;
    }
    if bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(b"PK\x07\x08")
    {
        return MagicFamily::ZipOrOoxml;
    }
    if bytes.starts_with(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") {
        return MagicFamily::Ole2;
    }
    if bytes.starts_with(b"MZ") {
        return MagicFamily::PeExecutable;
    }
    if bytes.starts_with(b"\x7FELF") {
        return MagicFamily::ElfExecutable;
    }
    if bytes.starts_with(&[0xFE, 0xED, 0xFA, 0xCE])
        || bytes.starts_with(&[0xFE, 0xED, 0xFA, 0xCF])
        || bytes.starts_with(&[0xCF, 0xFA, 0xED, 0xFE])
        || bytes.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE])
    {
        return MagicFamily::MachOExecutable;
    }
    if bytes.starts_with(b"\x1F\x8B") {
        return MagicFamily::Gzip;
    }
    if bytes.starts_with(b"7z\xBC\xAF\x27\x1C") {
        return MagicFamily::SevenZip;
    }
    if bytes.starts_with(b"Rar!\x1A\x07") {
        return MagicFamily::Rar;
    }
    if bytes.len() > 262 && &bytes[257..262] == b"ustar" {
        return MagicFamily::Tar;
    }
    if bytes.starts_with(b"%PDF-") {
        return MagicFamily::Pdf;
    }
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n")
        || bytes.starts_with(b"\xFF\xD8\xFF")
        || bytes.starts_with(b"GIF87a")
        || bytes.starts_with(b"GIF89a")
        || (bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP")
    {
        return MagicFamily::RasterImage;
    }
    if looks_like_html_or_svg(bytes) {
        return MagicFamily::HtmlOrSvg;
    }
    if is_printable_utf8(bytes) {
        MagicFamily::PrintableText
    } else {
        MagicFamily::UnknownBinary
    }
}

fn looks_like_html_or_svg(bytes: &[u8]) -> bool {
    let prefix = &bytes[..bytes.len().min(2048)];
    let Ok(text) = std::str::from_utf8(prefix) else {
        return false;
    };
    let lower = text.trim_start_matches('\u{FEFF}').trim_start().to_ascii_lowercase();
    lower.starts_with("<!doctype html")
        || lower.starts_with("<html")
        || lower.starts_with("<svg")
        || (lower.starts_with("<?xml") && lower.contains("<svg"))
}

/// Routes an attachment by its leading magic bytes.
///
/// Empty input is blocked; known container/binary signatures, files > 16 MiB,
/// and non-printable bytes go to the container-or-binary scanner; printable
/// UTF-8 text `<= 16 MiB` goes to the AMSI text lane.
pub fn route_by_magic_bytes(magic: &[u8]) -> ScannerRoute {
    if magic.is_empty() {
        return ScannerRoute::UnscannedOrBlocked;
    }
    if magic.len() > AMSI_MAX_BYTES {
        return ScannerRoute::ContainerOrBinaryScanner;
    }
    if CONTAINER_MAGICS
        .iter()
        .copied()
        .any(|sig| magic.starts_with(sig))
    {
        return ScannerRoute::ContainerOrBinaryScanner;
    }
    match detect_magic_family(magic) {
        MagicFamily::Empty => ScannerRoute::UnscannedOrBlocked,
        MagicFamily::PrintableText | MagicFamily::HtmlOrSvg => {
            if is_printable_utf8(magic) {
                ScannerRoute::TextAmsiLane
            } else {
                ScannerRoute::ContainerOrBinaryScanner
            }
        }
        _ => ScannerRoute::ContainerOrBinaryScanner,
    }
}

/// Performs magic-byte routing plus filename/magic spoofing checks (`extension_mismatch`,
/// dangerous double extension, and Unicode Bidi/RTL filename override).
pub fn route_attachment(filename: &str, bytes: &[u8]) -> MagicRouteAssessment {
    let route = route_by_magic_bytes(bytes);
    let magic_family = detect_magic_family(bytes);
    let has_bidi_override = contains_bidi_control(filename);
    let exceeds_amsi_size = bytes.len() > AMSI_MAX_BYTES;
    let double_extension = has_dangerous_double_extension(filename);
    let extension_mismatch = check_extension_magic_mismatch(filename, magic_family);

    let mut reasons = Vec::new();
    if has_bidi_override {
        reasons.push("Bidi/RTL control override in filename".to_owned());
    }
    if double_extension {
        reasons.push("Dangerous decoy double extension".to_owned());
    }
    if extension_mismatch {
        reasons.push(format!("Filename extension disagrees with {:?}", magic_family));
    }
    if exceeds_amsi_size {
        reasons.push("Exceeds 16 MiB AMSI cap -> routed to binary scanner".to_owned());
    }
    if reasons.is_empty() {
        reasons.push(format!("Magic={:?}, Route={:?}", magic_family, route));
    }

    MagicRouteAssessment {
        route,
        magic_family,
        extension_mismatch,
        double_extension,
        has_bidi_override,
        exceeds_amsi_size,
        detail: reasons.join("; "),
    }
}

/// Infers canonical MIME type from magic-byte routing first, then file extension.
pub fn infer_local_attachment_mime(filename: &str, bytes: &[u8]) -> &'static str {
    let lower = filename.to_ascii_lowercase();
    if bytes.starts_with(b"\xFF\xD8\xFF") {
        return "image/jpeg";
    }
    if bytes.starts_with(b"\x89PNG\r\n\x1A\n") {
        return "image/png";
    }
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return "image/webp";
    }
    if bytes.starts_with(b"GIF8") {
        return "image/gif";
    }
    match detect_magic_family(bytes) {
        MagicFamily::Pdf => "application/pdf",
        MagicFamily::ZipOrOoxml => {
            if lower.ends_with(".docx") {
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            } else if lower.ends_with(".xlsx") {
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
            } else {
                "application/zip"
            }
        }
        MagicFamily::HtmlOrSvg => {
            if lower.ends_with(".svg") {
                "image/svg+xml"
            } else {
                "text/html"
            }
        }
        MagicFamily::PrintableText => {
            if lower.ends_with(".json") {
                "application/json"
            } else if lower.ends_with(".csv") {
                "text/csv"
            } else if lower.ends_with(".eml") {
                "message/rfc822"
            } else {
                "text/plain"
            }
        }
        _ => "application/octet-stream",
    }
}

fn has_dangerous_double_extension(filename: &str) -> bool {
    let parts: Vec<String> = filename
        .trim()
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .split('.')
        .map(|p| p.to_ascii_lowercase())
        .collect();
    if parts.len() < 3 {
        return false;
    }
    let final_ext = parts.last().map(String::as_str).unwrap_or("");
    let prev_ext = parts.get(parts.len() - 2).map(String::as_str).unwrap_or("");
    let dangerous_exec = [
        "exe", "scr", "bat", "cmd", "ps1", "vbs", "js", "jse", "hta", "msi", "com", "pif", "sh",
    ];
    let decoy_doc = [
        "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "png", "jpg", "jpeg", "zip",
    ];
    dangerous_exec.contains(&final_ext) && decoy_doc.contains(&prev_ext)
}

fn check_extension_magic_mismatch(filename: &str, magic: MagicFamily) -> bool {
    if magic == MagicFamily::Empty {
        return false;
    }
    let ext = filename
        .trim()
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "pdf" => magic != MagicFamily::Pdf,
        "txt" | "csv" | "log" | "json" | "md" => {
            !matches!(magic, MagicFamily::PrintableText | MagicFamily::HtmlOrSvg)
        }
        "png" | "jpg" | "jpeg" | "gif" | "webp" => magic != MagicFamily::RasterImage,
        "zip" | "docx" | "xlsx" | "pptx" | "docm" | "xlsm" => {
            !matches!(magic, MagicFamily::ZipOrOoxml | MagicFamily::Ole2)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn docx_zip_magic_routes_to_container_scanner() {
        let mut magic = b"PK\x03\x04".to_vec();
        magic.extend_from_slice(&[0x14, 0x00, 0x06, 0x00]);
        assert_eq!(
            route_by_magic_bytes(&magic),
            ScannerRoute::ContainerOrBinaryScanner
        );
    }

    #[test]
    fn empty_zip_archive_magic_routes_to_container_scanner() {
        assert_eq!(
            route_by_magic_bytes(b"PK\x05\x06"),
            ScannerRoute::ContainerOrBinaryScanner
        );
    }

    #[test]
    fn ole2_magic_routes_to_container_scanner() {
        assert_eq!(
            route_by_magic_bytes(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"),
            ScannerRoute::ContainerOrBinaryScanner
        );
    }

    #[test]
    fn pe_magic_routes_to_container_scanner() {
        assert_eq!(
            route_by_magic_bytes(b"MZ\x90\x00\x03"),
            ScannerRoute::ContainerOrBinaryScanner
        );
    }

    #[test]
    fn elf_magic_routes_to_container_scanner() {
        assert_eq!(
            route_by_magic_bytes(b"\x7FELF\x02\x01\x01\x00"),
            ScannerRoute::ContainerOrBinaryScanner
        );
    }

    #[test]
    fn gzip_and_7z_magics_route_to_container_scanner() {
        assert_eq!(
            route_by_magic_bytes(b"\x1F\x8B\x08\x00"),
            ScannerRoute::ContainerOrBinaryScanner
        );
        assert_eq!(
            route_by_magic_bytes(b"7z\xBC\xAF\x27\x1C"),
            ScannerRoute::ContainerOrBinaryScanner
        );
    }

    #[test]
    fn empty_input_is_unscanned_or_blocked() {
        assert_eq!(route_by_magic_bytes(&[]), ScannerRoute::UnscannedOrBlocked);
    }

    #[test]
    fn plain_text_script_routes_to_text_amsi_lane() {
        let script = b"Write-Host 'quarterly report attached'\n";
        assert_eq!(route_by_magic_bytes(script), ScannerRoute::TextAmsiLane);
    }

    #[test]
    fn other_binary_routes_to_container_scanner() {
        assert_eq!(
            route_by_magic_bytes(&[0x00, 0x01, 0xFF, 0xFE]),
            ScannerRoute::ContainerOrBinaryScanner
        );
    }

    #[test]
    fn detects_large_text_over_16mb_and_extension_mismatch_and_bidi() {
        let big = vec![b'A'; AMSI_MAX_BYTES + 1];
        let assess_big = route_attachment("big.txt", &big);
        assert_eq!(assess_big.route, ScannerRoute::ContainerOrBinaryScanner);
        assert!(assess_big.exceeds_amsi_size);

        let spoof_pe = route_attachment("invoice.pdf", b"MZ\x90\x00fake-pe");
        assert!(spoof_pe.extension_mismatch);
        assert_eq!(spoof_pe.route, ScannerRoute::ContainerOrBinaryScanner);

        let dbl = route_attachment("statement.pdf.exe", b"MZ\x90\x00");
        assert!(dbl.double_extension);

        let bidi = route_attachment("invoice_gp\u{202E}cod.exe", b"MZ");
        assert!(bidi.has_bidi_override);
        assert!(visualize_bidi_controls("a\u{202E}b").contains("⟨RLO⟩"));
    }
}
