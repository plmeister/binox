//! Small formatting and parsing helpers shared by the panels.

use std::path::{Path, PathBuf};

/// Human-readable byte count using binary units.
pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if value >= 100.0 {
        format!("{value:.0} {}", UNITS[unit])
    } else if value >= 10.0 {
        format!("{value:.1} {}", UNITS[unit])
    } else {
        format!("{value:.2} {}", UNITS[unit])
    }
}

/// Format an offset as zero-padded hex with a `0x` prefix.
pub fn hex_offset(offset: u64) -> String {
    format!("0x{offset:08X}")
}

/// The final path component, falling back to the whole path.
pub fn display_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string_lossy().into_owned())
}

/// Expand a user-typed path: trims whitespace and surrounding quotes, expands
/// a leading `~`, and resolves relative paths against the current directory.
pub fn resolve_path(raw: &str) -> Result<PathBuf, String> {
    let mut text = raw.trim();
    if text.is_empty() {
        return Err("Enter a file path first".to_string());
    }
    if (text.starts_with('"') && text.ends_with('"') && text.len() >= 2)
        || (text.starts_with('\'') && text.ends_with('\'') && text.len() >= 2)
    {
        text = &text[1..text.len() - 1];
        text = text.trim();
        if text.is_empty() {
            return Err("Enter a file path first".to_string());
        }
    }
    let path = if text == "~" {
        PathBuf::from(std::env::var_os("HOME").ok_or("HOME is not set")?)
    } else if let Some(rest) = text.strip_prefix("~/") {
        let home = std::env::var_os("HOME").ok_or("HOME is not set")?;
        PathBuf::from(home).join(rest)
    } else {
        PathBuf::from(text)
    };
    if path.is_absolute() {
        Ok(path)
    } else {
        let cwd = std::env::current_dir().map_err(|err| format!("current directory: {err}"))?;
        Ok(cwd.join(path))
    }
}

/// Parse an offset typed by the user: decimal (`1024`) or hex (`0x400`,
/// `0X400`). Underscores are ignored.
pub fn parse_offset(raw: &str) -> Result<u64, String> {
    let text: String = raw
        .trim()
        .chars()
        .filter(|c| *c != '_' && !c.is_whitespace())
        .collect();
    if text.is_empty() {
        return Err("Enter an offset, e.g. 0x100 or 256".to_string());
    }
    let parsed = if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16)
    } else {
        text.parse::<u64>()
    };
    parsed.map_err(|_| format!("Invalid offset '{text}' (use decimal or 0x-prefixed hex)"))
}

/// Parse a byte pattern written as hex, e.g. `DE AD BE EF`, `deadbeef`, or
/// `0xDEADBEEF`.
pub fn parse_hex_pattern(raw: &str) -> Result<Vec<u8>, String> {
    let compact: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ',' && *c != '_' && *c != '-')
        .collect();
    let compact = compact
        .strip_prefix("0x")
        .or_else(|| compact.strip_prefix("0X"))
        .unwrap_or(&compact);
    if compact.is_empty() {
        return Err("Enter hex bytes, e.g. DE AD BE EF".to_string());
    }
    if !compact.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("Hex pattern may only contain 0-9 and A-F".to_string());
    }
    if compact.len() % 2 != 0 {
        return Err("Hex pattern needs an even number of digits (use 0A instead of A)".to_string());
    }
    let digits = compact.as_bytes();
    let mut bytes = Vec::with_capacity(digits.len() / 2);
    for pair in digits.chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16).unwrap() as u8;
        let lo = (pair[1] as char).to_digit(16).unwrap() as u8;
        bytes.push((hi << 4) | lo);
    }
    Ok(bytes)
}

/// Uppercase hex preview with a space between bytes and an ellipsis when
/// truncated.
#[cfg_attr(not(test), allow(dead_code))]
pub fn hex_preview(bytes: &[u8], max_bytes: usize) -> String {
    let shown = bytes.len().min(max_bytes);
    let mut out = String::with_capacity(shown * 3 + 4);
    for (ix, byte) in bytes[..shown].iter().enumerate() {
        if ix > 0 {
            out.push(' ');
        }
        out.push_str(&format!("{byte:02X}"));
    }
    if bytes.len() > shown {
        out.push_str(" …");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes() {
        assert_eq!(human_size(0), "0 B");
        assert_eq!(human_size(1023), "1023 B");
        assert_eq!(human_size(1024), "1.00 KiB");
        assert_eq!(human_size(1536), "1.50 KiB");
        assert_eq!(human_size(1024 * 1024), "1.00 MiB");
        assert_eq!(human_size(15 * 1024 * 1024 * 1024), "15.0 GiB");
    }

    #[test]
    fn offsets() {
        assert_eq!(parse_offset("0x10").unwrap(), 16);
        assert_eq!(parse_offset("0X1_000").unwrap(), 4096);
        assert_eq!(parse_offset(" 256 ").unwrap(), 256);
        assert!(parse_offset("0xZZ").is_err());
        assert!(parse_offset("").is_err());
        assert_eq!(hex_offset(0x1a), "0x0000001A");
    }

    #[test]
    fn patterns() {
        assert_eq!(parse_hex_pattern("DE AD BE EF").unwrap(), [0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(parse_hex_pattern("deadbeef").unwrap(), [0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(parse_hex_pattern("0xDEAD").unwrap(), [0xDE, 0xAD]);
        assert_eq!(parse_hex_pattern("de,ad").unwrap(), [0xDE, 0xAD]);
        assert!(parse_hex_pattern("DE A").is_err());
        assert!(parse_hex_pattern("").is_err());
        assert!(parse_hex_pattern("hello").is_err());
    }

    #[test]
    fn previews() {
        assert_eq!(hex_preview(&[0xDE, 0xAD, 0xBE], 8), "DE AD BE");
        assert_eq!(hex_preview(&[0xDE, 0xAD, 0xBE], 2), "DE AD …");
        assert_eq!(hex_preview(&[], 4), "");
    }

    #[test]
    fn path_resolution() {
        assert_eq!(resolve_path("/tmp/x").unwrap(), PathBuf::from("/tmp/x"));
        assert!(resolve_path("   ").is_err());
        assert!(resolve_path("").is_err());
        let rel = resolve_path("some-file.bin").unwrap();
        assert!(rel.is_absolute());
        assert!(rel.ends_with("some-file.bin"));
        let quoted = resolve_path(" \"/tmp/a b\" ").unwrap();
        assert_eq!(quoted, PathBuf::from("/tmp/a b"));
    }
}
