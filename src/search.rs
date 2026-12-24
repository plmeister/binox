//! Interactive search helpers shared by the console and GUI.
//!
//! Supports UTF-8 text, UTF-16 (little/big endian), raw hex byte patterns and
//! immediate integer encodings. Matching is performed against the logical
//! [`DocumentBuffer`], so edits/overlays are searched without materialising the
//! whole file.

use crate::buffer::DocumentBuffer;

/// Maximum number of matches returned by a single query.
pub const MAX_MATCHES: usize = 4096;

/// A pattern search requested by the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SearchMode {
    Text(String),
    Utf16Le(String),
    Utf16Be(String),
    /// Search UTF-16 with both byte orders and take the earliest hit.
    Utf16(String),
    Hex(Vec<u8>),
    Immediate {
        value: u64,
        /// 0 means "every natural width that can hold `value`".
        width: usize,
        big_endian: bool,
    },
}

impl SearchMode {
    /// Short label used in status lines and JSON output.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Text(_) => "text",
            Self::Utf16Le(_) => "utf16le",
            Self::Utf16Be(_) => "utf16be",
            Self::Utf16(_) => "utf16",
            Self::Hex(_) => "hex",
            Self::Immediate { .. } => "immediate",
        }
    }

    /// Byte needles to locate in the document.
    pub fn needles(&self) -> Result<Vec<Vec<u8>>, String> {
        let needles = match self {
            Self::Text(text) => {
                if text.is_empty() {
                    return Err("search text is empty".into());
                }
                vec![text.as_bytes().to_vec()]
            }
            Self::Utf16Le(text) => vec![encode_utf16(text, true)?],
            Self::Utf16Be(text) => vec![encode_utf16(text, false)?],
            Self::Utf16(text) => vec![encode_utf16(text, true)?, encode_utf16(text, false)?],
            Self::Hex(bytes) => {
                if bytes.is_empty() {
                    return Err("search hex pattern is empty".into());
                }
                vec![bytes.clone()]
            }
            Self::Immediate {
                value,
                width,
                big_endian,
            } => encode_immediate(*value, *width, *big_endian)?,
        };
        Ok(needles)
    }

    /// Description for non-JSON output.
    pub fn describe(&self) -> String {
        match self {
            Self::Text(text) => format!("text {:?}", text),
            Self::Utf16Le(text) | Self::Utf16Be(text) | Self::Utf16(text) => {
                format!("{} {:?}", self.label(), text)
            }
            Self::Hex(bytes) => format!(
                "hex {}",
                bytes
                    .iter()
                    .map(|byte| format!("{byte:02X}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
            Self::Immediate {
                value,
                width,
                big_endian,
            } => format!(
                "immediate {value:#x} ({} byte{}, {})",
                if *width == 0 { 8 } else { *width },
                if *width == 1 { "" } else { "s" },
                if *big_endian { "big-endian" } else { "little-endian" }
            ),
        }
    }
}

/// Encode text as UTF-16 bytes (without a BOM).
pub fn encode_utf16(text: &str, little_endian: bool) -> Result<Vec<u8>, String> {
    if text.is_empty() {
        return Err("search text is empty".into());
    }
    let mut out = Vec::with_capacity(text.len() * 2);
    for unit in text.encode_utf16() {
        let bytes = if little_endian {
            unit.to_le_bytes()
        } else {
            unit.to_be_bytes()
        };
        out.extend_from_slice(&bytes);
    }
    Ok(out)
}

/// Byte patterns for an immediate integer. With `width == 0`, every natural
/// width (1, 2, 4, 8 bytes) that can hold `value` is returned.
pub fn encode_immediate(value: u64, width: usize, big_endian: bool) -> Result<Vec<Vec<u8>>, String> {
    let widths: Vec<usize> = if width == 0 {
        [1usize, 2, 4, 8]
            .into_iter()
            .filter(|&bytes| bytes == 8 || value < (1u64 << (bytes * 8)))
            .collect()
    } else {
        if ![1usize, 2, 4, 8].contains(&width) {
            return Err(format!(
                "immediate width must be 1, 2, 4 or 8 bytes (got {width})"
            ));
        }
        vec![width]
    };
    let mut needles = Vec::new();
    for bytes in widths {
        if bytes < 8 && value >= (1u64 << (bytes * 8)) {
            return Err(format!(
                "value {value:#x} does not fit in {bytes} byte(s)"
            ));
        }
        let raw = value.to_le_bytes();
        let mut needle = raw[..bytes].to_vec();
        if big_endian {
            needle.reverse();
        }
        needles.push(needle);
    }
    Ok(needles)
}

/// Parse a single GUI find-query string.
///
/// Prefixes are `text:`, `utf16:`, `utf16le:`, `utf16be:`, `hex:` or `imm:`.
/// Unprefixed input keeps the historical hex-byte behaviour, falling back to
/// UTF-8 text when it is not a valid hex pattern.
pub fn parse_query(raw: &str) -> Result<SearchMode, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("Enter a search pattern".into());
    }
    if let Some(text) = raw.strip_prefix("text:") {
        return Ok(SearchMode::Text(unquote(text)));
    }
    if let Some(text) = raw.strip_prefix("utf16le:") {
        return Ok(SearchMode::Utf16Le(unquote(text)));
    }
    if let Some(text) = raw.strip_prefix("utf16be:") {
        return Ok(SearchMode::Utf16Be(unquote(text)));
    }
    if let Some(text) = raw.strip_prefix("utf16:") {
        return Ok(SearchMode::Utf16(unquote(text)));
    }
    if let Some(hex) = raw.strip_prefix("hex:") {
        return Ok(SearchMode::Hex(crate::util::parse_hex_pattern(hex)?));
    }
    if let Some(imm) = raw.strip_prefix("imm:") {
        let value = crate::util::parse_offset(imm)?;
        return Ok(SearchMode::Immediate {
            value,
            width: 0,
            big_endian: false,
        });
    }
    if let Ok(bytes) = crate::util::parse_hex_pattern(raw) {
        return Ok(SearchMode::Hex(bytes));
    }
    Ok(SearchMode::Text(unquote(raw)))
}

fn unquote(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        trimmed[1..trimmed.len() - 1].to_string()
    } else {
        trimmed.to_string()
    }
}

/// Locate every occurrence of any needle, sorted and deduplicated.
pub fn find_matches(
    buffer: &DocumentBuffer,
    needles: &[Vec<u8>],
    limit: usize,
) -> Vec<u64> {
    let limit = limit.max(1);
    let mut matches = Vec::new();
    for needle in needles {
        if needle.is_empty() {
            continue;
        }
        let mut from = 0u64;
        while matches.len() < limit {
            let Some(at) = buffer.find(needle, from) else {
                break;
            };
            matches.push(at);
            match at.checked_add(1) {
                Some(next) if next < buffer.len() => from = next,
                _ => break,
            }
        }
    }
    matches.sort_unstable();
    matches.dedup();
    matches.truncate(limit);
    matches
}

/// Locate the next match cycling from `from` (wrapping to the start), returning
/// `(offset, matched_length)`.
pub fn find_next(
    buffer: &DocumentBuffer,
    needles: &[Vec<u8>],
    from: u64,
) -> Option<(u64, usize)> {
    let len = buffer.len();
    if len == 0 {
        return None;
    }
    let mut best: Option<(u64, usize)> = None;
    for needle in needles {
        if needle.is_empty() || needle.len() as u64 > len {
            continue;
        }
        let hit = buffer.find(needle, from).or_else(|| {
            if from > 0 {
                buffer.find(needle, 0).filter(|&at| at < from)
            } else {
                None
            }
        });
        if let Some(at) = hit {
            let candidate = (at, needle.len());
            if best.is_none_or(|(best_at, _)| candidate.0 < best_at) {
                best = Some(candidate);
            }
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    fn buffer_with(data: &[u8]) -> DocumentBuffer {
        let mut buffer = DocumentBuffer::empty();
        buffer.insert(0, data).unwrap();
        buffer
    }

    #[test]
    fn finds_utf8_and_overlapping_hex_matches() {
        let buffer = buffer_with(b"alpha beta alpha");
        assert_eq!(
            find_matches(&buffer, &[b"alpha".to_vec()], 16),
            vec![0, 11]
        );
        let repeated = buffer_with(b"AAAA");
        assert_eq!(
            find_matches(&repeated, &[b"AA".to_vec()], 16),
            vec![0, 1, 2]
        );
    }

    #[test]
    fn encodes_and_finds_utf16_both_endian() {
        let le = encode_utf16("hi", true).unwrap();
        let be = encode_utf16("hi", false).unwrap();
        assert_eq!(le, [b'h', 0, b'i', 0]);
        assert_eq!(be, [0, b'h', 0, b'i']);
        let mut data = vec![0xCC; 4];
        data.extend_from_slice(&be);
        let buffer = buffer_with(&data);
        let needles = SearchMode::Utf16("hi".into()).needles().unwrap();
        assert_eq!(find_matches(&buffer, &needles, 8), vec![4]);
    }

    #[test]
    fn immediate_auto_widths_respect_value_range() {
        let needles = encode_immediate(0x1234, 0, false).unwrap();
        assert_eq!(needles, vec![vec![0x34, 0x12], vec![0x34, 0x12, 0, 0], vec![0x34, 0x12, 0, 0, 0, 0, 0, 0]]);
        let be = encode_immediate(0x1234, 2, true).unwrap();
        assert_eq!(be, vec![vec![0x12, 0x34]]);
        assert!(encode_immediate(0x1234, 1, false).is_err());
        assert!(encode_immediate(1, 3, false).is_err());
    }

    #[test]
    fn parse_query_handles_prefixes_and_text_fallback() {
        assert_eq!(parse_query("text:hi there").unwrap(), SearchMode::Text("hi there".into()));
        assert_eq!(parse_query("utf16:ok").unwrap(), SearchMode::Utf16("ok".into()));
        assert_eq!(parse_query("hex:DE AD").unwrap(), SearchMode::Hex(vec![0xDE, 0xAD]));
        assert_eq!(parse_query("DEAD").unwrap(), SearchMode::Hex(vec![0xDE, 0xAD]));
        assert_eq!(parse_query("hello world").unwrap(), SearchMode::Text("hello world".into()));
        assert!(parse_query("   ").is_err());
    }

    #[test]
    fn find_next_wraps() {
        let buffer = buffer_with(b"needle--needle");
        let needles = vec![b"needle".to_vec()];
        assert_eq!(find_next(&buffer, &needles, 4), Some((8, 6)));
        assert_eq!(find_next(&buffer, &needles, 9), Some((0, 6)));
        assert_eq!(find_next(&buffer, &needles, 0), Some((0, 6)));
    }
}
