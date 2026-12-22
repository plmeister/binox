//! String scanner and classifier for the Strings explorer.
//!
//! Scans a document through chunked random-access reads (so huge files are
//! never loaded whole) and extracts printable ASCII / UTF-8 and UTF-16LE/BE
//! runs. Each hit is tagged when it looks like a URL, file path, GUID, IP
//! address or timestamp, and can be searched for pointer references in the
//! file.

use std::collections::HashSet;

mod classify;
pub use classify::classify;

/// Encoding a string was found in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StringFormat {
    Ascii,
    Utf8,
    Utf16Le,
    Utf16Be,
}

impl StringFormat {
    pub fn label(self) -> &'static str {
        match self {
            StringFormat::Ascii => "ASCII",
            StringFormat::Utf8 => "UTF-8",
            StringFormat::Utf16Le => "UTF-16LE",
            StringFormat::Utf16Be => "UTF-16BE",
        }
    }

}

/// Semantic tag attached to a string by [`classify`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum StringTag {
    Url,
    FilePath,
    Guid,
    IpAddress,
    Timestamp,
}

impl StringTag {
    pub fn label(self) -> &'static str {
        match self {
            StringTag::Url => "URL",
            StringTag::FilePath => "PATH",
            StringTag::Guid => "GUID",
            StringTag::IpAddress => "IP",
            StringTag::Timestamp => "TIME",
        }
    }
}

/// One string found in the document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StringHit {
    /// File offset of the first byte of the string.
    pub offset: u64,
    /// Length in bytes as stored in the file (includes UTF-16 zero bytes).
    pub length: u64,
    pub format: StringFormat,
    pub value: String,
    pub tags: Vec<StringTag>,
}

/// A place in the file that looks like a pointer to a string.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PointerRef {
    pub offset: u64,
    pub width: u8,
    pub value: u64,
}

fn is_printable_ascii(byte: u8) -> bool {
    (0x20..=0x7E).contains(&byte)
}

/// Decode one printable UTF-8 scalar at the start of `bytes`, returning its
/// width. ASCII printable characters are handled by the caller.
fn utf8_scalar(bytes: &[u8]) -> Option<(char, usize)> {
    let first = *bytes.first()?;
    if first < 0x80 {
        return None;
    }
    let width = if first & 0xE0 == 0xC0 {
        2
    } else if first & 0xF0 == 0xE0 {
        3
    } else if first & 0xF8 == 0xF0 {
        4
    } else {
        return None;
    };
    let slice = bytes.get(..width)?;
    let text = std::str::from_utf8(slice).ok()?;
    let ch = text.chars().next()?;
    if ch.is_control() || ch == '\u{FFFD}' {
        return None;
    }
    Some((ch, width))
}

fn flush_utf8(
    buf: &[u8],
    start: usize,
    end: usize,
    base: u64,
    limit: u64,
    min_len: usize,
    utf8: bool,
    out: &mut Vec<StringHit>,
) {
    if end <= start || end - start < min_len {
        return;
    }
    let offset = base + start as u64;
    if offset >= limit {
        return;
    }
    let Ok(value) = std::str::from_utf8(&buf[start..end]) else {
        return;
    };
    let tags = classify(value);
    out.push(StringHit {
        offset,
        length: (end - start) as u64,
        format: if utf8 {
            StringFormat::Utf8
        } else {
            StringFormat::Ascii
        },
        value: value.to_string(),
        tags,
    });
}

fn scan_utf8_chunk(buf: &[u8], base: u64, limit: u64, min_len: usize, out: &mut Vec<StringHit>) {
    let mut run_start: Option<usize> = None;
    let mut utf8 = false;
    let mut i = 0;
    while i < buf.len() {
        let byte = buf[i];
        if is_printable_ascii(byte) {
            if run_start.is_none() {
                run_start = Some(i);
                utf8 = false;
            }
            i += 1;
            continue;
        }
        if let Some((_, width)) = utf8_scalar(&buf[i..]) {
            if run_start.is_none() {
                run_start = Some(i);
            }
            utf8 = true;
            i += width;
            continue;
        }
        if let Some(start) = run_start.take() {
            flush_utf8(buf, start, i, base, limit, min_len, utf8, out);
            utf8 = false;
        }
        i += 1;
    }
    if let Some(start) = run_start {
        flush_utf8(buf, start, buf.len(), base, limit, min_len, utf8, out);
    }
}

fn scan_utf16_chunk(
    buf: &[u8],
    base: u64,
    limit: u64,
    le: bool,
    min_len: usize,
    align: usize,
    out: &mut Vec<StringHit>,
) {
    let mut run_start: Option<usize> = None;
    let mut text = String::new();
    let mut i = align;
    while i + 2 <= buf.len() {
        let lo = buf[i];
        let hi = buf[i + 1];
        let printable = if le {
            hi == 0 && is_printable_ascii(lo)
        } else {
            lo == 0 && is_printable_ascii(hi)
        };
        if printable {
            if run_start.is_none() {
                run_start = Some(i);
            }
            text.push(if le { lo as char } else { hi as char });
        } else if let Some(start) = run_start.take() {
            push_utf16(&text, start, i, base, limit, min_len, le, out);
            text.clear();
        }
        i += 2;
    }
    if let Some(start) = run_start {
        push_utf16(&text, start, i, base, limit, min_len, le, out);
    }
}

#[allow(clippy::too_many_arguments)]
fn push_utf16(
    text: &str,
    start: usize,
    end: usize,
    base: u64,
    limit: u64,
    min_len: usize,
    le: bool,
    out: &mut Vec<StringHit>,
) {
    if text.chars().count() < min_len {
        return;
    }
    let offset = base + start as u64;
    if offset >= limit {
        return;
    }
    out.push(StringHit {
        offset,
        length: (end - start) as u64,
        format: if le {
            StringFormat::Utf16Le
        } else {
            StringFormat::Utf16Be
        },
        value: text.to_string(),
        tags: classify(text),
    });
}

const CHUNK: u64 = 1 << 20;
const OVERLAP: u64 = 4096;

/// Scan `len` bytes from `read` for strings of at least `min_len` characters.
pub fn scan(
    len: u64,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
    min_len: usize,
) -> Result<Vec<StringHit>, String> {
    let min_len = min_len.max(1);
    let mut out = Vec::new();
    let mut utf16 = Vec::new();
    let mut start = 0u64;
    while start < len {
        // Read a window with a little context before and after the owned
        // chunk. Strings straddling the boundary are therefore complete in
        // exactly one chunk: the chunk that owns their first byte.
        let head = start.saturating_sub(OVERLAP);
        let end_owned = (start + CHUNK).min(len);
        let tail = (end_owned + OVERLAP).min(len);
        let buf = read(head, (tail - head) as usize);
        if buf.is_empty() {
            break;
        }
        let mut chunk_hits = Vec::new();
        scan_utf8_chunk(&buf, head, tail, min_len, &mut chunk_hits);
        for align in [0usize, 1] {
            scan_utf16_chunk(&buf, head, tail, true, min_len, align, &mut chunk_hits);
            scan_utf16_chunk(&buf, head, tail, false, min_len, align, &mut chunk_hits);
        }
        for hit in chunk_hits {
            // `head` is always even, so the parity of the absolute offset is
            // the parity of the unit alignment inside the window.
            let in_chunk = hit.offset >= start && hit.offset < end_owned;
            if !in_chunk {
                continue;
            }
            if matches!(hit.format, StringFormat::Utf16Le | StringFormat::Utf16Be) {
                utf16.push(hit);
            } else {
                out.push(hit);
            }
        }
        start = end_owned;
        if buf.len() < (tail - head) as usize {
            break;
        }
    }
    let ascii = out.clone();
    out.extend(resolve_utf16(utf16, &ascii, min_len));
    out.sort_by_key(|hit| (hit.offset, hit.length));
    // A region can occasionally yield a UTF-8 and a UTF-16 hit at the same
    // offset; keep the longer one.
    let mut deduped: Vec<StringHit> = Vec::with_capacity(out.len());
    for hit in out {
        if let Some(last) = deduped.last_mut() {
            if last.offset == hit.offset && last.length < hit.length {
                *last = hit;
                continue;
            }
            if last.offset == hit.offset {
                continue;
            }
        }
        deduped.push(hit);
    }
    Ok(deduped)
}

/// Resolve overlapping UTF-16 candidates.
///
/// The raw bytes of a UTF-16 string are ambiguous: an aligned `LE` run is also
/// a valid `BE` run shifted by one byte, and the last printable byte of an
/// ASCII string plus its NUL terminator can be glued onto the front of an
/// unaligned run. Candidates that start inside an ASCII string are trimmed by
/// one UTF-16 unit first. For the remaining overlapping byte-order pair, the
/// longer run wins; ties prefer the even-aligned interpretation.
fn resolve_utf16(hits: Vec<StringHit>, ascii: &[StringHit], min_len: usize) -> Vec<StringHit> {
    let mut candidates = Vec::new();
    for mut hit in hits {
        // Trim characters that overlap an ASCII/UTF-8 run (ASCII last char +
        // NUL read as one UTF-16LE unit).
        let mut guard = 0;
        while hit.length >= 2 && guard < 4 {
            guard += 1;
            let pos = ascii.partition_point(|other| other.offset <= hit.offset);
            if pos == 0 {
                break;
            }
            let other = &ascii[pos - 1];
            let other_end = other.offset.saturating_add(other.length);
            if hit.offset >= other_end {
                break;
            }
            hit.offset += 2;
            hit.length -= 2;
            hit.value = hit.value.chars().skip(1).collect();
        }
        if hit.length == 0 || hit.value.chars().count() < min_len {
            continue;
        }
        hit.tags = classify(&hit.value);
        candidates.push(hit);
    }
    if candidates.is_empty() {
        return candidates;
    }
    candidates.sort_by_key(|hit| hit.offset);

    let score = |hit: &StringHit| (hit.length, hit.offset % 2 == 0);
    let mut kept = Vec::new();
    let mut iter = candidates.into_iter();
    let Some(mut best) = iter.next() else {
        return kept;
    };
    let mut cluster_end = best.offset.saturating_add(best.length);
    for hit in iter {
        if hit.offset >= cluster_end {
            kept.push(best);
            best = hit;
            cluster_end = best.offset.saturating_add(best.length);
            continue;
        }
        let hit_end = hit.offset.saturating_add(hit.length);
        cluster_end = cluster_end.max(hit_end);
        if score(&hit) > score(&best) {
            best = hit;
        }
    }
    kept.push(best);
    kept
}

/// Convenience wrapper operating on an in-memory byte slice.
#[cfg(test)]
pub fn scan_bytes(bytes: &[u8], min_len: usize) -> Vec<StringHit> {
    scan(bytes.len() as u64, &|offset, len| {
        let start = (offset as usize).min(bytes.len());
        let end = start.saturating_add(len).min(bytes.len());
        bytes[start..end].to_vec()
    }, min_len)
    .unwrap_or_default()
}

/// Find values embedded in the file as 32/64-bit little- or big-endian
/// integers — heuristic string references (pointers or offsets).
pub fn find_pointer_refs(
    len: u64,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
    values: &[u64],
    max_scan: u64,
) -> Vec<PointerRef> {
    let mut encodings: Vec<([u8; 8], u8, u64)> = Vec::new();
    let mut seen: HashSet<(u8, u64)> = HashSet::new();
    for &value in values {
        for width in [4u8, 8u8] {
            if width == 4 && value > u32::MAX as u64 {
                continue;
            }
            let le = value.to_le_bytes();
            let be = value.to_be_bytes();
            let mut le_key = [0u8; 8];
            le_key[..width as usize].copy_from_slice(&le[..width as usize]);
            let mut be_key = [0u8; 8];
            let w = width as usize;
            be_key[..w].copy_from_slice(&be[8 - w..]);
            if seen.insert((width, value)) {
                encodings.push((le_key, width, value));
                encodings.push((be_key, width, value));
            }
        }
    }
    if encodings.is_empty() {
        return Vec::new();
    }
    let mut refs = Vec::new();
    let scan_len = len.min(max_scan);
    let chunk = 1u64 << 20;
    let overlap = 8usize;
    let mut pos = 0u64;
    while pos < scan_len {
        let want = ((chunk + overlap as u64).min(scan_len - pos)) as usize;
        let buf = read(pos, want);
        if buf.is_empty() {
            break;
        }
        let owned = if want > overlap { want - overlap } else { want };
        for i in 0..owned {
            for (key, width, value) in &encodings {
                let w = *width as usize;
                if i + w <= buf.len() && buf[i..i + w] == key[..w] {
                    refs.push(PointerRef {
                        offset: pos + i as u64,
                        width: *width,
                        value: *value,
                    });
                }
            }
        }
        pos += owned as u64;
        if buf.len() < want {
            break;
        }
    }
    // Prefer the widest match when both a 32- and 64-bit value start at the
    // same offset, and drop 32-bit hits nested inside a 64-bit hit of the
    // same value (an 8-byte big-endian pointer contains the 4-byte encoding
    // shifted by four bytes).
    refs.sort_by_key(|r| (r.offset, std::cmp::Reverse(r.width)));
    let mut out: Vec<PointerRef> = Vec::with_capacity(refs.len());
    for reference in refs {
        if let Some(last) = out.last() {
            let nested = reference.width < last.width
                && reference.offset >= last.offset
                && reference.offset + reference.width as u64
                    <= last.offset + last.width as u64;
            if nested || reference.offset == last.offset {
                continue;
            }
        }
        out.push(reference);
    }
    out
}

#[cfg(test)]
mod tests;
