//! Heuristic semantic classification for strings (URL, path, GUID, IP, time).

use super::StringTag;

fn is_hex(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_guid(text: &str) -> bool {
    let inner = text
        .strip_prefix('{')
        .and_then(|rest| rest.strip_suffix('}'))
        .unwrap_or(text);
    if inner.len() != 36 {
        return false;
    }
    for (ix, part) in inner.split('-').enumerate() {
        let want = match ix {
            0 => 8,
            1 | 2 | 3 => 4,
            4 => 12,
            _ => return false,
        };
        if part.len() != want || !is_hex(part) {
            return false;
        }
    }
    true
}

fn is_ipv4(text: &str) -> bool {
    let parts: Vec<&str> = text.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|part| {
            !part.is_empty()
                && part.len() <= 3
                && part.bytes().all(|b| b.is_ascii_digit())
                && part.parse::<u16>().is_ok_and(|value| value <= 255)
        })
}

fn is_ipv6(text: &str) -> bool {
    if text.matches(':').count() < 2 {
        return false;
    }
    if !text
        .bytes()
        .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
    {
        return false;
    }
    text.bytes().filter(|b| b.is_ascii_hexdigit()).count() >= 4
        && !text.starts_with(':')
        && !text.ends_with(':')
}

fn is_url(text: &str) -> bool {
    if text.chars().any(char::is_whitespace) {
        return false;
    }
    if let Some(pos) = text.find("://") {
        let scheme = &text[..pos];
        return !scheme.is_empty()
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
            && text.len() > pos + 3;
    }
    text.starts_with("www.") && text.len() > 5 && text.contains('.')
}

fn is_file_path(text: &str) -> bool {
    if text.chars().any(char::is_whitespace) || text.len() < 3 {
        return false;
    }
    if text.starts_with('/') {
        return text.bytes().any(|b| b.is_ascii_alphanumeric());
    }
    if text.starts_with("./") || text.starts_with("../") || text.starts_with("~/") {
        return true;
    }
    if text.starts_with("\\\\") {
        return true;
    }
    let bytes = text.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
    {
        return true;
    }
    text.contains('\\') && text.bytes().any(|b| b.is_ascii_alphanumeric())
}

fn is_timestamp(text: &str) -> bool {
    let bytes = text.as_bytes();
    let date_at = |sep: u8| -> bool {
        if bytes.len() < 10 {
            return false;
        }
        let shape = bytes[0..4].iter().all(|b| b.is_ascii_digit())
            && bytes[4] == sep
            && bytes[5..7].iter().all(|b| b.is_ascii_digit())
            && bytes[7] == sep
            && bytes[8..10].iter().all(|b| b.is_ascii_digit());
        if !shape {
            return false;
        }
        let month: u32 = text[5..7].parse().unwrap_or(0);
        let day: u32 = text[8..10].parse().unwrap_or(0);
        (1..=12).contains(&month) && (1..=31).contains(&day)
    };
    date_at(b'-') || date_at(b'/')
}

/// Return the semantic tags for a string value.
pub fn classify(value: &str) -> Vec<StringTag> {
    let mut tags = Vec::new();
    let url = is_url(value);
    if url {
        tags.push(StringTag::Url);
    }
    if !url && is_file_path(value) {
        tags.push(StringTag::FilePath);
    }
    if is_guid(value) {
        tags.push(StringTag::Guid);
    }
    if is_ipv4(value) || is_ipv6(value) {
        tags.push(StringTag::IpAddress);
    }
    if is_timestamp(value) {
        tags.push(StringTag::Timestamp);
    }
    tags
}
