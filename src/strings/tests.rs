//! Tests for the string scanner, classifier and pointer-reference finder.

use super::*;

    #[test]
    fn scans_ascii_utf8_and_utf16() {
        let mut data = Vec::new();
        data.extend_from_slice(b"\x00\x01hello world\x02");
        data.extend_from_slice("caf\u{e9}".as_bytes());
        data.extend_from_slice(b"\x00\x00");
        while data.len() % 2 != 0 {
            data.push(0);
        }
        for unit in "wide string".encode_utf16() {
            data.extend_from_slice(&unit.to_le_bytes());
        }
        data.extend_from_slice(&[0, 0, 0, 0]);
        for unit in "big wide".encode_utf16() {
            data.extend_from_slice(&unit.to_be_bytes());
        }
        let hits = scan_bytes(&data, 4);
        assert!(hits
            .iter()
            .any(|h| h.value == "hello world" && h.format == StringFormat::Ascii));
        assert!(hits
            .iter()
            .any(|h| h.value == "caf\u{e9}" && h.format == StringFormat::Utf8));
        assert_eq!(
            hits.iter()
                .filter(|h| h.value == "wide string" && h.format == StringFormat::Utf16Le)
                .count(),
            1
        );
        assert_eq!(
            hits.iter()
                .filter(|h| h.value == "wide string")
                .count(),
            1,
            "byte-order duplicate should be removed: {hits:?}"
        );
        assert_eq!(
            hits.iter()
                .filter(|h| h.value == "big wide" && h.format == StringFormat::Utf16Be)
                .count(),
            1
        );
        assert_eq!(
            hits.iter().filter(|h| h.value == "big wide").count(),
            1,
            "byte-order duplicate should be removed: {hits:?}"
        );
    }

    #[test]
    fn no_bridged_or_suffix_duplicate_hits() {
        // ASCII text followed by a NUL and an unaligned UTF-16LE run.
        let mut data = b"utf8 text\x00".to_vec();
        while data.len() % 2 == 0 {
            data.push(0xAA);
        }
        for unit in "wide string".encode_utf16() {
            data.extend_from_slice(&unit.to_le_bytes());
        }
        data.extend_from_slice(&[0, 0]);
        let hits = scan_bytes(&data, 4);
        assert_eq!(
            hits.iter().filter(|h| h.value == "wide string").count(),
            1,
            "{hits:?}"
        );
        assert!(!hits.iter().any(|h| h.value.contains("twide")));
    }

    #[test]
    fn utf16_after_ascii_terminator_is_not_bridged() {
        // Last ASCII character + NUL is a valid UTF-16LE unit; the scanner
        // must trim it instead of reporting "twide string one" as BE.
        let mut data = b"utf8 text\x00".to_vec();
        for unit in "wide string".encode_utf16() {
            data.extend_from_slice(&unit.to_le_bytes());
        }
        data.extend_from_slice(&[0, 0]);
        let hits = scan_bytes(&data, 4);
        let wide: Vec<_> = hits.iter().filter(|h| h.value == "wide string").collect();
        assert_eq!(wide.len(), 1, "{hits:?}");
        assert_eq!(wide[0].offset, 10);
        assert_eq!(wide[0].format, StringFormat::Utf16Le);
        assert!(!hits.iter().any(|h| h.value.contains("twide")));
    }

    #[test]
    fn boundary_crossing_string_has_no_suffix_duplicate() {
        let mut data = vec![0u8; (1 << 20) + 64];
        let text = b"crossing-boundary!!";
        let at = (1 << 20) - 6;
        data[at..at + text.len()].copy_from_slice(text);
        let hits = scan_bytes(&data, 4);
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].value, "crossing-boundary!!");
        assert_eq!(hits[0].offset, at as u64);
    }

    #[test]
    fn respects_min_length() {
        let data = b"abc\x01defghij";
        let hits = scan_bytes(data, 4);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].value, "defghij");
        assert_eq!(hits[0].offset, 4);
        assert_eq!(hits[0].length, 7);
    }

    #[test]
    fn classifies_interesting_strings() {
        assert_eq!(classify("https://example.com/a?b=1"), vec![StringTag::Url]);
        assert_eq!(classify("/etc/passwd"), vec![StringTag::FilePath]);
        assert_eq!(
            classify("C:\\Windows\\System32\\cmd.exe"),
            vec![StringTag::FilePath]
        );
        assert_eq!(
            classify("{12345678-1234-ABCD-9876-abcdef012345}"),
            vec![StringTag::Guid]
        );
        assert_eq!(classify("192.168.1.20"), vec![StringTag::IpAddress]);
        assert_eq!(classify("2001:db8::1"), vec![StringTag::IpAddress]);
        assert_eq!(classify("2026-12-20"), vec![StringTag::Timestamp]);
        assert_eq!(classify("2026-12-20T10:15:00Z"), vec![StringTag::Timestamp]);
        assert!(classify("just some text").is_empty());
        assert!(classify("999.1.1.1").is_empty());
    }

    #[test]
    fn finds_pointer_references() {
        let mut data = vec![0xAAu8; 72];
        data[8..12].copy_from_slice(&0x1234u32.to_le_bytes());
        data[20..24].copy_from_slice(&0x1234u32.to_be_bytes());
        data[32..40].copy_from_slice(&0x1234u64.to_le_bytes());
        data[48..56].copy_from_slice(&0x1234u64.to_be_bytes());
        let refs = find_pointer_refs(
            data.len() as u64,
            &|offset, len| {
                let start = (offset as usize).min(data.len());
                let end = start.saturating_add(len).min(data.len());
                data[start..end].to_vec()
            },
            &[0x1234],
            1 << 20,
        );
        assert_eq!(refs.len(), 4, "{refs:?}");
        assert_eq!(refs[0].offset, 8);
        assert_eq!(refs[0].width, 4);
        assert_eq!(refs[1].offset, 20);
        assert_eq!(refs[2].offset, 32);
        assert_eq!(refs[2].width, 8);
        assert_eq!(refs[3].offset, 48);
        assert_eq!(refs[3].width, 8);
        assert!(refs
            .iter()
            .all(|r| !(r.offset == 52 && r.width == 4)));
    }
