//! Binary comparison presentation model (BIN-012).
//!
//! Wraps the byte-level diff from `inst-analysis` with section matching and
//! offset translation so the console and the Compare panel share one result.
//! Section matching is by name; files without parsed sections compare their
//! whole raw byte range as one `(raw file)` section.

use std::collections::BTreeMap;

use inst_analysis::{ByteChange, ByteChangeKind, diff_bytes};
use serde_json::{Value, json};

use crate::binary::{BinaryInfo, Section, raw_section};
use crate::buffer::DocumentBuffer;

/// Comparison state of one named section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SectionStatus {
    Identical,
    Modified,
    Added,
    Removed,
}

impl SectionStatus {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Identical => "identical",
            Self::Modified => "modified",
            Self::Added => "added",
            Self::Removed => "removed",
        }
    }
}

/// Comparison result for one section matched by name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SectionComparison {
    pub name: String,
    pub executable: bool,
    pub first_offset: Option<u64>,
    pub first_size: u64,
    pub first_address: Option<u64>,
    pub second_offset: Option<u64>,
    pub second_size: u64,
    pub second_address: Option<u64>,
    pub status: SectionStatus,
    pub changes: Vec<ByteChange>,
}

#[allow(dead_code)]
impl SectionComparison {
    pub fn is_identical(&self) -> bool {
        self.status == SectionStatus::Identical
    }

    fn to_json(&self) -> Value {
        json!({
            "name": self.name,
            "executable": self.executable,
            "status": self.status.label(),
            "first_offset": self.first_offset,
            "first_size": self.first_size,
            "first_address": self.first_address,
            "second_offset": self.second_offset,
            "second_size": self.second_size,
            "second_address": self.second_address,
            "changes": self.changes.iter().map(change_json).collect::<Vec<_>>(),
        })
    }
}

/// Complete comparison between two binaries or raw byte ranges.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BinaryComparison {
    pub first_label: String,
    pub first_len: u64,
    pub second_label: String,
    pub second_len: u64,
    /// Overall changed byte ranges in file-offset coordinates.
    pub changes: Vec<ByteChange>,
    pub sections: Vec<SectionComparison>,
}

impl BinaryComparison {
    pub fn is_identical(&self) -> bool {
        self.changes.is_empty()
            && self
                .sections
                .iter()
                .all(|section| section.status == SectionStatus::Identical)
    }

    /// Translate a file offset in the first document to the corresponding
    /// offset in the second (or reverse).
    #[allow(dead_code)]
    pub fn translate_offset(&self, offset: u64, from_first: bool) -> Option<u64> {
        inst_analysis::translate_offset(&self.changes, offset, from_first)
    }

    #[allow(dead_code)]
    pub fn section(&self, name: &str) -> Option<&SectionComparison> {
        self.sections.iter().find(|section| section.name == name)
    }

    pub fn to_json(&self) -> Value {
        json!({
            "command": "compare",
            "ok": true,
            "identical": self.is_identical(),
            "first": {
                "name": self.first_label,
                "size": self.first_len,
            },
            "second": {
                "name": self.second_label,
                "size": self.second_len,
            },
            "summary": {
                "changes": self.changes.len(),
                "sections": self.sections.len(),
                "modified_sections": self.sections.iter().filter(|section| section.status == SectionStatus::Modified).count(),
                "added_sections": self.sections.iter().filter(|section| section.status == SectionStatus::Added).count(),
                "removed_sections": self.sections.iter().filter(|section| section.status == SectionStatus::Removed).count(),
            },
            "changes": self.changes.iter().map(change_json).collect::<Vec<_>>(),
            "sections": self.sections.iter().map(SectionComparison::to_json).collect::<Vec<_>>(),
        })
    }
}

fn change_json(change: &ByteChange) -> Value {
    json!({
        "kind": change.kind.label(),
        "first_start": change.first_start,
        "first_len": change.first_len,
        "second_start": change.second_start,
        "second_len": change.second_len,
    })
}

/// Compare two in-memory byte ranges with optional parsed section metadata.
pub fn compare_bytes(
    first_label: &str,
    first: &[u8],
    first_info: Option<&BinaryInfo>,
    second_label: &str,
    second: &[u8],
    second_info: Option<&BinaryInfo>,
) -> BinaryComparison {
    let changes = diff_bytes(0, first, 0, second);
    let first_sections = sections_for(first_info, first.len() as u64);
    let second_sections = sections_for(second_info, second.len() as u64);

    let mut second_by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (index, section) in second_sections.iter().enumerate() {
        second_by_name
            .entry(section.name.clone())
            .or_default()
            .push(index);
    }
    let mut second_used = vec![false; second_sections.len()];
    let mut sections = Vec::new();

    fn slice_for(bytes: &[u8], offset: u64, size: u64) -> &[u8] {
        let Ok(offset) = usize::try_from(offset) else {
            return &[];
        };
        let Ok(size) = usize::try_from(size) else {
            return &[];
        };
        let start = offset.min(bytes.len());
        let end = start.saturating_add(size).min(bytes.len());
        &bytes[start..end]
    }

    for first_section in &first_sections {
        let matched = second_by_name
            .get(&first_section.name)
            .and_then(|indices| indices.iter().copied().find(|index| !second_used[*index]));
        let second_section = matched.map(|index| {
            second_used[index] = true;
            &second_sections[index]
        });
        let first_slice = slice_for(first, first_section.offset, first_section.size);
        let (changes, status) = match second_section {
            Some(second_section) => {
                let second_slice = slice_for(second, second_section.offset, second_section.size);
                let changes = diff_bytes(
                    first_section.offset,
                    first_slice,
                    second_section.offset,
                    second_slice,
                );
                let status = if changes.is_empty() {
                    SectionStatus::Identical
                } else {
                    SectionStatus::Modified
                };
                (changes, status)
            }
            None => (Vec::new(), SectionStatus::Removed),
        };
        sections.push(SectionComparison {
            name: first_section.name.clone(),
            executable: first_section.executable
                || second_section.is_some_and(|section| section.executable),
            first_offset: Some(first_section.offset),
            first_size: first_section.size,
            first_address: Some(first_section.address),
            second_offset: second_section.map(|section| section.offset),
            second_size: second_section.map(|section| section.size).unwrap_or(0),
            second_address: second_section.map(|section| section.address),
            status,
            changes,
        });
    }

    for (index, second_section) in second_sections.iter().enumerate() {
        if second_used[index] {
            continue;
        }
        sections.push(SectionComparison {
            name: second_section.name.clone(),
            executable: second_section.executable,
            first_offset: None,
            first_size: 0,
            first_address: None,
            second_offset: Some(second_section.offset),
            second_size: second_section.size,
            second_address: Some(second_section.address),
            status: SectionStatus::Added,
            changes: Vec::new(),
        });
    }

    BinaryComparison {
        first_label: first_label.to_string(),
        first_len: first.len() as u64,
        second_label: second_label.to_string(),
        second_len: second.len() as u64,
        changes,
        sections,
    }
}

fn sections_for(info: Option<&BinaryInfo>, len: u64) -> Vec<Section> {
    match info {
        Some(info) if !info.sections.is_empty() => info
            .sections
            .iter()
            .filter(|section| section.size > 0)
            .cloned()
            .collect(),
        _ => vec![raw_section(len)],
    }
}

/// Parse container metadata for a buffer, tolerating unsupported/raw files.
pub fn parse_buffer_info(buffer: &DocumentBuffer) -> Result<Option<BinaryInfo>, String> {
    let len = buffer.len();
    crate::binary::parse_file(len, &|offset, read_len| buffer.slice(offset, read_len))
}

/// Compare two open buffers using their current bytes and parsed metadata.
pub fn compare_buffers(
    first_label: &str,
    first: &DocumentBuffer,
    first_info: Option<&BinaryInfo>,
    second_label: &str,
    second: &DocumentBuffer,
    second_info: Option<&BinaryInfo>,
) -> BinaryComparison {
    let first_len = usize::try_from(first.len()).unwrap_or(usize::MAX);
    let second_len = usize::try_from(second.len()).unwrap_or(usize::MAX);
    let first_bytes = first.slice(0, first_len);
    let second_bytes = second.slice(0, second_len);
    compare_bytes(
        first_label,
        &first_bytes,
        first_info,
        second_label,
        &second_bytes,
        second_info,
    )
}

/// Human-readable summary used by text console output and the panel header.
pub fn summary_line(comparison: &BinaryComparison) -> String {
    if comparison.is_identical() {
        return format!(
            "Identical ({} bytes, {} sections)",
            comparison.first_len,
            comparison.sections.len()
        );
    }
    let modified = comparison
        .sections
        .iter()
        .filter(|section| section.status == SectionStatus::Modified)
        .count();
    let added = comparison
        .sections
        .iter()
        .filter(|section| section.status == SectionStatus::Added)
        .count();
    let removed = comparison
        .sections
        .iter()
        .filter(|section| section.status == SectionStatus::Removed)
        .count();
    format!(
        "{} changed range(s); {} section(s): {} modified, {} added, {} removed; sizes {} -> {} bytes",
        comparison.changes.len(),
        comparison.sections.len(),
        modified,
        added,
        removed,
        comparison.first_len,
        comparison.second_len
    )
}

/// Helper for describing a change row.
pub fn change_label(change: &ByteChange) -> String {
    let first = if change.first_len == 0 {
        format!("{:08X}+0", change.first_start)
    } else {
        format!("{:08X}..{:08X}", change.first_start, change.first_end())
    };
    let second = if change.second_len == 0 {
        format!("{:08X}+0", change.second_start)
    } else {
        format!("{:08X}..{:08X}", change.second_start, change.second_end())
    };
    match change.kind {
        ByteChangeKind::Insert => {
            format!("insert  {first} <- {second} ({} bytes)", change.second_len)
        }
        ByteChangeKind::Delete => format!("delete  {first} ({}) -> {second}", change.first_len),
        ByteChangeKind::Replace => format!(
            "replace {first} ({}) -> {second} ({})",
            change.first_len, change.second_len
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary::BinaryFormat;

    fn info_with_sections(sections: Vec<Section>) -> BinaryInfo {
        BinaryInfo {
            format: BinaryFormat::Elf64,
            sections,
            image_base: 0,
            entry: None,
            little_endian: true,
            symbols: Vec::new(),
            imports: Vec::new(),
            clr: None,
            java: None,
            dex: None,
            apk: None,
            pdb: None,
            wasm: None,
            dwarf: None,
            go_pclntab: None,
        }
    }

    fn section(name: &str, offset: u64, size: u64, executable: bool) -> Section {
        Section {
            name: name.into(),
            offset,
            size,
            address: 0x400000 + offset,
            executable,
        }
    }

    #[test]
    fn identical_buffers_compare_equal_and_sections_match() {
        let bytes = b"\x7fELF-identical-code-and-data";
        let info = info_with_sections(vec![
            section(".text", 0, 12, true),
            section(".data", 12, bytes.len() as u64 - 12, false),
        ]);
        let comparison = compare_bytes("a.bin", bytes, Some(&info), "b.bin", bytes, Some(&info));
        assert!(comparison.is_identical());
        assert_eq!(comparison.changes.len(), 0);
        assert_eq!(comparison.sections.len(), 2);
        assert!(
            comparison
                .sections
                .iter()
                .all(SectionComparison::is_identical)
        );
        assert_eq!(comparison.translate_offset(20, true), Some(20));
        assert_eq!(comparison.translate_offset(20, false), Some(20));
    }

    #[test]
    fn modified_executable_section_reports_changes_and_maps_navigation() {
        let mut first = vec![0u8; 64];
        first[0..4].copy_from_slice(b"HEAD");
        first[16..24].copy_from_slice(b"ORIGINAL");
        first[40..48].copy_from_slice(b"TAILDATA");
        let mut second = first.clone();
        second[16..24].copy_from_slice(b"12345678");
        let info = info_with_sections(vec![
            section(".text", 16, 24, true),
            section(".data", 40, 8, false),
        ]);
        let comparison = compare_bytes(
            "old.bin",
            &first,
            Some(&info),
            "new.bin",
            &second,
            Some(&info),
        );
        assert!(!comparison.is_identical());
        let text = comparison.section(".text").expect(".text matched");
        assert_eq!(text.status, SectionStatus::Modified);
        assert_eq!(text.changes.len(), 1);
        assert_eq!(text.changes[0].first_start, 16);
        assert_eq!(text.changes[0].first_len, 8);
        assert_eq!(text.changes[0].second_start, 16);
        assert_eq!(
            comparison.section(".data").unwrap().status,
            SectionStatus::Identical
        );
        // Navigation: offsets before/after a change translate, and the changed
        // hunk itself maps to its counterpart start.
        assert_eq!(comparison.translate_offset(0, true), Some(0));
        assert_eq!(comparison.translate_offset(16, true), Some(16));
        assert_eq!(comparison.translate_offset(48, true), Some(48));
        let json = comparison.to_json();
        assert_eq!(json["summary"]["modified_sections"], 1);
        assert_eq!(json["changes"][0]["kind"], "replace");
    }

    #[test]
    fn inserted_and_deleted_regions_shift_navigation_and_section_membership() {
        let first = b"ABCDEFGHIJ".to_vec();
        let mut second = b"ABCDE".to_vec();
        second.extend_from_slice(b"INSERTED");
        second.extend_from_slice(b"FGHIJ");
        let comparison = compare_bytes("a", &first, None, "b", &second, None);
        assert!(!comparison.is_identical());
        assert_eq!(comparison.changes.len(), 1);
        assert_eq!(comparison.changes[0].kind, ByteChangeKind::Insert);
        assert_eq!(comparison.changes[0].first_start, 5);
        assert_eq!(comparison.changes[0].first_len, 0);
        assert_eq!(comparison.changes[0].second_start, 5);
        assert_eq!(comparison.changes[0].second_len, 8);
        assert_eq!(comparison.translate_offset(5, true), Some(5));
        assert_eq!(comparison.translate_offset(6, true), Some(14));
        assert_eq!(comparison.translate_offset(14, false), Some(6));
        assert_eq!(
            comparison.section("(raw file)").unwrap().status,
            SectionStatus::Modified
        );

        let deleted = compare_bytes("b", &second, None, "a", &first, None);
        assert_eq!(deleted.changes[0].kind, ByteChangeKind::Delete);
        assert_eq!(deleted.changes[0].second_len, 0);
        assert_eq!(deleted.translate_offset(14, true), Some(6));
    }

    #[test]
    fn added_and_removed_sections_are_reported() {
        let bytes = vec![0u8; 32];
        let first_info = info_with_sections(vec![section(".text", 0, 16, true)]);
        let second_info = info_with_sections(vec![
            section(".text", 0, 16, true),
            section(".rodata", 16, 16, false),
        ]);
        let comparison = compare_bytes(
            "a",
            &bytes,
            Some(&first_info),
            "b",
            &bytes,
            Some(&second_info),
        );
        assert_eq!(
            comparison.section(".text").unwrap().status,
            SectionStatus::Identical
        );
        assert_eq!(
            comparison.section(".rodata").unwrap().status,
            SectionStatus::Added
        );
        assert!(!comparison.is_identical());

        let reversed = compare_bytes(
            "b",
            &bytes,
            Some(&second_info),
            "a",
            &bytes,
            Some(&first_info),
        );
        assert_eq!(
            reversed.section(".rodata").unwrap().status,
            SectionStatus::Removed
        );
        assert!(!reversed.is_identical());
    }
}
