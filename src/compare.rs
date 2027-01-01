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

/// Semantic changes between two parsed binaries: named functions, imports
/// and strings rather than raw file offsets and sections.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SemanticComparison {
    pub functions_added: Vec<String>,
    pub functions_removed: Vec<String>,
    pub functions_changed: Vec<String>,
    pub imports_added: Vec<String>,
    pub imports_removed: Vec<String>,
    pub strings_added: usize,
    pub strings_removed: usize,
    pub string_samples_added: Vec<String>,
    pub string_samples_removed: Vec<String>,
}

impl SemanticComparison {
    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.functions_added.is_empty()
            && self.functions_removed.is_empty()
            && self.functions_changed.is_empty()
            && self.imports_added.is_empty()
            && self.imports_removed.is_empty()
            && self.strings_added == 0
            && self.strings_removed == 0
    }

    pub fn to_json(&self) -> Value {
        json!({
            "functions_added": self.functions_added,
            "functions_removed": self.functions_removed,
            "functions_changed": self.functions_changed,
            "imports_added": self.imports_added,
            "imports_removed": self.imports_removed,
            "strings_added": self.strings_added,
            "strings_removed": self.strings_removed,
            "string_samples_added": self.string_samples_added,
            "string_samples_removed": self.string_samples_removed,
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
    /// Present when at least one side parsed as a supported binary.
    pub semantic: Option<SemanticComparison>,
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
            "semantic": self.semantic.as_ref().map(SemanticComparison::to_json),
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
                if first_section.nobits || second_section.nobits {
                    // Zero-filled sections share no file-backed content; their
                    // metadata is compared elsewhere and they never produce
                    // bogus content changes.
                    (Vec::new(), SectionStatus::Identical)
                } else {
                    let second_slice =
                        slice_for(second, second_section.offset, second_section.size);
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

    let semantic = if first_info.is_some() || second_info.is_some() {
        Some(compare_semantics(first, first_info, second, second_info))
    } else {
        None
    };

    BinaryComparison {
        first_label: first_label.to_string(),
        first_len: first.len() as u64,
        second_label: second_label.to_string(),
        second_len: second.len() as u64,
        changes,
        sections,
        semantic,
    }
}

fn sections_for(info: Option<&BinaryInfo>, len: u64) -> Vec<Section> {
    match info {
        Some(info) if !info.sections.is_empty() => info
            .sections
            .iter()
            .filter(|section| section.size > 0 && !section.nobits)
            .cloned()
            .collect(),
        _ => vec![raw_section(len)],
    }
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in bytes {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FunctionFingerprint {
    size: u64,
    hash: u64,
}

fn function_fingerprints(
    info: Option<&BinaryInfo>,
    bytes: &[u8],
) -> BTreeMap<String, FunctionFingerprint> {
    let Some(info) = info else {
        return BTreeMap::new();
    };
    let mut map = BTreeMap::new();
    for symbol in &info.symbols {
        if symbol.kind != crate::binary::SymbolKind::Function {
            continue;
        }
        let name = symbol.display_name().to_string();
        if name.is_empty() || symbol.name.starts_with("sub_") {
            continue;
        }
        let mut hash = 0u64;
        if symbol.size > 0
            && let Some(offset) = info.address_to_offset(symbol.address)
        {
            let start = offset as usize;
            let end = start
                .saturating_add(symbol.size.min(8 * 1024 * 1024) as usize)
                .min(bytes.len());
            if start < end {
                hash = fnv1a(&bytes[start..end]);
            }
        }
        map.entry(name).or_insert(FunctionFingerprint {
            size: symbol.size,
            hash,
        });
    }
    map
}

fn import_keys(info: Option<&BinaryInfo>) -> std::collections::BTreeSet<String> {
    let Some(info) = info else {
        return std::collections::BTreeSet::new();
    };
    info.imports
        .iter()
        .map(|import| {
            let name = import.display_name().to_string();
            match import.library.as_deref() {
                Some(lib) if !lib.is_empty() => format!("{lib}!{name}"),
                _ => name,
            }
        })
        .collect()
}

fn string_values(bytes: &[u8]) -> std::collections::BTreeSet<String> {
    let len = bytes.len() as u64;
    let hits = crate::strings::scan(
        len,
        &|offset, read_len| {
            let start = offset as usize;
            if start >= bytes.len() {
                return Vec::new();
            }
            let end = start.saturating_add(read_len).min(bytes.len());
            bytes[start..end].to_vec()
        },
        4,
    )
    .unwrap_or_default();
    hits.into_iter().map(|hit| hit.value).collect()
}

fn compare_semantics(
    first_bytes: &[u8],
    first_info: Option<&BinaryInfo>,
    second_bytes: &[u8],
    second_info: Option<&BinaryInfo>,
) -> SemanticComparison {
    let first_functions = function_fingerprints(first_info, first_bytes);
    let second_functions = function_fingerprints(second_info, second_bytes);
    let mut functions_added = Vec::new();
    let mut functions_removed = Vec::new();
    let mut functions_changed = Vec::new();
    for (name, second) in &second_functions {
        match first_functions.get(name) {
            None => functions_added.push(name.clone()),
            Some(first) if first != second => functions_changed.push(name.clone()),
            Some(_) => {}
        }
    }
    for name in first_functions.keys() {
        if !second_functions.contains_key(name) {
            functions_removed.push(name.clone());
        }
    }
    let first_imports = import_keys(first_info);
    let second_imports = import_keys(second_info);
    let imports_added = second_imports.difference(&first_imports).cloned().collect();
    let imports_removed = first_imports.difference(&second_imports).cloned().collect();
    let first_strings = string_values(first_bytes);
    let second_strings = string_values(second_bytes);
    let added: Vec<String> = second_strings.difference(&first_strings).cloned().collect();
    let removed: Vec<String> = first_strings.difference(&second_strings).cloned().collect();
    SemanticComparison {
        functions_added,
        functions_removed,
        functions_changed,
        imports_added,
        imports_removed,
        strings_added: added.len(),
        strings_removed: removed.len(),
        string_samples_added: added.into_iter().take(64).collect(),
        string_samples_removed: removed.into_iter().take(64).collect(),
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
    let semantic = comparison
        .semantic
        .as_ref()
        .map(|semantic| {
            format!(
                "; functions +{} -{} ~{}; imports +{} -{}; strings +{} -{}",
                semantic.functions_added.len(),
                semantic.functions_removed.len(),
                semantic.functions_changed.len(),
                semantic.imports_added.len(),
                semantic.imports_removed.len(),
                semantic.strings_added,
                semantic.strings_removed,
            )
        })
        .unwrap_or_default();
    format!(
        "{} changed range(s); {} section(s): {} modified, {} added, {} removed; sizes {} -> {} bytes{semantic}",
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
    use crate::binary::{BinaryFormat, Import, Symbol, SymbolKind};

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
            nobits: false,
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
    fn nobits_sections_are_skipped_for_content_comparison() {
        let mut first_info = info_with_sections(vec![
            section(".text", 0, 16, true),
            Section {
                name: ".bss".into(),
                offset: 0,
                size: 64,
                address: 0x402000,
                executable: false,
                nobits: true,
            },
        ]);
        first_info.sections[1].offset = 0;
        let mut second_info = first_info.clone();
        second_info.sections[1].size = 128;
        let bytes = vec![0u8; 32];
        let comparison = compare_bytes(
            "a",
            &bytes,
            Some(&first_info),
            "b",
            &bytes,
            Some(&second_info),
        );
        assert!(comparison.semantic.as_ref().unwrap().is_empty());
        assert!(
            comparison
                .sections
                .iter()
                .all(|section| section.name != ".bss")
        );
    }

    #[test]
    fn semantic_comparison_reports_functions_imports_and_strings() {
        let mut first_bytes = vec![0u8; 64];
        first_bytes[0..4].copy_from_slice(&[0x90, 0x90, 0xC3, 0x00]);
        first_bytes[16..22].copy_from_slice(b"hello\0");
        let mut second_bytes = first_bytes.clone();
        second_bytes[0..4].copy_from_slice(&[0xCC, 0xCC, 0xC3, 0x00]);
        second_bytes[16..22].copy_from_slice(b"world\0");

        let mut first_info = info_with_sections(vec![section(".text", 0, 32, true)]);
        first_info.symbols = vec![Symbol {
            name: "main".into(),
            address: 0x400000,
            size: 4,
            kind: SymbolKind::Function,
        }];
        first_info.imports = vec![Import {
            name: "puts".into(),
            library: Some("libc.so.6".into()),
            slot: None,
            stub: None,
            kind: SymbolKind::Function,
        }];
        let mut second_info = first_info.clone();
        second_info.symbols.push(Symbol {
            name: "added".into(),
            address: 0x400010,
            size: 4,
            kind: SymbolKind::Function,
        });
        second_info.imports = vec![Import {
            name: "printf".into(),
            library: Some("libc.so.6".into()),
            slot: None,
            stub: None,
            kind: SymbolKind::Function,
        }];

        let comparison = compare_bytes(
            "old",
            &first_bytes,
            Some(&first_info),
            "new",
            &second_bytes,
            Some(&second_info),
        );
        let semantic = comparison.semantic.expect("semantic");
        assert_eq!(semantic.functions_added, vec!["added".to_string()]);
        assert_eq!(semantic.functions_changed, vec!["main".to_string()]);
        assert!(semantic.functions_removed.is_empty());
        assert_eq!(semantic.imports_added, vec!["libc.so.6!printf".to_string()]);
        assert_eq!(semantic.imports_removed, vec!["libc.so.6!puts".to_string()]);
        assert!(semantic.strings_added >= 1, "{semantic:?}");
        assert!(semantic.strings_removed >= 1, "{semantic:?}");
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
