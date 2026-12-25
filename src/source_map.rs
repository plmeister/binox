//! Source-location lookup for the disassembly view.
//!
//! Combines DWARF line tables with portable-PDB sequence points mapped through
//! CLR method bodies so the listing can show and jump to source lines.

use crate::binary::dwarf::{DwarfFunction, DwarfInfo, SourceLocation};
use crate::binary::pdb::{PdbInfo, SequencePoint};
use crate::binary::BinaryInfo;

#[derive(Clone, Debug)]
struct PdbMethodRange {
    /// First IL instruction byte address (section address space).
    start: u64,
    /// One past the last IL instruction byte address.
    end: u64,
    document: u32,
    points: Vec<SequencePoint>,
}

/// Indexed source information attached to one binary/document view.
#[derive(Clone, Debug, Default)]
pub struct SourceMap {
    dwarf: Option<DwarfInfo>,
    pdb: Option<PdbInfo>,
    ranges: Vec<PdbMethodRange>,
}

impl SourceMap {
    pub fn from_dwarf(dwarf: &DwarfInfo) -> Self {
        Self {
            dwarf: Some(dwarf.clone()),
            pdb: None,
            ranges: Vec::new(),
        }
    }

    pub fn from_binary(info: &BinaryInfo) -> Self {
        let mut ranges = Vec::new();
        if let (Some(pdb), Some(clr)) = (info.pdb.as_ref(), info.clr.as_ref()) {
            for method in &clr.methods {
                let method_row = method.token & 0x00FF_FFFF;
                let Some(debug) = pdb.method_info(method_row) else {
                    continue;
                };
                if debug.points.is_empty() || method.il.is_empty() {
                    continue;
                }
                // The method body starts at `rva`; `il_offset` is after the
                // tiny/fat header, so the header size gives the IL start RVA.
                let Some(section) = info.sections.iter().find(|section| {
                    method.rva >= section.address
                        && method.rva < section.address.saturating_add(section.size)
                }) else {
                    continue;
                };
                let body_file_offset =
                    section.offset + (method.rva - section.address);
                let header_size = method.il_offset.saturating_sub(body_file_offset);
                let start = method.rva + header_size;
                let end = start.saturating_add(method.il.len() as u64);
                let document = debug
                    .points
                    .iter()
                    .find(|point| !point.hidden && point.document != 0)
                    .map(|point| point.document)
                    .unwrap_or(debug.document);
                ranges.push(PdbMethodRange {
                    start,
                    end,
                    document,
                    points: debug.points.clone(),
                });
            }
        }
        Self {
            dwarf: info.dwarf.clone(),
            pdb: info.pdb.clone(),
            ranges,
        }
    }

    pub fn function_for(&self, address: u64) -> Option<&DwarfFunction> {
        self.dwarf
            .as_ref()
            .and_then(|dwarf| dwarf.function_for(address))
    }

    /// Source location covering `address`, preferring DWARF then PDB lines.
    pub fn line_for(&self, address: u64) -> Option<SourceLocation> {
        if let Some(dwarf) = &self.dwarf
            && let Some(line) = dwarf.line_for(address)
        {
            return Some(line.location());
        }
        let pdb = self.pdb.as_ref()?;
        let range = self
            .ranges
            .iter()
            .find(|range| address >= range.start && address < range.end)?;
        let il_offset = (address - range.start) as u32;
        let point = range
            .points
            .iter()
            .rev()
            .find(|point| point.il_offset <= il_offset)?;
        if point.hidden && point.start_line == 0 {
            return None;
        }
        let document = if point.document != 0 {
            point.document
        } else {
            range.document
        };
        let file = pdb.document_path(document)?.to_string();
        Some(SourceLocation {
            file,
            line: point.start_line,
            column: point.start_column,
        })
    }
}

/// Byte offset of the start of 1-based `line` (plus 0-based `column`) in text.
pub fn line_col_to_offset(bytes: &[u8], line: u32, column: u32) -> u64 {
    if line == 0 {
        return 0;
    }
    let mut current = 1u32;
    let mut offset = 0usize;
    while current < line && offset < bytes.len() {
        if bytes[offset] == b'\n' {
            current += 1;
        }
        offset += 1;
    }
    let line_start = offset;
    let mut line_end = offset;
    while line_end < bytes.len() && bytes[line_end] != b'\n' && bytes[line_end] != b'\r' {
        line_end += 1;
    }
    let target = line_start
        .saturating_add(column as usize)
        .min(line_end)
        .max(line_start);
    target.min(bytes.len()) as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary::clr::{ClrInfo, ClrMethod};
    use crate::binary::pdb::{MethodDebugInfo, PdbKind};
    use crate::binary::{BinaryFormat, Section};

    fn info_with_pdb() -> BinaryInfo {
        BinaryInfo {
            format: BinaryFormat::Pe32Plus,
            sections: vec![Section {
                name: ".text".into(),
                offset: 0x200,
                size: 0x200,
                address: 0x2000,
                executable: true,
            }],
            image_base: 0x400000,
            entry: None,
            little_endian: true,
            symbols: Vec::new(),
            imports: Vec::new(),
            clr: Some(ClrInfo {
                methods: vec![ClrMethod {
                    name: "Program::Main".into(),
                    token: 0x0600_0001,
                    rva: 0x2010,
                    // Body starts at file offset 0x210; IL starts after a
                    // 12-byte fat header.
                    il_offset: 0x21C,
                    il: vec![0x00; 20],
                }],
                token_names: Default::default(),
            }),
            java: None,
            pdb: Some(PdbInfo {
                kind: PdbKind::Portable,
                documents: vec![crate::binary::pdb::SourceDocument {
                    path: "src/Program.cs".into(),
                    hash_algorithm: 0,
                    hash: Vec::new(),
                    language: 0,
                }],
                methods: vec![MethodDebugInfo {
                    method_index: 1,
                    document: 1,
                    points: vec![
                        SequencePoint {
                            il_offset: 0,
                            document: 1,
                            start_line: 10,
                            start_column: 5,
                            end_line: 10,
                            end_column: 20,
                            hidden: false,
                        },
                        SequencePoint {
                            il_offset: 5,
                            document: 1,
                            start_line: 11,
                            start_column: 1,
                            end_line: 11,
                            end_column: 9,
                            hidden: false,
                        },
                    ],
                }],
                sections: Vec::new(),
            }),
            wasm: None,
            dwarf: None,
        }
    }

    #[test]
    fn maps_pdb_sequence_points_through_clr_method_bodies() {
        let info = info_with_pdb();
        let map = SourceMap::from_binary(&info);
        let first = map.line_for(0x2020).expect("first IL byte maps");
        assert_eq!(first.file, "src/Program.cs");
        assert_eq!(first.line, 10);
        assert_eq!(first.column, 5);
        let second = map.line_for(0x2025).expect("fifth IL byte maps");
        assert_eq!(second.line, 11);
        assert!(map.line_for(0x2010).is_none());
    }

    #[test]
    fn line_column_to_offset_handles_lf_and_clamped_columns() {
        let text = b"one\ntwo\nthree\n";
        assert_eq!(line_col_to_offset(text, 1, 0), 0);
        assert_eq!(line_col_to_offset(text, 2, 1), 5);
        assert_eq!(line_col_to_offset(text, 3, 99), 13);
        assert_eq!(line_col_to_offset(text, 99, 0), text.len() as u64);
    }
}
