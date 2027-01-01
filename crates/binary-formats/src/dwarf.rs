//! DWARF debug-information parsing via `gimli`: source line tables, function
//! ranges and inlined call sites from ELF `.debug_*` and Mach-O `__DWARF`
//! sections.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;

use gimli::{
    AttributeValue, DebuggingInformationEntry, Dwarf, EndianSlice, Error, FileEntry,
    LineProgramHeader, RunTimeEndian, SectionId, Unit,
};

use super::{Symbol, SymbolKind};

/// Upper bound for a single debug section read into memory.
pub const MAX_SECTION_BYTES: u64 = 64 * 1024 * 1024;
const MAX_LINE_ROWS: usize = 1_000_000;

type Slice<'a> = EndianSlice<'a, RunTimeEndian>;

/// Source file/line/column attached to an address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceLocation {
    pub file: String,
    pub line: u32,
    pub column: u32,
}

/// One row from a line-number program, covering `address..end`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineEntry {
    pub address: u64,
    pub end: u64,
    pub file: String,
    pub line: u32,
    pub column: u32,
}

impl LineEntry {
    pub fn location(&self) -> SourceLocation {
        SourceLocation {
            file: self.file.clone(),
            line: self.line,
            column: self.column,
        }
    }
}

/// A `DW_TAG_subprogram` with a concrete address range.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DwarfFunction {
    pub name: String,
    pub linkage_name: Option<String>,
    pub low_pc: u64,
    pub high_pc: u64,
    pub decl_file: Option<String>,
    pub decl_line: Option<u32>,
}

/// A `DW_TAG_inlined_subroutine` call-site range.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DwarfInline {
    pub name: String,
    pub linkage_name: Option<String>,
    pub low_pc: u64,
    pub high_pc: u64,
    pub call_file: Option<String>,
    pub call_line: Option<u32>,
    pub call_column: Option<u32>,
}

/// Parsed DWARF data attached to a [`BinaryInfo`](super::BinaryInfo).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DwarfInfo {
    pub files: Vec<String>,
    pub lines: Vec<LineEntry>,
    pub functions: Vec<DwarfFunction>,
    pub inlines: Vec<DwarfInline>,
    /// Where the debug information came from: `None` for embedded DWARF, or
    /// the path of an external debug file loaded via build-id/debuglink.
    pub source: Option<String>,
}

impl DwarfInfo {
    /// Source line covering `address`, if the line table maps it.
    pub fn line_for(&self, address: u64) -> Option<&LineEntry> {
        let after = self.lines.partition_point(|entry| entry.address <= address);
        let entry = self.lines.get(after.checked_sub(1)?)?;
        (address >= entry.address && address < entry.end).then_some(entry)
    }

    /// Function whose address range covers `address`.
    pub fn function_for(&self, address: u64) -> Option<&DwarfFunction> {
        self.functions
            .iter()
            .find(|function| address >= function.low_pc && address < function.high_pc)
    }

    /// Inline call site covering `address`, if any.
    pub fn inline_for(&self, address: u64) -> Option<&DwarfInline> {
        self.inlines
            .iter()
            .find(|inline| address >= inline.low_pc && address < inline.high_pc)
    }
}

/// Last path component of a source path, used for compact listing labels.
pub fn short_path(path: &str) -> &str {
    path.rsplit(['/', '\\'])
        .find(|part| !part.is_empty())
        .unwrap_or(path)
}

/// Canonical `.debug_*` section name for an ELF or Mach-O section name.
pub fn canonical_section_name(name: &str) -> Option<String> {
    if name.starts_with(".debug_") {
        return Some(name.to_string());
    }
    let (segment, section) = name.split_once(',')?;
    if segment != "__DWARF" {
        return None;
    }
    let rest = section.strip_prefix("__debug_")?;
    Some(format!(".debug_{rest}"))
}

/// Decompress an ELF `SHF_COMPRESSED` section (`Elf{32,64}_Chdr` followed by
/// a zlib stream). Returns `None` for unsupported compression types or if the
/// decompressed size does not match the header.
pub fn decompress_elf_section(data: &[u8], is_64: bool, le: bool) -> Option<Vec<u8>> {
    let (ch_type, ch_size, body) = if is_64 {
        // Elf64_Chdr: ch_type(4), ch_reserved(4), ch_size(8), ch_addralign(8)
        let kind = super::read_u32(data, 0, le).ok()?;
        let size = super::read_u64(data, 8, le).ok()?;
        (kind, size, data.get(24..)?)
    } else {
        let kind = super::read_u32(data, 0, le).ok()?;
        let size = super::read_u32(data, 4, le).ok()? as u64;
        (kind, size, data.get(12..)?)
    };
    // ELFCOMPRESS_ZLIB == 1. Other algorithms are not supported.
    if ch_type != 1 || ch_size == 0 || ch_size > MAX_SECTION_BYTES {
        return None;
    }
    let mut decoder = flate2::read::ZlibDecoder::new(body);
    let mut out = Vec::with_capacity(ch_size.min(4 * 1024 * 1024) as usize);
    decoder.by_ref().take(ch_size).read_to_end(&mut out).ok()?;
    (out.len() as u64 == ch_size).then_some(out)
}

/// Read all recognised DWARF sections from `(name, file_offset, size)` records.
pub fn load_sections(
    sections: &[(String, u64, u64)],
    read: &dyn Fn(u64, usize) -> Vec<u8>,
) -> BTreeMap<String, Vec<u8>> {
    let mut loaded = BTreeMap::new();
    for (raw_name, offset, size) in sections {
        let Some(name) = canonical_section_name(raw_name) else {
            continue;
        };
        if *size == 0 || *size > MAX_SECTION_BYTES {
            continue;
        }
        let data = read(*offset, *size as usize);
        if data.is_empty() {
            continue;
        }
        loaded.entry(name).or_insert(data);
    }
    loaded
}

/// Parse DWARF from canonical `.debug_*` section contents.
pub fn parse(sections: &BTreeMap<String, Vec<u8>>, endian: RunTimeEndian) -> Option<DwarfInfo> {
    if sections.get(".debug_info").is_none_or(Vec::is_empty) {
        return None;
    }
    let dwarf: Dwarf<Slice<'_>> = Dwarf::load(|id: SectionId| -> Result<Slice<'_>, Error> {
        Ok(EndianSlice::new(
            sections.get(id.name()).map(Vec::as_slice).unwrap_or(&[]),
            endian,
        ))
    })
    .ok()?;

    let mut info = DwarfInfo::default();
    let mut files = BTreeSet::new();
    let mut units = dwarf.units();
    let mut any_unit = false;
    while let Ok(Some(header)) = units.next() {
        let Ok(unit) = dwarf.unit(header) else {
            continue;
        };
        any_unit = true;
        parse_unit(&dwarf, &unit, &mut info, &mut files);
    }
    if !any_unit {
        return None;
    }

    info.files = files.into_iter().collect();
    info.lines.sort_by_key(|entry| entry.address);
    info.lines
        .dedup_by(|later, earlier| later.address == earlier.address);
    info.functions.sort_by(|a, b| {
        a.low_pc
            .cmp(&b.low_pc)
            .then_with(|| a.high_pc.cmp(&b.high_pc))
            .then_with(|| a.name.cmp(&b.name))
    });
    info.functions
        .dedup_by(|a, b| a.low_pc == b.low_pc && a.high_pc == b.high_pc && a.name == b.name);
    info.inlines.sort_by(|a, b| {
        a.low_pc
            .cmp(&b.low_pc)
            .then_with(|| a.high_pc.cmp(&b.high_pc))
            .then_with(|| a.name.cmp(&b.name))
    });
    info.inlines.dedup_by(|a, b| {
        a.low_pc == b.low_pc
            && a.high_pc == b.high_pc
            && a.name == b.name
            && a.call_line == b.call_line
    });
    Some(info)
}

/// Add or enrich symbol-table entries from DWARF subprograms: replace
/// synthesized `sub_<addr>` names, fill missing sizes, and add functions that
/// the symbol table does not describe.
pub fn apply_symbols(info: &DwarfInfo, symbols: &mut Vec<Symbol>) {
    for function in &info.functions {
        let address = function.low_pc;
        let size = function.high_pc.saturating_sub(function.low_pc);
        if address == 0 || size == 0 {
            continue;
        }
        let preferred = function
            .linkage_name
            .as_deref()
            .filter(|name| !name.is_empty())
            .unwrap_or(&function.name);
        if preferred.is_empty() {
            continue;
        }
        if let Some(existing) = symbols
            .iter_mut()
            .find(|symbol| symbol.address == address && symbol.kind == SymbolKind::Function)
        {
            if existing.name.is_empty() || existing.name.starts_with("sub_") {
                existing.name = preferred.to_string();
            }
            if existing.size == 0 {
                existing.size = size;
            }
        } else if !symbols.iter().any(|symbol| symbol.address == address) {
            symbols.push(Symbol {
                name: preferred.to_string(),
                address,
                size,
                kind: SymbolKind::Function,
            });
        }
    }
}

fn parse_unit<'a>(
    dwarf: &Dwarf<Slice<'a>>,
    unit: &Unit<Slice<'a>>,
    info: &mut DwarfInfo,
    files: &mut BTreeSet<String>,
) {
    if let Some(program) = unit.line_program.clone() {
        for entry in program.header().file_names() {
            if let Some(path) = resolve_file_entry(dwarf, unit, program.header(), entry) {
                files.insert(path);
            }
        }
        let mut rows = program.rows();
        let mut pending: Vec<(u64, String, u32, u32)> = Vec::new();
        while info.lines.len() + pending.len() < MAX_LINE_ROWS {
            let Ok(Some((header, row))) = rows.next_row() else {
                break;
            };
            let address = row.address();
            if row.end_sequence() {
                for index in 0..pending.len() {
                    let end = pending.get(index + 1).map(|next| next.0).unwrap_or(address);
                    if end <= pending[index].0 {
                        continue;
                    }
                    let (address, file, line, column) = pending[index].clone();
                    info.lines.push(LineEntry {
                        address,
                        end,
                        file,
                        line,
                        column,
                    });
                }
                pending.clear();
                continue;
            }
            let file = row
                .file(header)
                .and_then(|entry| resolve_file_entry(dwarf, unit, header, entry))
                .unwrap_or_default();
            if !file.is_empty() {
                files.insert(file.clone());
            }
            let line = row
                .line()
                .map(|line| u32::try_from(line.get()).unwrap_or(u32::MAX))
                .unwrap_or(0);
            let column = match row.column() {
                gimli::ColumnType::LeftEdge => 0,
                gimli::ColumnType::Column(column) => {
                    u32::try_from(column.get()).unwrap_or(u32::MAX)
                }
            };
            pending.push((address, file, line, column));
        }
    }

    let file_for = |index: u64| -> Option<String> {
        let header = unit.line_program.as_ref()?.header();
        let entry = header.file(index)?;
        resolve_file_entry(dwarf, unit, header, entry)
    };

    let mut entries = unit.entries();
    loop {
        let entry = match entries.next_dfs() {
            Ok(Some(entry)) => entry,
            _ => break,
        };
        match entry.tag() {
            gimli::DW_TAG_subprogram => {
                let ranges = die_ranges(dwarf, unit, entry);
                if ranges.is_empty() {
                    continue;
                }
                let Some(name) = die_name(dwarf, unit, entry, 0) else {
                    continue;
                };
                let linkage_name = die_linkage_name(dwarf, unit, entry, 0);
                let decl_file = attr_udata(entry, gimli::DW_AT_decl_file).and_then(&file_for);
                let decl_line = attr_udata(entry, gimli::DW_AT_decl_line)
                    .map(|line| u32::try_from(line).unwrap_or(u32::MAX));
                for (low_pc, high_pc) in ranges {
                    info.functions.push(DwarfFunction {
                        name: name.clone(),
                        linkage_name: linkage_name.clone(),
                        low_pc,
                        high_pc,
                        decl_file: decl_file.clone(),
                        decl_line,
                    });
                }
            }
            gimli::DW_TAG_inlined_subroutine => {
                let ranges = die_ranges(dwarf, unit, entry);
                if ranges.is_empty() {
                    continue;
                }
                let Some(name) = die_name(dwarf, unit, entry, 0) else {
                    continue;
                };
                let linkage_name = die_linkage_name(dwarf, unit, entry, 0);
                let call_file = attr_udata(entry, gimli::DW_AT_call_file).and_then(&file_for);
                let call_line = attr_udata(entry, gimli::DW_AT_call_line)
                    .map(|line| u32::try_from(line).unwrap_or(u32::MAX));
                let call_column = attr_udata(entry, gimli::DW_AT_call_column)
                    .map(|column| u32::try_from(column).unwrap_or(u32::MAX));
                for (low_pc, high_pc) in ranges {
                    info.inlines.push(DwarfInline {
                        name: name.clone(),
                        linkage_name: linkage_name.clone(),
                        low_pc,
                        high_pc,
                        call_file: call_file.clone(),
                        call_line,
                        call_column,
                    });
                }
            }
            _ => {}
        }
    }
}

fn die_ranges<'a>(
    dwarf: &Dwarf<Slice<'a>>,
    unit: &Unit<Slice<'a>>,
    entry: &DebuggingInformationEntry<Slice<'a>>,
) -> Vec<(u64, u64)> {
    let Ok(ranges) = dwarf.die_ranges(unit, entry) else {
        return Vec::new();
    };
    ranges
        .filter_map(|range| match range {
            Ok(range) if range.end > range.begin => Some((range.begin, range.end)),
            _ => None,
        })
        .collect()
}

fn attr_udata(entry: &DebuggingInformationEntry<Slice<'_>>, name: gimli::DwAt) -> Option<u64> {
    match entry.attr_value(name)? {
        AttributeValue::FileIndex(index) => Some(index),
        value => value.udata_value(),
    }
}

fn attr_string<'a>(
    dwarf: &Dwarf<Slice<'a>>,
    unit: &Unit<Slice<'a>>,
    entry: &DebuggingInformationEntry<Slice<'a>>,
    name: gimli::DwAt,
) -> Option<String> {
    let value = entry.attr_value(name)?;
    let reader = dwarf.attr_string(unit, value).ok()?;
    let text = reader.to_string_lossy().into_owned();
    (!text.is_empty()).then_some(text)
}

fn attr_referenced_entry<'a>(
    unit: &Unit<Slice<'a>>,
    entry: &DebuggingInformationEntry<Slice<'a>>,
    name: gimli::DwAt,
) -> Option<DebuggingInformationEntry<Slice<'a>>> {
    match entry.attr_value(name)? {
        AttributeValue::UnitRef(offset) => unit.entry(offset).ok(),
        _ => None,
    }
}

fn die_name<'a>(
    dwarf: &Dwarf<Slice<'a>>,
    unit: &Unit<Slice<'a>>,
    entry: &DebuggingInformationEntry<Slice<'a>>,
    depth: u8,
) -> Option<String> {
    if let Some(name) = attr_string(dwarf, unit, entry, gimli::DW_AT_name) {
        return Some(name);
    }
    if let Some(name) = attr_string(dwarf, unit, entry, gimli::DW_AT_linkage_name) {
        return Some(name);
    }
    if let Some(name) = attr_string(dwarf, unit, entry, gimli::DW_AT_MIPS_linkage_name) {
        return Some(name);
    }
    if depth >= 8 {
        return None;
    }
    for attr in [gimli::DW_AT_abstract_origin, gimli::DW_AT_specification] {
        if let Some(origin) = attr_referenced_entry(unit, entry, attr)
            && let Some(name) = die_name(dwarf, unit, &origin, depth + 1)
        {
            return Some(name);
        }
    }
    None
}

fn die_linkage_name<'a>(
    dwarf: &Dwarf<Slice<'a>>,
    unit: &Unit<Slice<'a>>,
    entry: &DebuggingInformationEntry<Slice<'a>>,
    depth: u8,
) -> Option<String> {
    if let Some(name) = attr_string(dwarf, unit, entry, gimli::DW_AT_linkage_name)
        .or_else(|| attr_string(dwarf, unit, entry, gimli::DW_AT_MIPS_linkage_name))
    {
        return Some(name);
    }
    if depth >= 8 {
        return None;
    }
    for attr in [gimli::DW_AT_abstract_origin, gimli::DW_AT_specification] {
        if let Some(origin) = attr_referenced_entry(unit, entry, attr)
            && let Some(name) = die_linkage_name(dwarf, unit, &origin, depth + 1)
        {
            return Some(name);
        }
    }
    None
}

fn resolve_file_entry<'a>(
    dwarf: &Dwarf<Slice<'a>>,
    unit: &Unit<Slice<'a>>,
    header: &LineProgramHeader<Slice<'a>>,
    entry: &FileEntry<Slice<'a>>,
) -> Option<String> {
    let path = dwarf
        .attr_string(unit, entry.path_name())
        .ok()?
        .to_string_lossy()
        .into_owned();
    if path.is_empty() {
        return None;
    }
    let directory = entry
        .directory(header)
        .and_then(|value| dwarf.attr_string(unit, value).ok())
        .map(|reader| reader.to_string_lossy().into_owned())
        .unwrap_or_default();
    Some(join_path(&directory, &path))
}

fn join_path(directory: &str, path: &str) -> String {
    let absolute = path.starts_with('/')
        || path.starts_with('\\')
        || path.as_bytes().get(1).is_some_and(|&byte| byte == b':');
    if absolute || directory.is_empty() {
        return path.to_string();
    }
    let directory = directory.trim_end_matches(['/', '\\']);
    if directory.is_empty() {
        path.to_string()
    } else {
        format!("{directory}/{path}")
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn uleb(mut value: u64, out: &mut Vec<u8>) {
        loop {
            let mut byte = (value & 0x7F) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if value == 0 {
                break;
            }
        }
    }

    fn sleb(mut value: i64, out: &mut Vec<u8>) {
        loop {
            let byte = (value & 0x7F) as u8;
            value >>= 7;
            let done = (value == 0 && byte & 0x40 == 0) || (value == -1 && byte & 0x40 != 0);
            out.push(if done { byte } else { byte | 0x80 });
            if done {
                break;
            }
        }
    }

    /// Minimal DWARF v4 sections: one CU with `foo` at `0x1000..0x1020`
    /// (inlined at `0x1010..0x1018`) and a line table for `/src/test.c`.
    pub(crate) fn fixture_sections() -> BTreeMap<String, Vec<u8>> {
        let mut abbrev = Vec::new();
        // 1: compile_unit with name, comp_dir, stmt_list.
        uleb(1, &mut abbrev);
        uleb(0x11, &mut abbrev); // DW_TAG_compile_unit
        abbrev.push(1); // has children
        for (at, form) in [(0x03u8, 0x08u8), (0x1b, 0x08), (0x10, 0x17)] {
            uleb(u64::from(at), &mut abbrev);
            uleb(u64::from(form), &mut abbrev);
        }
        abbrev.extend_from_slice(&[0, 0]);
        // 2: subprogram with name, low_pc, high_pc, decl_file, decl_line.
        uleb(2, &mut abbrev);
        uleb(0x2e, &mut abbrev); // DW_TAG_subprogram
        abbrev.push(0);
        for (at, form) in [
            (0x03u8, 0x08u8),
            (0x11, 0x01),
            (0x12, 0x06),
            (0x3a, 0x0b),
            (0x3b, 0x0b),
        ] {
            uleb(u64::from(at), &mut abbrev);
            uleb(u64::from(form), &mut abbrev);
        }
        abbrev.extend_from_slice(&[0, 0]);
        // 3: inlined_subroutine with abstract_origin, low_pc, high_pc,
        //    call_file, call_line, call_column.
        uleb(3, &mut abbrev);
        uleb(0x1d, &mut abbrev); // DW_TAG_inlined_subroutine
        abbrev.push(0);
        for (at, form) in [
            (0x31u8, 0x13u8),
            (0x11, 0x01),
            (0x12, 0x06),
            (0x58, 0x0b),
            (0x59, 0x0b),
            (0x57, 0x0b),
        ] {
            uleb(u64::from(at), &mut abbrev);
            uleb(u64::from(form), &mut abbrev);
        }
        abbrev.extend_from_slice(&[0, 0]);
        abbrev.push(0);

        let mut dies = Vec::new();
        // Root DIE.
        dies.push(1);
        dies.extend_from_slice(b"test.c\0/src\0");
        dies.extend_from_slice(&0u32.to_le_bytes()); // stmt_list
        let subprogram_offset = 4 + 2 + 4 + 1 + dies.len() as u32;
        // Subprogram DIE.
        dies.push(2);
        dies.extend_from_slice(b"foo\0");
        dies.extend_from_slice(&0x1000u64.to_le_bytes());
        dies.extend_from_slice(&0x20u32.to_le_bytes());
        dies.push(1); // decl_file
        dies.push(5); // decl_line
        // Inlined subroutine DIE referencing the subprogram.
        dies.push(3);
        dies.extend_from_slice(&subprogram_offset.to_le_bytes());
        dies.extend_from_slice(&0x1010u64.to_le_bytes());
        dies.extend_from_slice(&8u32.to_le_bytes());
        dies.push(1); // call_file
        dies.push(12); // call_line
        dies.push(3); // call_column
        dies.push(0); // end children

        let mut info = Vec::new();
        info.extend_from_slice(&((2 + 4 + 1 + dies.len()) as u32).to_le_bytes());
        info.extend_from_slice(&4u16.to_le_bytes()); // version
        info.extend_from_slice(&0u32.to_le_bytes()); // abbrev offset
        info.push(8); // address size
        info.extend_from_slice(&dies);

        let mut line = Vec::new();
        let mut program = Vec::new();
        // DW_LNE_set_address(0x1000)
        program.extend_from_slice(&[0, 9, 2]);
        program.extend_from_slice(&0x1000u64.to_le_bytes());
        // line 1 -> 5, copy
        program.push(3);
        sleb(4, &mut program);
        program.push(1);
        // advance pc by 0x10, line 5 -> 12, copy
        program.push(2);
        uleb(0x10, &mut program);
        program.push(3);
        sleb(7, &mut program);
        program.push(1);
        // advance pc by 8, end sequence at 0x1018
        program.push(2);
        uleb(8, &mut program);
        program.extend_from_slice(&[0, 1, 1]);

        let mut header = Vec::new();
        header.push(1); // minimum_instruction_length
        header.push(1); // maximum_operations_per_instruction
        header.push(1); // default_is_stmt
        header.push((-5i8) as u8); // line_base
        header.push(14); // line_range
        header.push(13); // opcode_base
        header.extend_from_slice(&[0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1]);
        header.extend_from_slice(b"/src\0\0"); // include_directories
        header.extend_from_slice(b"test.c\0");
        header.extend_from_slice(&[1, 0, 0]); // dir index, mtime, size
        header.push(0); // end file table
        line.extend_from_slice(&((2 + 4 + header.len() + program.len()) as u32).to_le_bytes());
        line.extend_from_slice(&4u16.to_le_bytes());
        line.extend_from_slice(&(header.len() as u32).to_le_bytes());
        line.extend_from_slice(&header);
        line.extend_from_slice(&program);

        let mut sections = BTreeMap::new();
        sections.insert(".debug_abbrev".to_string(), abbrev);
        sections.insert(".debug_info".to_string(), info);
        sections.insert(".debug_line".to_string(), line);
        sections
    }

    #[test]
    fn parses_lines_functions_and_inlines() {
        let sections = fixture_sections();
        let info = parse(&sections, RunTimeEndian::Little).expect("dwarf info");
        assert_eq!(info.files, vec!["/src/test.c".to_string()]);
        assert_eq!(info.lines.len(), 2);
        let first = info.line_for(0x1000).expect("line at 0x1000");
        assert_eq!(first.file, "/src/test.c");
        assert_eq!(first.line, 5);
        assert_eq!(first.end, 0x1010);
        let second = info.line_for(0x1015).expect("line at 0x1015");
        assert_eq!(second.line, 12);
        assert_eq!(second.end, 0x1018);
        assert!(info.line_for(0x1018).is_none());
        assert!(info.line_for(0x0fff).is_none());

        assert_eq!(info.functions.len(), 1);
        let function = &info.functions[0];
        assert_eq!(function.name, "foo");
        assert_eq!(function.low_pc, 0x1000);
        assert_eq!(function.high_pc, 0x1020);
        assert_eq!(function.decl_file.as_deref(), Some("/src/test.c"));
        assert_eq!(function.decl_line, Some(5));

        assert_eq!(info.inlines.len(), 1);
        let inline = &info.inlines[0];
        assert_eq!(inline.name, "foo");
        assert_eq!(inline.low_pc, 0x1010);
        assert_eq!(inline.high_pc, 0x1018);
        assert_eq!(inline.call_file.as_deref(), Some("/src/test.c"));
        assert_eq!(inline.call_line, Some(12));
        assert_eq!(inline.call_column, Some(3));
    }

    #[test]
    fn recognizes_elf_and_macho_debug_sections() {
        assert_eq!(
            canonical_section_name(".debug_info").as_deref(),
            Some(".debug_info")
        );
        assert_eq!(
            canonical_section_name("__DWARF,__debug_line_str").as_deref(),
            Some(".debug_line_str")
        );
        assert_eq!(canonical_section_name(".text"), None);
        assert_eq!(canonical_section_name("__TEXT,__text"), None);
        assert_eq!(short_path("/a/b/test.c"), "test.c");
    }

    #[test]
    fn decompresses_elf_compressed_sections_and_rejects_unknown_types() {
        use std::io::Write as _;
        let payload = b"compressed debug payload".repeat(20);
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&payload).unwrap();
        let compressed = encoder.finish().unwrap();

        let mut section = Vec::new();
        section.extend_from_slice(&1u32.to_le_bytes()); // ELFCOMPRESS_ZLIB
        section.extend_from_slice(&0u32.to_le_bytes()); // reserved
        section.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        section.extend_from_slice(&1u64.to_le_bytes()); // addralign
        section.extend_from_slice(&compressed);
        let decoded = decompress_elf_section(&section, true, true).expect("decompressed");
        assert_eq!(decoded, payload);

        // Unsupported compression type returns None.
        section[0..4].copy_from_slice(&2u32.to_le_bytes());
        assert!(decompress_elf_section(&section, true, true).is_none());

        // Declared uncompressed size mismatch is rejected.
        section[0..4].copy_from_slice(&1u32.to_le_bytes());
        section[8..16].copy_from_slice(&((payload.len() + 1) as u64).to_le_bytes());
        assert!(decompress_elf_section(&section, true, true).is_none());
    }

    #[test]
    fn applies_dwarf_names_to_synthesized_symbols() {
        let info = parse(&fixture_sections(), RunTimeEndian::Little).unwrap();
        let mut symbols = vec![Symbol {
            name: "sub_1000".into(),
            address: 0x1000,
            size: 0,
            kind: SymbolKind::Function,
        }];
        apply_symbols(&info, &mut symbols);
        assert_eq!(symbols[0].name, "foo");
        assert_eq!(symbols[0].size, 0x20);

        let mut empty = Vec::new();
        apply_symbols(&info, &mut empty);
        assert_eq!(empty.len(), 1);
        assert_eq!(empty[0].name, "foo");
        assert_eq!(empty[0].address, 0x1000);
    }
}
