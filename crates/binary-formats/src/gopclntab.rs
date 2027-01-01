//! Go `pclntab` parser: function names, ranges and file/line tables.
//!
//! Stripped Go binaries still retain the linker's pclntab (in `.gopclntab`,
//! `__TEXT,__gopclntab`, or embedded in a PE data section). Parsing it restores
//! function boundaries and source locations without symbols or DWARF.
//!
//! Supports the Go 1.2, 1.16, 1.18 and 1.20+ table layouts. All reads are
//! bounds-checked and malformed tables yield `None` rather than panicking.

use std::collections::BTreeSet;

use super::{Section, Symbol, SymbolKind};

const MAGIC_12: u32 = 0xFFFF_FFFB;
const MAGIC_116: u32 = 0xFFFF_FFFA;
const MAGIC_118: u32 = 0xFFFF_FFF0;
const MAGIC_120: u32 = 0xFFFF_FFF1;

/// Largest pclntab region read into memory.
const MAX_TABLE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_FUNCTIONS: usize = 2_000_000;
const MAX_PC_STEPS: usize = 100_000;
const MAX_LINES: usize = 1_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GoVersion {
    Go12,
    Go116,
    Go118,
    Go120,
}

impl GoVersion {
    pub fn label(self) -> &'static str {
        match self {
            GoVersion::Go12 => "Go 1.2",
            GoVersion::Go116 => "Go 1.16",
            GoVersion::Go118 => "Go 1.18",
            GoVersion::Go120 => "Go 1.20+",
        }
    }
}

/// Function recovered from the Go pclntab.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoFunction {
    pub name: String,
    pub entry: u64,
    pub end: u64,
    pub file: Option<String>,
    pub line: Option<u32>,
}

impl GoFunction {
    pub fn size(&self) -> u64 {
        self.end.saturating_sub(self.entry)
    }
}

/// Source line range recovered from the Go pclntab line table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoLine {
    pub address: u64,
    pub end: u64,
    pub file: String,
    pub line: u32,
}

/// Parsed Go pclntab attached to a [`BinaryInfo`](super::BinaryInfo).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoPclntabInfo {
    pub version: GoVersion,
    pub text_start: u64,
    pub files: Vec<String>,
    pub functions: Vec<GoFunction>,
    pub lines: Vec<GoLine>,
}

impl GoPclntabInfo {
    /// Source line covering `address`, if the Go line table maps it.
    pub fn line_for(&self, address: u64) -> Option<&GoLine> {
        let after = self.lines.partition_point(|line| line.address <= address);
        let line = self.lines.get(after.checked_sub(1)?)?;
        (address >= line.address && address < line.end).then_some(line)
    }

    /// Function whose range covers `address`.
    pub fn function_for(&self, address: u64) -> Option<&GoFunction> {
        let after = self
            .functions
            .partition_point(|function| function.entry <= address);
        let function = self.functions.get(after.checked_sub(1)?)?;
        (address >= function.entry && address < function.end).then_some(function)
    }
}

/// Add or enrich symbol-table entries from Go pclntab functions.
///
/// This restores names and sizes on stripped binaries while preserving real
/// symbol names when the symbol table is present.
pub fn apply_symbols(info: &GoPclntabInfo, symbols: &mut Vec<Symbol>) {
    for function in &info.functions {
        if function.entry == 0 || function.end <= function.entry || function.name.is_empty() {
            continue;
        }
        let size = function.size();
        if let Some(existing) = symbols
            .iter_mut()
            .find(|symbol| symbol.address == function.entry && symbol.kind == SymbolKind::Function)
        {
            if existing.name.is_empty() || existing.name.starts_with("sub_") {
                existing.name = function.name.clone();
            }
            if existing.size == 0 {
                existing.size = size;
            }
        } else if !symbols
            .iter()
            .any(|symbol| symbol.address == function.entry)
        {
            symbols.push(Symbol {
                name: function.name.clone(),
                address: function.entry,
                size,
                kind: SymbolKind::Function,
            });
        }
    }
}

/// Find and parse a Go pclntab inside a parsed container's sections.
///
/// Named pclntab sections are preferred; otherwise data sections are scanned
/// for the pclntab header magic (PE keeps the table inside `.rdata`).
pub fn parse_in_sections(
    sections: &[Section],
    read: &dyn Fn(u64, usize) -> Vec<u8>,
) -> Option<GoPclntabInfo> {
    let text_hint = sections
        .iter()
        .filter(|section| section.executable)
        .map(|section| section.address)
        .min()
        .unwrap_or(0);
    let named = sections.iter().filter(|section| {
        section.size >= 16 && section.size <= MAX_TABLE_BYTES && section.name.contains("gopclntab")
    });
    for section in named {
        let data = read(section.offset, section.size as usize);
        if data.len() < 16 {
            continue;
        }
        if let Some(info) = parse(&data, text_hint)
            && !info.functions.is_empty()
        {
            return Some(info);
        }
    }
    // No dedicated section (PE embeds the table inside `.rdata`). Only scan
    // data sections that can carry an embedded table; scanning every large
    // `.rodata`/`.data` section for the magic makes non-Go ELF binaries pay a
    // large cost for false-positive candidates.
    for section in sections.iter().filter(|section| {
        !section.executable
            && section.size >= 16
            && section.size <= MAX_TABLE_BYTES
            && section.name.to_ascii_lowercase().contains("rdata")
    }) {
        let data = read(section.offset, section.size as usize);
        if data.len() < 16 {
            continue;
        }
        let candidates = data.windows(4).enumerate().filter_map(|(index, bytes)| {
            let value = u32::from_le_bytes(bytes.try_into().ok()?);
            (matches!(value, MAGIC_12 | MAGIC_116 | MAGIC_118 | MAGIC_120)).then_some(index)
        });
        for index in candidates {
            if let Some(info) = parse(&data[index..], text_hint)
                && !info.functions.is_empty()
            {
                return Some(info);
            }
        }
    }
    None
}

/// Parse a Go pclntab from raw section bytes.
///
/// `text_base_hint` is the image address of the executable text section; it
/// is used when the header's own `textStart` field is zero or unrelocated.
pub fn parse(data: &[u8], text_base_hint: u64) -> Option<GoPclntabInfo> {
    if data.len() < 16 || data[4] != 0 || data[5] != 0 {
        return None;
    }
    let quantum = u32::from(data[6]);
    if !matches!(quantum, 1 | 2 | 4) {
        return None;
    }
    let ptr_size = usize::from(data[7]);
    if !matches!(ptr_size, 4 | 8) {
        return None;
    }
    let le_magic = u32::from_le_bytes(data[0..4].try_into().ok()?);
    let be_magic = u32::from_be_bytes(data[0..4].try_into().ok()?);
    let (le, version) = match (le_magic, be_magic) {
        (MAGIC_12, _) => (true, GoVersion::Go12),
        (_, MAGIC_12) => (false, GoVersion::Go12),
        (MAGIC_116, _) => (true, GoVersion::Go116),
        (_, MAGIC_116) => (false, GoVersion::Go116),
        (MAGIC_118, _) => (true, GoVersion::Go118),
        (_, MAGIC_118) => (false, GoVersion::Go118),
        (MAGIC_120, _) => (true, GoVersion::Go120),
        (_, MAGIC_120) => (false, GoVersion::Go120),
        _ => return None,
    };

    let read_u32 = |at: usize| -> Option<u32> {
        let raw: [u8; 4] = data.get(at..at.checked_add(4)?)?.try_into().ok()?;
        Some(if le {
            u32::from_le_bytes(raw)
        } else {
            u32::from_be_bytes(raw)
        })
    };
    let read_u64 = |at: usize| -> Option<u64> {
        let raw: [u8; 8] = data.get(at..at.checked_add(8)?)?.try_into().ok()?;
        Some(if le {
            u64::from_le_bytes(raw)
        } else {
            u64::from_be_bytes(raw)
        })
    };
    let read_ptr = |at: usize| -> Option<u64> {
        if ptr_size == 8 {
            read_u64(at)
        } else {
            read_u32(at).map(u64::from)
        }
    };
    let header_word =
        |word: usize| -> Option<u64> { read_ptr(8usize.checked_add(word.checked_mul(ptr_size)?)?) };

    let nfunc_value = header_word(0)?;
    if nfunc_value > MAX_FUNCTIONS as u64 {
        return None;
    }
    let nfunc = nfunc_value as usize;
    let nfiles_value = header_word(1)?;
    if nfiles_value > MAX_FUNCTIONS as u64 {
        return None;
    }

    let mut header_text_start = 0u64;
    let (funcname_off, cu_off, filetab_off, pctab_off, pcln_off);
    match version {
        GoVersion::Go12 => {
            // Go 1.2 has no sub-table offset header; the whole blob is the
            // string/pctab space and the functab follows the nfunc word.
            funcname_off = 0;
            cu_off = 0;
            filetab_off = 0;
            pctab_off = 0;
            pcln_off = 0;
        }
        GoVersion::Go116 => {
            funcname_off = header_word(2)?;
            cu_off = header_word(3)?;
            filetab_off = header_word(4)?;
            pctab_off = header_word(5)?;
            pcln_off = header_word(6)?;
        }
        GoVersion::Go118 | GoVersion::Go120 => {
            header_text_start = header_word(2)?;
            funcname_off = header_word(3)?;
            cu_off = header_word(4)?;
            filetab_off = header_word(5)?;
            pctab_off = header_word(6)?;
            pcln_off = header_word(7)?;
        }
    }
    let text_start = if text_base_hint != 0 {
        text_base_hint
    } else {
        header_text_start
    };

    let to_usize = |value: u64| usize::try_from(value).ok();
    let funcname_base = match version {
        GoVersion::Go12 => 0,
        _ => to_usize(funcname_off)?,
    };
    let cu_base = match version {
        GoVersion::Go12 => 0,
        _ => to_usize(cu_off)?,
    };
    let filetab_base = match version {
        GoVersion::Go12 => 0,
        _ => to_usize(filetab_off)?,
    };
    let pctab_base = match version {
        GoVersion::Go12 => 0,
        _ => to_usize(pctab_off)?,
    };
    let pcln_base = match version {
        GoVersion::Go12 => 0,
        _ => to_usize(pcln_off)?,
    };

    let (functab_base, ftab_field_size, ftab_funcoff_base) = if version == GoVersion::Go12 {
        let base = 8usize.checked_add(ptr_size)?;
        // filetab pointer follows the functab.
        let ftab_size = nfunc
            .checked_mul(2)?
            .checked_add(1)?
            .checked_mul(ptr_size)?;
        let filetab_ptr_at = base.checked_add(ftab_size)?;
        let filetab_ptr = to_usize(u64::from(read_u32(filetab_ptr_at)?))?;
        (base, ptr_size, filetab_ptr)
    } else if version == GoVersion::Go116 {
        (pcln_base, ptr_size, pcln_base)
    } else {
        // Go 1.18/1.20 functab uses 4-byte entry offsets and func offsets.
        (pcln_base, 4usize, pcln_base)
    };

    // Resolve the file table base for Go 1.2 (pointer read above).
    let filetab_base = if version == GoVersion::Go12 {
        // `filetab_ptr` is the block containing the count word followed by
        // file string offsets; indexing starts at `fno * 4`.
        if ftab_funcoff_base >= data.len() {
            return None;
        }
        ftab_funcoff_base
    } else {
        filetab_base
    };

    let name_table = match version {
        GoVersion::Go12 => data,
        _ => data.get(funcname_base..)?,
    };
    let c_string = |table: &[u8], offset: usize| -> Option<String> {
        let tail = table.get(offset..)?;
        let end = tail.iter().position(|&byte| byte == 0)?;
        let text = String::from_utf8_lossy(&tail[..end]).into_owned();
        (!text.is_empty()).then_some(text)
    };
    let function_name = |offset: u64| -> Option<String> { c_string(name_table, to_usize(offset)?) };

    let functab_field = |index: usize| -> Option<u64> {
        let at = functab_base.checked_add(index.checked_mul(ftab_field_size)?)?;
        if ftab_field_size == 8 {
            read_u64(at)
        } else {
            read_u32(at).map(u64::from)
        }
    };
    let func_pc = |index: usize| -> Option<u64> {
        let first = functab_field(index.checked_mul(2)?)?;
        match version {
            GoVersion::Go12 | GoVersion::Go116 => Some(first),
            GoVersion::Go118 | GoVersion::Go120 => text_start.checked_add(first),
        }
    };
    let func_data_base = |index: usize| -> Option<usize> {
        let funcoff = to_usize(functab_field(index.checked_mul(2)?.checked_add(1)?)?)?;
        if version == GoVersion::Go12 {
            Some(funcoff)
        } else {
            pcln_base.checked_add(funcoff)
        }
    };
    let func_field = |base: usize, field: usize| -> Option<u32> {
        if field == 0 {
            return None;
        }
        let first_size = if version == GoVersion::Go118 || version == GoVersion::Go120 {
            4usize
        } else {
            ptr_size
        };
        let at = base
            .checked_add(first_size)?
            .checked_add(field.checked_sub(1)?.checked_mul(4)?)?;
        read_u32(at)
    };

    let mut functions = Vec::with_capacity(nfunc.min(65_536));
    let mut lines: Vec<GoLine> = Vec::new();
    let mut files = BTreeSet::new();

    for index in 0..nfunc {
        let Some(entry) = func_pc(index) else {
            continue;
        };
        let Some(end) = func_pc(index + 1) else {
            continue;
        };
        if entry == 0 || end <= entry {
            continue;
        }
        let Some(base) = func_data_base(index) else {
            continue;
        };
        if base >= data.len() {
            continue;
        }
        let Some(name_off) = func_field(base, 1) else {
            continue;
        };
        let Some(name) = function_name(u64::from(name_off)) else {
            continue;
        };
        let pcfile_off = func_field(base, 5).unwrap_or(0);
        let pcln_off = func_field(base, 6).unwrap_or(0);
        let cu_offset = func_field(base, 8).unwrap_or(0);

        let pcfile_segments = decode_pc_table(data, pctab_base, pcfile_off, entry, quantum);
        let line_segments = decode_pc_table(data, pctab_base, pcln_off, entry, quantum);

        let resolve_file = |fileno: i32| -> Option<String> {
            if fileno < 0 {
                return None;
            }
            let fileno = fileno as u32;
            if version == GoVersion::Go12 {
                if fileno == 0 {
                    return None;
                }
                let off_at =
                    filetab_base.checked_add(to_usize(u64::from(fileno))?.checked_mul(4)?)?;
                let string_off = to_usize(u64::from(read_u32(off_at)?))?;
                return c_string(data, string_off);
            }
            let cutab_index = cu_offset.checked_add(fileno)? as usize;
            let cupos = cu_base.checked_add(cutab_index.checked_mul(4)?)?;
            let file_off = read_u32(cupos)?;
            if file_off == u32::MAX {
                return None;
            }
            let tail = data.get(filetab_base..)?;
            c_string(tail, to_usize(u64::from(file_off))?)
        };

        for line_segment in &line_segments {
            if line_segment.value < 0 {
                continue;
            }
            for file_segment in &pcfile_segments {
                let start = line_segment.start.max(file_segment.start);
                let end = line_segment.end.min(file_segment.end);
                if start >= end {
                    continue;
                }
                let Some(file) = resolve_file(file_segment.value) else {
                    continue;
                };
                if lines.len() >= MAX_LINES {
                    break;
                }
                files.insert(file.clone());
                lines.push(GoLine {
                    address: start,
                    end,
                    file,
                    line: line_segment.value as u32,
                });
            }
        }

        functions.push(GoFunction {
            name,
            entry,
            end,
            file: None,
            line: None,
        });
    }

    lines.sort_by(|a, b| a.address.cmp(&b.address).then_with(|| a.end.cmp(&b.end)));
    lines.dedup_by(|later, earlier| {
        later.address == earlier.address
            && later.end == earlier.end
            && later.file == earlier.file
            && later.line == earlier.line
    });
    functions.sort_by(|a, b| a.entry.cmp(&b.entry).then_with(|| a.name.cmp(&b.name)));
    functions.dedup_by(|later, earlier| later.entry == earlier.entry && later.name == earlier.name);

    let line_lookup = |address: u64| -> Option<(String, u32)> {
        let after = lines.partition_point(|line| line.address <= address);
        let line = lines.get(after.checked_sub(1)?)?;
        (address >= line.address && address < line.end).then(|| (line.file.clone(), line.line))
    };
    for function in &mut functions {
        if let Some((file, line)) = line_lookup(function.entry) {
            function.file = Some(file);
            function.line = Some(line);
        }
    }

    Some(GoPclntabInfo {
        version,
        text_start,
        files: files.into_iter().collect(),
        functions,
        lines,
    })
}

#[derive(Clone, Copy)]
struct PcSegment {
    start: u64,
    end: u64,
    value: i32,
}

fn read_varint(data: &[u8], pos: &mut usize) -> Option<u32> {
    let mut value = 0u32;
    let mut shift = 0u32;
    for _ in 0..5 {
        let byte = *data.get(*pos)?;
        *pos += 1;
        value |= u32::from(byte & 0x7F).checked_shl(shift)?;
        if byte & 0x80 == 0 {
            return Some(value);
        }
        shift += 7;
    }
    None
}

fn decode_pc_table(
    data: &[u8],
    pctab_base: usize,
    offset: u32,
    entry: u64,
    quantum: u32,
) -> Vec<PcSegment> {
    if offset == 0 {
        return Vec::new();
    }
    let Some(mut pos) = pctab_base.checked_add(offset as usize) else {
        return Vec::new();
    };
    let mut segments = Vec::new();
    let mut pc = entry;
    let mut value = -1i32;
    for _ in 0..MAX_PC_STEPS {
        let old_pc = pc;
        let Some(uvdelta) = read_varint(data, &mut pos) else {
            break;
        };
        if uvdelta == 0 && pc != entry {
            break;
        }
        let vdelta = if uvdelta & 1 != 0 {
            !(uvdelta >> 1)
        } else {
            uvdelta >> 1
        } as i32;
        let Some(pcdelta) = read_varint(data, &mut pos) else {
            break;
        };
        let Some(advance) = u64::from(pcdelta).checked_mul(u64::from(quantum)) else {
            break;
        };
        let Some(next_pc) = pc.checked_add(advance) else {
            break;
        };
        pc = next_pc;
        value = value.wrapping_add(vdelta);
        if pc > old_pc {
            segments.push(PcSegment {
                start: old_pc,
                end: pc,
                value,
            });
        }
    }
    segments
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_u32(bytes: &mut [u8], at: usize, value: u32) {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    fn put_u64(bytes: &mut [u8], at: usize, value: u64) {
        bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn fixture_120() -> Vec<u8> {
        let mut data = vec![0u8; 0x200];
        put_u32(&mut data, 0, MAGIC_120);
        data[4] = 0;
        data[5] = 0;
        data[6] = 1;
        data[7] = 8;
        put_u64(&mut data, 8, 2); // nfunc
        put_u64(&mut data, 16, 1); // nfiles
        put_u64(&mut data, 24, 0); // textStart (hint supplies 0x1000)
        put_u64(&mut data, 32, 0x50); // funcnameOffset
        put_u64(&mut data, 40, 0x70); // cuOffset
        put_u64(&mut data, 48, 0x80); // filetabOffset
        put_u64(&mut data, 56, 0xA0); // pctabOffset
        put_u64(&mut data, 64, 0x120); // pclnOffset

        data[0x50..0x50 + 10].copy_from_slice(b"main.main\0");
        data[0x5A..0x5A + 7].copy_from_slice(b"helper\0");
        put_u32(&mut data, 0x70, 0); // cutab[0] -> filetab offset 0
        data[0x80..0x80 + 12].copy_from_slice(b"src/main.go\0");

        // pctab: offset 4 -> pcfile [delta=+1, pcdelta=8, end]
        data[0xA0 + 4..0xA0 + 7].copy_from_slice(&[2, 8, 0]);
        // offset 8 -> pcln: line 10 for 4 bytes, line 12 for next 4 bytes.
        data[0xA0 + 8..0xA0 + 13].copy_from_slice(&[22, 4, 4, 4, 0]);

        // functab at 0x120: (entryoff, funcoff) pairs + final entryoff.
        put_u32(&mut data, 0x120, 0);
        put_u32(&mut data, 0x124, 0x20);
        put_u32(&mut data, 0x128, 8);
        put_u32(&mut data, 0x12C, 0x80);
        put_u32(&mut data, 0x130, 16);

        for (base, entryoff, nameoff) in [(0x140usize, 0u32, 0u32), (0x1A0, 8, 10)] {
            put_u32(&mut data, base, entryoff);
            put_u32(&mut data, base + 4, nameoff);
            put_u32(&mut data, base + 8, 8); // args
            put_u32(&mut data, base + 20, 4); // pcfile offset
            put_u32(&mut data, base + 24, 8); // pcln offset
            put_u32(&mut data, base + 32, 0); // cuOffset
            put_u32(&mut data, base + 36, 10); // startLine
        }
        data
    }

    #[test]
    fn parses_go120_functions_lines_and_files() {
        let info = parse(&fixture_120(), 0x1000).expect("go pclntab");
        assert_eq!(info.version, GoVersion::Go120);
        assert_eq!(info.text_start, 0x1000);
        assert_eq!(info.files, vec!["src/main.go".to_string()]);
        assert_eq!(info.functions.len(), 2);
        let first = &info.functions[0];
        assert_eq!(first.name, "main.main");
        assert_eq!(first.entry, 0x1000);
        assert_eq!(first.end, 0x1008);
        assert_eq!(first.file.as_deref(), Some("src/main.go"));
        assert_eq!(first.line, Some(10));
        assert_eq!(info.functions[1].name, "helper");
        assert_eq!(info.functions[1].entry, 0x1008);
        assert_eq!(info.functions[1].end, 0x1010);

        let first_line = info.line_for(0x1002).expect("line at entry");
        assert_eq!(first_line.file, "src/main.go");
        assert_eq!(first_line.line, 10);
        assert_eq!(first_line.end, 0x1004);
        assert_eq!(info.line_for(0x1004).unwrap().line, 12);
        assert_eq!(info.line_for(0x1008).unwrap().line, 10);
        assert!(info.line_for(0x1010).is_none());
        assert_eq!(info.function_for(0x1006).unwrap().name, "main.main");
    }

    #[test]
    fn malformed_pclntab_never_panics() {
        let fixture = fixture_120();
        for len in 0..fixture.len() {
            let _ = parse(&fixture[..len], 0x1000);
        }
        let mut wrong = fixture.clone();
        wrong[7] = 7;
        assert!(parse(&wrong, 0x1000).is_none());
        let mut huge = fixture.clone();
        put_u64(&mut huge, 8, u64::MAX);
        assert!(parse(&huge, 0x1000).is_none());
    }

    #[test]
    fn finds_named_and_embedded_sections() {
        let fixture = fixture_120();
        let sections = vec![
            Section {
                name: ".text".into(),
                offset: 0,
                size: 16,
                address: 0x1000,
                executable: true,
                nobits: false,
            },
            Section {
                name: ".gopclntab".into(),
                offset: 0,
                size: fixture.len() as u64,
                address: 0x2000,
                executable: false,
                nobits: false,
            },
        ];
        let read = |offset: u64, len: usize| -> Vec<u8> {
            let start = offset as usize;
            let end = start.saturating_add(len).min(fixture.len());
            fixture[start..end].to_vec()
        };
        let info = parse_in_sections(&sections, &read).expect("named section");
        assert_eq!(info.functions.len(), 2);

        // PE-style embedded table inside a data section with leading bytes.
        let mut embedded = vec![0xAAu8; 0x20];
        embedded.extend_from_slice(&fixture);
        let sections = vec![
            Section {
                name: ".text".into(),
                offset: 0,
                size: 16,
                address: 0x1000,
                executable: true,
                nobits: false,
            },
            Section {
                name: ".rdata".into(),
                offset: 0,
                size: embedded.len() as u64,
                address: 0x2000,
                executable: false,
                nobits: false,
            },
        ];
        let read = |offset: u64, len: usize| -> Vec<u8> {
            let start = offset as usize;
            let end = start.saturating_add(len).min(embedded.len());
            embedded[start..end].to_vec()
        };
        let info = parse_in_sections(&sections, &read).expect("embedded section");
        assert_eq!(info.functions[0].name, "main.main");
    }

    #[test]
    fn applies_recovered_names_and_sizes_to_symbols() {
        let info = parse(&fixture_120(), 0x1000).unwrap();
        let mut symbols = vec![Symbol {
            name: "sub_1000".into(),
            address: 0x1000,
            size: 0,
            kind: SymbolKind::Function,
        }];
        apply_symbols(&info, &mut symbols);
        assert_eq!(symbols.len(), 2);
        assert_eq!(symbols[0].name, "main.main");
        assert_eq!(symbols[0].size, 8);
        assert_eq!(symbols[1].name, "helper");
        assert_eq!(symbols[1].address, 0x1008);
    }
}
