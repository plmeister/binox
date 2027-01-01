//! Mach-O thin/universal parser: load commands, segments/sections, symbol
//! table, function starts and entry point.
//!
//! Supports 32- and 64-bit thin images in both endiannesses and universal
//! (`FAT_MAGIC`/`FAT_MAGIC_64`) files with selectable architecture slices.
//! Section file offsets are always relative to the outer universal file.

use std::borrow::Cow;
use std::io::Read;

use super::{
    BinaryFormat, BinaryInfo, Import, Section, Symbol, SymbolKind, c_string, dwarf, gopclntab,
    read_u16, read_u32, read_u64,
};

const MH_MAGIC_32: [u8; 4] = [0xCE, 0xFA, 0xED, 0xFE]; // little-endian 0xfeedface
const MH_MAGIC_64: [u8; 4] = [0xCF, 0xFA, 0xED, 0xFE]; // little-endian 0xfeedfacf
const MH_MAGIC_32_BE: [u8; 4] = [0xFE, 0xED, 0xFA, 0xCE];
const MH_MAGIC_64_BE: [u8; 4] = [0xFE, 0xED, 0xFA, 0xCF];
const FAT_MAGIC: [u8; 4] = [0xCA, 0xFE, 0xBA, 0xBE];
const FAT_MAGIC_64: [u8; 4] = [0xCA, 0xFE, 0xBA, 0xBF];

const LC_SEGMENT: u32 = 0x1;
const LC_SYMTAB: u32 = 0x2;
const LC_SEGMENT_64: u32 = 0x19;
const LC_FUNCTION_STARTS: u32 = 0x26;
const LC_LOAD_DYLIB: u32 = 0xC;
const LC_LAZY_LOAD_DYLIB: u32 = 0x20;
const LC_LOAD_WEAK_DYLIB: u32 = 0x8000_0018;
const LC_REEXPORT_DYLIB: u32 = 0x8000_001F;
const LC_LOAD_UPWARD_DYLIB: u32 = 0x8000_0023;
const LC_MAIN: u32 = 0x8000_0028;
const LC_DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;

const N_STAB: u8 = 0xE0;
const N_TYPE: u8 = 0x0E;
const N_UNDF: u8 = 0x0;
const N_SECT: u8 = 0x0E;

const SECTION_TYPE_MASK: u32 = 0xFF;
const S_ZEROFILL: u32 = 0x1;
const S_SYMBOL_STUBS: u32 = 0x8;
const S_GB_ZEROFILL: u32 = 0xC;
const S_THREAD_LOCAL_ZEROFILL: u32 = 0x12;
const S_ATTR_PURE_INSTRUCTIONS: u32 = 0x8000_0000;
const S_ATTR_SOME_INSTRUCTIONS: u32 = 0x0000_0400;

struct SectionRecord {
    name: String,
    offset: u64,
    size: u64,
    address: u64,
    executable: bool,
    zerofill: bool,
}

#[derive(Clone)]
struct SegmentRecord {
    vmaddr: u64,
    fileoff: u64,
    filesize: u64,
}

pub fn looks_like_macho(head: &[u8]) -> bool {
    head.len() >= 4
        && matches!(
            &head[..4],
            x if x == MH_MAGIC_32
                || x == MH_MAGIC_64
                || x == MH_MAGIC_32_BE
                || x == MH_MAGIC_64_BE
        )
}

pub fn looks_like_fat(head: &[u8]) -> bool {
    head.len() >= 4 && (head[..4] == FAT_MAGIC || head[..4] == FAT_MAGIC_64)
}

const CPU_TYPE_X86: u32 = 7;
const CPU_TYPE_X86_64: u32 = 0x0100_0007;
const CPU_TYPE_ARM: u32 = 12;
const CPU_TYPE_ARM64: u32 = 0x0100_000C;
const CPU_TYPE_ARM64_32: u32 = 0x0200_000C;
const CPU_TYPE_POWERPC: u32 = 18;
const CPU_TYPE_POWERPC64: u32 = 0x0100_0012;
const MAX_FAT_SLICES: usize = 1024;

/// One architecture slice inside a Mach-O universal binary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FatSlice {
    pub index: usize,
    pub cputype: u32,
    pub cpusubtype: u32,
    /// File offset of the slice in the outer universal file.
    pub offset: u64,
    /// Size of the slice in bytes.
    pub size: u64,
    /// Human-readable architecture name derived from `cputype`.
    pub arch: &'static str,
}

impl FatSlice {
    pub fn label(&self) -> String {
        format!(
            "{} (offset {:#x}, {} bytes)",
            self.arch, self.offset, self.size
        )
    }
}

fn arch_label(cputype: u32) -> &'static str {
    match cputype {
        CPU_TYPE_X86 => "x86",
        CPU_TYPE_X86_64 => "x86_64",
        CPU_TYPE_ARM => "arm",
        CPU_TYPE_ARM64 => "arm64",
        CPU_TYPE_ARM64_32 => "arm64_32",
        CPU_TYPE_POWERPC => "ppc",
        CPU_TYPE_POWERPC64 => "ppc64",
        _ => "unknown",
    }
}

/// Enumerate the slices of a universal Mach-O file. Returns an empty list
/// for non-universal input.
pub fn list_fat_slices(
    len: u64,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
) -> Result<Vec<FatSlice>, String> {
    let head = read(0, len.min(8) as usize);
    if !looks_like_fat(&head) {
        return Ok(Vec::new());
    }
    if head.len() < 8 {
        return Err("truncated Mach-O universal header".into());
    }
    let wide = head[..4] == FAT_MAGIC_64;
    let count = read_u32(&head, 4, false)? as usize;
    if count == 0 {
        return Err("Mach-O universal binary has no slices".into());
    }
    if count > MAX_FAT_SLICES {
        return Err(format!("Mach-O universal slice count {count} is too large"));
    }
    let entry_size = if wide { 32usize } else { 20usize };
    let table_len = entry_size.saturating_mul(count);
    if 8u64
        .checked_add(table_len as u64)
        .is_none_or(|end| end > len)
    {
        return Err("Mach-O universal slice table extends past end of file".into());
    }
    let table = read(8, table_len);
    if table.len() < table_len {
        return Err("truncated Mach-O universal slice table".into());
    }
    let mut slices = Vec::with_capacity(count);
    for index in 0..count {
        let at = index * entry_size;
        let cputype = read_u32(&table, at, false)?;
        let cpusubtype = read_u32(&table, at + 4, false)?;
        let (offset, size) = if wide {
            (
                read_u64(&table, at + 8, false)?,
                read_u64(&table, at + 16, false)?,
            )
        } else {
            (
                read_u32(&table, at + 8, false)? as u64,
                read_u32(&table, at + 12, false)? as u64,
            )
        };
        if offset >= len {
            return Err(format!(
                "Mach-O universal slice {index} offset lies past end of file"
            ));
        }
        if size == 0 || offset.checked_add(size).is_none_or(|end| end > len) {
            return Err(format!(
                "Mach-O universal slice {index} extends past end of file"
            ));
        }
        slices.push(FatSlice {
            index,
            cputype,
            cpusubtype,
            offset,
            size,
            arch: arch_label(cputype),
        });
    }
    Ok(slices)
}

pub fn parse_file(
    len: u64,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
) -> Result<Option<BinaryInfo>, String> {
    parse_file_with_slice(len, read, 0)
}

/// Parse a thin Mach-O image, or the selected slice (`slice_index`, 0-based)
/// of a universal binary.
pub fn parse_file_with_slice(
    len: u64,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
    slice_index: usize,
) -> Result<Option<BinaryInfo>, String> {
    let head = read(0, len.min(32) as usize);
    if looks_like_fat(&head) {
        return parse_fat(len, read, slice_index);
    }
    if !looks_like_macho(&head) {
        return Ok(None);
    }
    parse_thin(len, read)
}

fn parse_fat(
    len: u64,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
    slice_index: usize,
) -> Result<Option<BinaryInfo>, String> {
    let slices = list_fat_slices(len, read)?;
    let slice = slices.get(slice_index).ok_or_else(|| {
        format!(
            "Mach-O universal slice {slice_index} is out of range ({} available)",
            slices.len()
        )
    })?;
    let slice_offset = slice.offset;
    let slice_size = slice.size;
    if slice_size < 28 {
        return Err("truncated Mach-O universal slice".into());
    }
    let slice_read = |offset: u64, size: usize| read(slice_offset.saturating_add(offset), size);
    let Some(mut info) = parse_thin(slice_size, &slice_read)? else {
        return Err("Mach-O universal slice has no recognised header".into());
    };
    // Section offsets from parse_thin are relative to the slice; make them
    // relative to the containing universal file.
    for section in &mut info.sections {
        section.offset = section.offset.saturating_add(slice_offset);
    }
    Ok(Some(info))
}

fn parse_thin(
    len: u64,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
) -> Result<Option<BinaryInfo>, String> {
    if len < 4 {
        return Ok(None);
    }
    let head = read(0, len.min(32) as usize);
    let (is_64, le) = match &head[..4] {
        x if x == MH_MAGIC_64 => (true, true),
        x if x == MH_MAGIC_32 => (false, true),
        x if x == MH_MAGIC_64_BE => (true, false),
        x if x == MH_MAGIC_32_BE => (false, false),
        _ => return Ok(None),
    };
    let header_size = if is_64 { 32usize } else { 28usize };
    if len < header_size as u64 || head.len() < header_size {
        return Err("truncated Mach-O header".into());
    }
    let format = if is_64 {
        BinaryFormat::MachO64
    } else {
        BinaryFormat::MachO32
    };
    let ncmds = read_u32(&head, 16, le)? as usize;
    let sizeofcmds = read_u32(&head, 20, le)? as usize;
    if ncmds > 100_000 || sizeofcmds > 16 * 1024 * 1024 {
        return Err("Mach-O load command table is too large".into());
    }
    let commands = read(header_size as u64, sizeofcmds);
    if commands.len() < sizeofcmds {
        return Err("truncated Mach-O load commands".into());
    }

    let mut all_sections: Vec<SectionRecord> = Vec::new();
    let mut segments: Vec<SegmentRecord> = Vec::new();
    let mut dylibs: Vec<String> = Vec::new();
    let mut text_vmaddr: Option<u64> = None;
    let mut symtab: Option<(u64, usize, u64, usize)> = None;
    let mut function_starts: Option<(u64, usize)> = None;
    let mut chained_fixups: Option<(u64, usize)> = None;
    let mut entryoff: Option<u64> = None;

    let mut pos = 0usize;
    for _ in 0..ncmds {
        if pos + 8 > commands.len() {
            break;
        }
        let cmd = read_u32(&commands, pos, le)?;
        let cmdsize = read_u32(&commands, pos + 4, le)? as usize;
        if cmdsize < 8 || pos + cmdsize > commands.len() {
            break;
        }
        let command = &commands[pos..pos + cmdsize];
        match cmd {
            LC_SEGMENT_64 | LC_SEGMENT => {
                let is_seg64 = cmd == LC_SEGMENT_64;
                let seg_header = if is_seg64 { 72usize } else { 56usize };
                if command.len() < seg_header {
                    pos += cmdsize;
                    continue;
                }
                let segname = fixed_string(command, 8);
                let (vmaddr, _vmsize, fileoff, filesize, initprot, nsects) = if is_seg64 {
                    (
                        read_u64(command, 24, le)?,
                        read_u64(command, 32, le)?,
                        read_u64(command, 40, le)?,
                        read_u64(command, 48, le)?,
                        read_u32(command, 60, le)?,
                        read_u32(command, 64, le)? as usize,
                    )
                } else {
                    (
                        read_u32(command, 24, le)? as u64,
                        read_u32(command, 28, le)? as u64,
                        read_u32(command, 32, le)? as u64,
                        read_u32(command, 36, le)? as u64,
                        read_u32(command, 44, le)?,
                        read_u32(command, 48, le)? as usize,
                    )
                };
                segments.push(SegmentRecord {
                    vmaddr,
                    fileoff,
                    filesize,
                });
                if segname == "__TEXT" && text_vmaddr.is_none() {
                    text_vmaddr = Some(vmaddr);
                }
                let seg_exec = initprot & 0x4 != 0;
                let section_size = if is_seg64 { 80usize } else { 68usize };
                let section_count = nsects.min(4096);
                for index in 0..section_count {
                    let at = seg_header.saturating_add(index.saturating_mul(section_size));
                    if at + section_size > command.len() {
                        break;
                    }
                    let sectname = fixed_string(command, at);
                    let sect_segname = fixed_string(command, at + 16);
                    let (address, size, offset, flags) = if is_seg64 {
                        (
                            read_u64(command, at + 32, le)?,
                            read_u64(command, at + 40, le)?,
                            read_u32(command, at + 48, le)? as u64,
                            read_u32(command, at + 64, le)?,
                        )
                    } else {
                        (
                            read_u32(command, at + 32, le)? as u64,
                            read_u32(command, at + 36, le)? as u64,
                            read_u32(command, at + 40, le)? as u64,
                            read_u32(command, at + 56, le)?,
                        )
                    };
                    let kind = flags & SECTION_TYPE_MASK;
                    let zerofill =
                        matches!(kind, S_ZEROFILL | S_GB_ZEROFILL | S_THREAD_LOCAL_ZEROFILL);
                    // Segment protections do not distinguish sections inside
                    // `__TEXT` (cstrings, unwind info and DWARF live there too),
                    // so rely on instruction attributes/types and a name
                    // whitelist for legacy code sections.
                    let instruction_attrs =
                        flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS) != 0;
                    let code_name = sectname == "__stubs"
                        || sectname == "__stub_helper"
                        || sectname == "__init"
                        || sectname == "__code"
                        || sectname == "__StaticInit"
                        || sectname.starts_with("__text");
                    let executable = !zerofill
                        && (instruction_attrs || kind == S_SYMBOL_STUBS || (seg_exec && code_name));
                    let name = if sect_segname.is_empty() {
                        sectname
                    } else {
                        format!("{sect_segname},{sectname}")
                    };
                    all_sections.push(SectionRecord {
                        name,
                        offset,
                        size,
                        address,
                        executable,
                        zerofill,
                    });
                }
            }
            LC_SYMTAB => {
                if command.len() >= 24 {
                    let symoff = read_u32(command, 8, le)? as u64;
                    let nsyms = read_u32(command, 12, le)? as usize;
                    let stroff = read_u32(command, 16, le)? as u64;
                    let strsize = read_u32(command, 20, le)? as usize;
                    symtab = Some((symoff, nsyms, stroff, strsize));
                }
            }
            LC_FUNCTION_STARTS => {
                if command.len() >= 16 {
                    let dataoff = read_u32(command, 8, le)? as u64;
                    let datasize = read_u32(command, 12, le)? as usize;
                    function_starts = Some((dataoff, datasize));
                }
            }
            LC_LOAD_DYLIB | LC_LAZY_LOAD_DYLIB | LC_LOAD_WEAK_DYLIB | LC_REEXPORT_DYLIB
            | LC_LOAD_UPWARD_DYLIB => {
                if command.len() >= 12 {
                    let name_offset = read_u32(command, 8, le)? as usize;
                    if name_offset >= 8 && name_offset < command.len() {
                        let name = c_string(command, name_offset);
                        if !name.is_empty() {
                            dylibs.push(name);
                        }
                    }
                }
            }
            LC_DYLD_CHAINED_FIXUPS => {
                if command.len() >= 16 {
                    let dataoff = read_u32(command, 8, le)? as u64;
                    let datasize = read_u32(command, 12, le)? as usize;
                    chained_fixups = Some((dataoff, datasize));
                }
            }
            LC_MAIN => {
                if command.len() >= 16 {
                    entryoff = Some(read_u64(command, 8, le)?);
                }
            }
            _ => {}
        }
        pos += cmdsize;
    }

    let mut symbols = Vec::new();
    let mut imports = Vec::new();
    if let Some((symoff, nsyms, stroff, strsize)) = symtab
        && nsyms > 0
        && symoff < len
    {
        let entry_size = if is_64 { 16usize } else { 12usize };
        let max_entries = ((len - symoff) as usize / entry_size).min(1_000_000);
        let count = nsyms.min(max_entries);
        let strings = if strsize > 0 && stroff < len {
            read(stroff, strsize.min(64 * 1024 * 1024))
        } else {
            Vec::new()
        };
        let table = read(symoff, count.saturating_mul(entry_size));
        for entry in table.chunks_exact(entry_size).take(count) {
            let (Ok(strx), Ok(value)) = (
                read_u32(entry, 0, le),
                if is_64 {
                    read_u64(entry, 8, le)
                } else {
                    read_u32(entry, 8, le).map(u64::from)
                },
            ) else {
                continue;
            };
            let n_type = entry[4];
            let n_sect = entry[5];
            let n_desc = read_u16(entry, 6, le).unwrap_or(0);
            if n_type & N_STAB != 0 {
                continue;
            }
            let name = string_at(&strings, strx as usize);
            if name.is_empty() {
                continue;
            }
            match n_type & N_TYPE {
                N_SECT => {
                    let section = all_sections.get(n_sect.saturating_sub(1) as usize);
                    let kind = if section.is_some_and(|section| section.executable) {
                        SymbolKind::Function
                    } else {
                        SymbolKind::Object
                    };
                    symbols.push(Symbol {
                        name,
                        address: value,
                        size: 0,
                        kind,
                    });
                }
                N_UNDF if value == 0 => {
                    imports.push(Import {
                        name,
                        library: dylib_for_ordinal(&dylibs, (n_desc >> 8) as u32),
                        slot: None,
                        stub: None,
                        kind: SymbolKind::Function,
                    });
                }
                _ => {}
            }
        }
    }

    let text_base = text_vmaddr.or_else(|| {
        all_sections
            .iter()
            .filter(|section| section.executable)
            .map(|section| section.address)
            .min()
    });
    let entry = entryoff
        .filter(|offset| *offset > 0)
        .and_then(|offset| text_base.map(|base| base.saturating_add(offset)));
    if let Some(address) = entry
        && !symbols.iter().any(|symbol| symbol.address == address)
    {
        symbols.push(Symbol {
            name: "entry".into(),
            address,
            size: 0,
            kind: SymbolKind::Function,
        });
    }

    if let Some((dataoff, datasize)) = function_starts
        && datasize > 0
        && datasize <= 64 * 1024 * 1024
        && dataoff < len
    {
        let take = datasize.min((len - dataoff) as usize);
        let data = read(dataoff, take);
        let mut starts = Vec::new();
        let mut cursor = 0usize;
        let mut address = text_base.unwrap_or(0);
        while cursor < data.len() {
            let Some(delta) = read_uleb128(&data, &mut cursor) else {
                break;
            };
            if delta == 0 {
                break;
            }
            let Some(next) = address.checked_add(delta) else {
                break;
            };
            address = next;
            starts.push(address);
            if starts.len() >= 1_000_000 {
                break;
            }
        }
        for (index, &start) in starts.iter().enumerate() {
            let section_end = all_sections
                .iter()
                .find(|section| {
                    section.executable
                        && !section.zerofill
                        && start >= section.address
                        && start < section.address.saturating_add(section.size)
                })
                .map(|section| section.address.saturating_add(section.size));
            let next = starts
                .get(index + 1)
                .copied()
                .filter(|&next| next > start && section_end.is_none_or(|end| next <= end));
            let end = next.or(section_end).unwrap_or(start);
            let size = end.saturating_sub(start);
            if let Some(symbol) = symbols
                .iter_mut()
                .find(|symbol| symbol.address == start && symbol.kind == SymbolKind::Function)
            {
                if symbol.size == 0 {
                    symbol.size = size;
                }
            } else if !symbols.iter().any(|symbol| symbol.address == start) {
                symbols.push(Symbol {
                    name: format!("sub_{start:x}"),
                    address: start,
                    size,
                    kind: SymbolKind::Function,
                });
            }
        }
    }

    if let Some((dataoff, datasize)) = chained_fixups {
        parse_chained_fixups(
            dataoff,
            datasize,
            len,
            read,
            &segments,
            &dylibs,
            &mut imports,
        );
    }

    let debug_sections: Vec<(String, u64, u64)> = all_sections
        .iter()
        .filter(|section| {
            !section.zerofill && section.size > 0 && section.name.starts_with("__DWARF,")
        })
        .map(|section| (section.name.clone(), section.offset, section.size))
        .collect();
    let dwarf = if debug_sections.is_empty() {
        None
    } else {
        let endian = if le {
            gimli::RunTimeEndian::Little
        } else {
            gimli::RunTimeEndian::Big
        };
        let loaded = dwarf::load_sections(&debug_sections, read);
        let dwarf = dwarf::parse(&loaded, endian);
        if let Some(info) = dwarf.as_ref() {
            dwarf::apply_symbols(info, &mut symbols);
        }
        dwarf
    };

    let sections: Vec<Section> = all_sections
        .into_iter()
        .filter(|section| !section.zerofill && section.size > 0)
        .map(|section| Section {
            name: section.name,
            offset: section.offset,
            size: section.size,
            address: section.address,
            executable: section.executable,
            nobits: false,
        })
        .collect();
    let go_pclntab = gopclntab::parse_in_sections(&sections, read);
    if let Some(info) = go_pclntab.as_ref() {
        gopclntab::apply_symbols(info, &mut symbols);
    }
    symbols.sort_by(|a, b| {
        a.address
            .cmp(&b.address)
            .then_with(|| kind_priority(a.kind).cmp(&kind_priority(b.kind)))
            .then_with(|| a.name.cmp(&b.name))
    });
    symbols.dedup_by(|a, b| a.address == b.address && a.name == b.name);
    imports.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.slot.cmp(&b.slot))
            .then_with(|| a.stub.cmp(&b.stub))
    });
    imports.dedup_by(|a, b| a.name == b.name && a.slot == b.slot && a.stub == b.stub);

    Ok(Some(BinaryInfo {
        format,
        sections,
        image_base: 0,
        entry,
        little_endian: le,
        symbols,
        imports,
        clr: None,
        java: None,
        dex: None,
        apk: None,
        pdb: None,
        wasm: None,
        dwarf,
        go_pclntab,
    }))
}

fn dylib_for_ordinal(dylibs: &[String], ordinal: u32) -> Option<String> {
    if ordinal == 0 || ordinal >= 0xFD {
        return None;
    }
    dylibs.get(ordinal as usize - 1).cloned()
}

struct ChainedImport {
    name: String,
    library: Option<String>,
}

/// Parse `LC_DYLD_CHAINED_FIXUPS`: the compressed imports table supplies
/// import names/libraries, and walking the per-page chains in `__DATA`
/// recovers the GOT/la_symbol_ptr slot address for each bound import.
/// Best effort: unsupported pointer formats still yield the import list.
fn parse_chained_fixups(
    dataoff: u64,
    datasize: usize,
    len: u64,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
    segments: &[SegmentRecord],
    dylibs: &[String],
    imports: &mut Vec<Import>,
) {
    if datasize < 28 || datasize > 64 * 1024 * 1024 || dataoff >= len {
        return;
    }
    let take = datasize.min((len - dataoff) as usize);
    let data = read(dataoff, take);
    if data.len() < 28 {
        return;
    }
    let Ok(starts_off) = read_u32(&data, 4, true).map(|v| v as usize) else {
        return;
    };
    let Ok(imports_off) = read_u32(&data, 8, true).map(|v| v as usize) else {
        return;
    };
    let Ok(symbols_off) = read_u32(&data, 12, true).map(|v| v as usize) else {
        return;
    };
    let Ok(imports_count) = read_u32(&data, 16, true).map(|v| v as usize) else {
        return;
    };
    let Ok(imports_format) = read_u32(&data, 20, true) else {
        return;
    };
    let Ok(symbols_format) = read_u32(&data, 24, true) else {
        return;
    };

    let entry_size = match imports_format {
        1 => 4usize,
        2 => 8usize,
        3 => 16usize,
        _ => return,
    };
    let strings: Cow<'_, [u8]> = match symbols_format {
        0 => match data.get(symbols_off..) {
            Some(slice) => Cow::Borrowed(slice),
            None => return,
        },
        1 => {
            let Some(compressed) = data.get(symbols_off..) else {
                return;
            };
            let mut decoder = flate2::read::ZlibDecoder::new(compressed);
            let mut out = Vec::new();
            if decoder
                .by_ref()
                .take(64 * 1024 * 1024)
                .read_to_end(&mut out)
                .is_err()
            {
                return;
            }
            Cow::Owned(out)
        }
        _ => return,
    };

    let mut chained_imports: Vec<ChainedImport> = Vec::new();
    for index in 0..imports_count.min(1_000_000) {
        let Some(entry_at) = imports_off.checked_add(index.saturating_mul(entry_size)) else {
            break;
        };
        let Some(entry) = data.get(entry_at..entry_at.saturating_add(entry_size)) else {
            break;
        };
        let (ordinal, name_offset) = match imports_format {
            1 | 2 => {
                let Ok(raw) = read_u32(entry, 0, true) else {
                    break;
                };
                (raw & 0xFF, (raw >> 9) as usize)
            }
            3 => {
                let Ok(raw) = read_u64(entry, 0, true) else {
                    break;
                };
                ((raw & 0xFFFF) as u32, (raw >> 32) as usize)
            }
            _ => break,
        };
        let name = if name_offset < strings.len() {
            c_string(&strings, name_offset)
        } else {
            String::new()
        };
        chained_imports.push(ChainedImport {
            name,
            library: dylib_for_ordinal(dylibs, ordinal),
        });
    }

    let mut bound: Vec<(String, Option<String>, u64)> = Vec::new();
    if starts_off < data.len()
        && let Ok(seg_count) = read_u32(&data, starts_off, true)
    {
        let seg_count = (seg_count as usize).min(segments.len()).min(4096);
        for seg_index in 0..seg_count {
            let Some(offset_at) = starts_off.checked_add(4 + seg_index.saturating_mul(4)) else {
                break;
            };
            let Ok(seg_info_offset) = read_u32(&data, offset_at, true) else {
                break;
            };
            if seg_info_offset == 0 {
                continue;
            }
            let Some(seg_info_at) = starts_off.checked_add(seg_info_offset as usize) else {
                continue;
            };
            parse_chained_segment(
                &data,
                seg_info_at,
                &segments[seg_index],
                &chained_imports,
                &mut bound,
                read,
            );
        }
    }

    for (name, library, slot) in bound {
        if let Some(existing) = imports.iter_mut().find(|import| import.name == name) {
            if existing.slot.is_none() {
                existing.slot = Some(slot);
            }
            if existing.library.is_none() {
                existing.library = library;
            }
        } else {
            imports.push(Import {
                name,
                library,
                slot: Some(slot),
                stub: None,
                kind: SymbolKind::Function,
            });
        }
    }
    for entry in &chained_imports {
        if entry.name.is_empty() || imports.iter().any(|import| import.name == entry.name) {
            continue;
        }
        imports.push(Import {
            name: entry.name.clone(),
            library: entry.library.clone(),
            slot: None,
            stub: None,
            kind: SymbolKind::Function,
        });
    }
}

fn parse_chained_segment(
    data: &[u8],
    at: usize,
    segment: &SegmentRecord,
    chained_imports: &[ChainedImport],
    bound: &mut Vec<(String, Option<String>, u64)>,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
) {
    let Some(header) = data.get(at..at.saturating_add(22)) else {
        return;
    };
    let page_size = read_u16(header, 4, true).unwrap_or(0) as u64;
    let pointer_format = read_u16(header, 6, true).unwrap_or(0);
    let _segment_offset = read_u64(header, 8, true).unwrap_or(0);
    let page_count = read_u16(header, 20, true).unwrap_or(0) as usize;
    let stride = match pointer_format {
        2 | 6 => 8u64, // DYLD_CHAINED_PTR_64(_OFFSET)
        3 => 4u64,     // DYLD_CHAINED_PTR_32
        _ => return,
    };
    if page_size == 0 || page_size > 0x100_000 || page_count == 0 {
        return;
    }
    let page_entries = page_count
        .min(1_000_000)
        .min(data.len().saturating_sub(at + 22) / 2);
    for page in 0..page_entries {
        let Some(page_at) = at
            .checked_add(22)
            .and_then(|base| base.checked_add(page.saturating_mul(2)))
        else {
            break;
        };
        let page_start = read_u16(data, page_at, true).unwrap_or(0xFFFF);
        if page_start == 0xFFFF || page_start & 0x8000 != 0 {
            continue;
        }
        let mut offset = page_start as u64;
        let mut hops = 0usize;
        while offset < page_size && hops < 100_000 {
            hops += 1;
            let within_segment = (page as u64)
                .saturating_mul(page_size)
                .saturating_add(offset);
            if within_segment.saturating_add(stride) > segment.filesize {
                break;
            }
            let file_offset = segment.fileoff.saturating_add(within_segment);
            let entry = read(file_offset, stride as usize);
            if entry.len() < stride as usize {
                break;
            }
            let (is_bind, ordinal, next) = if stride == 8 {
                let Ok(value) = read_u64(&entry, 0, true) else {
                    break;
                };
                (
                    value >> 63 != 0,
                    (value & 0xFF_FFFF) as usize,
                    (value >> 51) & 0xFFF,
                )
            } else {
                let Ok(value) = read_u32(&entry, 0, true) else {
                    break;
                };
                (
                    value >> 31 != 0,
                    (value & 0xF_FFFF) as usize,
                    ((value >> 26) & 0x1F) as u64,
                )
            };
            if is_bind
                && let Some(import) = chained_imports.get(ordinal)
                && !import.name.is_empty()
            {
                bound.push((
                    import.name.clone(),
                    import.library.clone(),
                    segment.vmaddr.saturating_add(within_segment),
                ));
            }
            if next == 0 {
                break;
            }
            let Some(step) = next.checked_mul(stride) else {
                break;
            };
            let Some(advanced) = offset.checked_add(step) else {
                break;
            };
            if advanced <= offset {
                break;
            }
            offset = advanced;
        }
    }
}

fn kind_priority(kind: SymbolKind) -> u8 {
    match kind {
        SymbolKind::Function => 0,
        SymbolKind::Object => 1,
        SymbolKind::Other => 2,
    }
}

fn fixed_string(bytes: &[u8], at: usize) -> String {
    let end = at.saturating_add(16).min(bytes.len());
    if at >= end {
        return String::new();
    }
    c_string(&bytes[at..end], 0)
}

fn string_at(strings: &[u8], at: usize) -> String {
    if at >= strings.len() {
        return String::new();
    }
    c_string(strings, at)
}

fn read_uleb128(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    loop {
        let byte = *bytes.get(*pos)?;
        *pos += 1;
        if shift < 64 {
            result |= ((byte & 0x7F) as u64) << shift;
        }
        if byte & 0x80 == 0 {
            return Some(result);
        }
        shift += 7;
        if shift > 70 {
            return None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Little-endian Mach-O 64 with one `__TEXT,__text` section, symbols
    /// `_main`, `_helper`, import `_puts`, and LC_FUNCTION_STARTS covering the
    /// two functions.
    fn macho64_fixture() -> Vec<u8> {
        let base = 0x1_0000_0000u64;
        let mut bytes = vec![0u8; 0x400];
        bytes[..4].copy_from_slice(&MH_MAGIC_64);
        bytes[4..8].copy_from_slice(&0x0100_0007u32.to_le_bytes()); // CPU_TYPE_X86_64
        bytes[8..12].copy_from_slice(&3u32.to_le_bytes()); // CPU_SUBTYPE_X86_64_ALL
        bytes[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        bytes[16..20].copy_from_slice(&3u32.to_le_bytes()); // ncmds
        bytes[20..24].copy_from_slice(&192u32.to_le_bytes()); // sizeofcmds

        let cmd = 32usize;
        // LC_SEGMENT_64 __TEXT at 32, 152 bytes (72 + one 80-byte section).
        bytes[cmd..cmd + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
        bytes[cmd + 4..cmd + 8].copy_from_slice(&152u32.to_le_bytes());
        bytes[cmd + 8..cmd + 14].copy_from_slice(b"__TEXT");
        bytes[cmd + 24..cmd + 32].copy_from_slice(&base.to_le_bytes());
        bytes[cmd + 32..cmd + 40].copy_from_slice(&0x400u64.to_le_bytes());
        bytes[cmd + 40..cmd + 48].copy_from_slice(&0u64.to_le_bytes());
        bytes[cmd + 48..cmd + 56].copy_from_slice(&0x400u64.to_le_bytes());
        bytes[cmd + 56..cmd + 60].copy_from_slice(&7u32.to_le_bytes());
        bytes[cmd + 60..cmd + 64].copy_from_slice(&5u32.to_le_bytes());
        bytes[cmd + 64..cmd + 68].copy_from_slice(&1u32.to_le_bytes());
        let sect = cmd + 72;
        bytes[sect..sect + 6].copy_from_slice(b"__text");
        bytes[sect + 16..sect + 22].copy_from_slice(b"__TEXT");
        bytes[sect + 32..sect + 40].copy_from_slice(&(base + 0x300).to_le_bytes());
        bytes[sect + 40..sect + 48].copy_from_slice(&0x40u64.to_le_bytes());
        bytes[sect + 48..sect + 52].copy_from_slice(&0x300u32.to_le_bytes());
        bytes[sect + 64..sect + 68].copy_from_slice(&0x8000_0400u32.to_le_bytes());
        bytes[0x300..0x304].copy_from_slice(&[0x90, 0x90, 0xC3, 0x90]);

        let symtab_cmd = 32 + 152;
        bytes[symtab_cmd..symtab_cmd + 4].copy_from_slice(&LC_SYMTAB.to_le_bytes());
        bytes[symtab_cmd + 4..symtab_cmd + 8].copy_from_slice(&24u32.to_le_bytes());
        bytes[symtab_cmd + 8..symtab_cmd + 12].copy_from_slice(&0x200u32.to_le_bytes());
        bytes[symtab_cmd + 12..symtab_cmd + 16].copy_from_slice(&3u32.to_le_bytes());
        bytes[symtab_cmd + 16..symtab_cmd + 20].copy_from_slice(&0x240u32.to_le_bytes());
        bytes[symtab_cmd + 20..symtab_cmd + 24].copy_from_slice(&21u32.to_le_bytes());

        let fs_cmd = symtab_cmd + 24;
        bytes[fs_cmd..fs_cmd + 4].copy_from_slice(&LC_FUNCTION_STARTS.to_le_bytes());
        bytes[fs_cmd + 4..fs_cmd + 8].copy_from_slice(&16u32.to_le_bytes());
        bytes[fs_cmd + 8..fs_cmd + 12].copy_from_slice(&0x280u32.to_le_bytes());
        bytes[fs_cmd + 12..fs_cmd + 16].copy_from_slice(&4u32.to_le_bytes());

        // nlist_64 entries: `_main`, `_helper`, undefined `_puts`.
        let strings = b"\0_main\0_helper\0_puts\0";
        bytes[0x240..0x240 + strings.len()].copy_from_slice(strings);
        let write_symbol =
            |bytes: &mut Vec<u8>, index: usize, strx: u32, n_type: u8, n_sect: u8, value: u64| {
                let at = 0x200 + index * 16;
                bytes[at..at + 4].copy_from_slice(&strx.to_le_bytes());
                bytes[at + 4] = n_type;
                bytes[at + 5] = n_sect;
                bytes[at + 8..at + 16].copy_from_slice(&value.to_le_bytes());
            };
        write_symbol(&mut bytes, 0, 1, 0x0F, 1, base + 0x300);
        write_symbol(&mut bytes, 1, 7, 0x0F, 1, base + 0x320);
        write_symbol(&mut bytes, 2, 15, 0x01, 0, 0);

        // ULEB128 deltas from __TEXT base: 0x300, then 0x20, then terminator.
        bytes[0x280..0x284].copy_from_slice(&[0x80, 0x06, 0x20, 0x00]);
        bytes
    }

    #[test]
    fn fat_macho_wraps_first_slice() {
        let thin = macho64_fixture();
        let mut bytes = vec![0u8; 0x100 + thin.len()];
        bytes[..4].copy_from_slice(&FAT_MAGIC);
        bytes[4..8].copy_from_slice(&1u32.to_be_bytes());
        bytes[8..12].copy_from_slice(&0x0100_0007u32.to_be_bytes());
        bytes[12..16].copy_from_slice(&3u32.to_be_bytes());
        bytes[16..20].copy_from_slice(&0x100u32.to_be_bytes());
        bytes[20..24].copy_from_slice(&(thin.len() as u32).to_be_bytes());
        bytes[24..28].copy_from_slice(&12u32.to_be_bytes());
        bytes[0x100..].copy_from_slice(&thin);
        let info = BinaryInfo::parse(&bytes).unwrap().unwrap();
        assert_eq!(info.format, BinaryFormat::MachO64);
        assert_eq!(info.sections[0].offset, 0x400);
        assert_eq!(info.address_to_offset(0x1_0000_0310), Some(0x410));
    }

    fn thin_with_arch_and_entry(cputype: u32, entryoff: u64) -> Vec<u8> {
        let mut bytes = macho64_fixture();
        bytes[4..8].copy_from_slice(&cputype.to_le_bytes());
        // Append LC_MAIN after the existing 3 load commands.
        bytes[16..20].copy_from_slice(&4u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&216u32.to_le_bytes());
        let cmd = 224usize;
        bytes[cmd..cmd + 4].copy_from_slice(&LC_MAIN.to_le_bytes());
        bytes[cmd + 4..cmd + 8].copy_from_slice(&24u32.to_le_bytes());
        bytes[cmd + 8..cmd + 16].copy_from_slice(&entryoff.to_le_bytes());
        bytes
    }

    fn fat_with_slices(slices: &[(u32, Vec<u8>)]) -> Vec<u8> {
        let table_end = 8 + 20 * slices.len();
        let first_offset = (table_end + 0xFF) & !0xFF;
        let mut bytes = vec![0u8; first_offset];
        bytes[..4].copy_from_slice(&FAT_MAGIC);
        bytes[4..8].copy_from_slice(&(slices.len() as u32).to_be_bytes());
        let mut cursor = first_offset;
        for (index, (cputype, thin)) in slices.iter().enumerate() {
            let entry = 8 + index * 20;
            bytes[entry..entry + 4].copy_from_slice(&cputype.to_be_bytes());
            bytes[entry + 4..entry + 8].copy_from_slice(&3u32.to_be_bytes());
            bytes[entry + 8..entry + 12].copy_from_slice(&(cursor as u32).to_be_bytes());
            bytes[entry + 12..entry + 16].copy_from_slice(&(thin.len() as u32).to_be_bytes());
            bytes[entry + 16..entry + 20].copy_from_slice(&12u32.to_be_bytes());
            let end = cursor + thin.len();
            if bytes.len() < end {
                bytes.resize(end, 0);
            }
            bytes[cursor..end].copy_from_slice(thin);
            cursor = (end + 0xFF) & !0xFF;
        }
        bytes
    }

    #[test]
    fn universal_binary_lists_slices_and_switches_arch_and_entry() {
        let base = 0x1_0000_0000u64;
        let x86 = thin_with_arch_and_entry(CPU_TYPE_X86_64, 0x300);
        let arm = thin_with_arch_and_entry(CPU_TYPE_ARM64, 0x310);
        let bytes = fat_with_slices(&[(CPU_TYPE_X86_64, x86), (CPU_TYPE_ARM64, arm)]);

        let slices = list_fat_slices(bytes.len() as u64, &|offset, len| {
            let start = (offset as usize).min(bytes.len());
            let end = start.saturating_add(len).min(bytes.len());
            bytes[start..end].to_vec()
        })
        .unwrap();
        assert_eq!(slices.len(), 2);
        assert_eq!(slices[0].arch, "x86_64");
        assert_eq!(slices[1].arch, "arm64");
        assert!(slices[0].offset > 8);
        assert!(slices[1].offset > slices[0].offset);
        assert_eq!(slices[0].size, 0x400);
        assert_eq!(slices[1].size, 0x400);

        let info0 = BinaryInfo::parse(&bytes).unwrap().unwrap();
        assert_eq!(info0.entry, Some(base + 0x300));
        assert_eq!(info0.sections[0].offset, slices[0].offset + 0x300);
        assert_eq!(
            info0.address_to_offset(base + 0x310),
            Some(slices[0].offset + 0x310)
        );

        let read = |offset: u64, len: usize| {
            let start = (offset as usize).min(bytes.len());
            let end = start.saturating_add(len).min(bytes.len());
            bytes[start..end].to_vec()
        };
        let info1 = parse_file_with_slice(bytes.len() as u64, &read, 1)
            .unwrap()
            .unwrap();
        assert_eq!(info1.entry, Some(base + 0x310));
        assert_eq!(info1.sections[0].offset, slices[1].offset + 0x300);
        assert_eq!(
            info1.address_to_offset(base + 0x310),
            Some(slices[1].offset + 0x310)
        );
        // Both slices share the same virtual layout here but map to different
        // outer-file offsets and have distinct entry points.
        assert_ne!(info0.sections[0].offset, info1.sections[0].offset);
        assert_ne!(info0.entry, info1.entry);

        let err = parse_file_with_slice(bytes.len() as u64, &read, 2).unwrap_err();
        assert!(err.contains("out of range"), "{err}");
    }

    #[test]
    fn parses_chained_fixup_imports_and_slots() {
        // Header (28 bytes) at 0, starts at 32, imports table at 64,
        // symbol strings at 68, and one bind chain at file offset 0x110.
        let mut data = vec![0u8; 0x80];
        let mut header = [0u8; 28];
        header[4..8].copy_from_slice(&32u32.to_le_bytes()); // starts_offset
        header[8..12].copy_from_slice(&64u32.to_le_bytes()); // imports_offset
        header[12..16].copy_from_slice(&68u32.to_le_bytes()); // symbols_offset
        header[16..20].copy_from_slice(&1u32.to_le_bytes()); // imports_count
        header[20..24].copy_from_slice(&1u32.to_le_bytes()); // imports_format
        header[24..28].copy_from_slice(&0u32.to_le_bytes()); // symbols_format
        data[..28].copy_from_slice(&header);
        data[32..36].copy_from_slice(&1u32.to_le_bytes()); // seg_count
        data[36..40].copy_from_slice(&8u32.to_le_bytes()); // seg_info_offset[0]
        let seg = 40usize;
        data[seg + 4..seg + 6].copy_from_slice(&0x1000u16.to_le_bytes()); // page_size
        data[seg + 6..seg + 8].copy_from_slice(&2u16.to_le_bytes()); // PTR_64
        data[seg + 8..seg + 16].copy_from_slice(&0u64.to_le_bytes()); // segment_offset
        data[seg + 20..seg + 22].copy_from_slice(&1u16.to_le_bytes()); // page_count
        data[seg + 22..seg + 24].copy_from_slice(&0x10u16.to_le_bytes()); // page_start
        // import 0: lib_ordinal=1, name_offset=1 ("_puts").
        let import = 1u32 | (1u32 << 9);
        data[64..68].copy_from_slice(&import.to_le_bytes());
        data[68..75].copy_from_slice(b"\0_puts\0");

        let mut file = vec![0u8; 0x200];
        file[..data.len()].copy_from_slice(&data);
        file[0x110..0x118].copy_from_slice(&(1u64 << 63).to_le_bytes()); // bind ordinal 0
        let segment = SegmentRecord {
            vmaddr: 0x1_0000_0000,
            fileoff: 0x100,
            filesize: 0x100,
        };
        let dylibs = vec!["/usr/lib/libSystem.B.dylib".to_string()];
        let mut imports = Vec::new();
        parse_chained_fixups(
            0,
            data.len(),
            file.len() as u64,
            &|off, len| {
                let start = (off as usize).min(file.len());
                let end = start.saturating_add(len).min(file.len());
                file[start..end].to_vec()
            },
            std::slice::from_ref(&segment),
            &dylibs,
            &mut imports,
        );
        assert_eq!(imports.len(), 1);
        assert_eq!(imports[0].name, "_puts");
        assert_eq!(
            imports[0].library.as_deref(),
            Some("/usr/lib/libSystem.B.dylib")
        );
        assert_eq!(imports[0].slot, Some(0x1_0000_0010));
    }

    /// Mach-O 64 with `__TEXT,__text` and a `__DWARF` segment carrying the
    /// synthetic DWARF fixture sections.
    fn macho64_with_dwarf_fixture() -> Vec<u8> {
        let base = 0x1000u64;
        let text_offset = 0x200u32;
        let mut bytes = vec![0u8; 0x600];
        bytes[..4].copy_from_slice(&MH_MAGIC_64);
        bytes[4..8].copy_from_slice(&0x0100_0007u32.to_le_bytes());
        bytes[8..12].copy_from_slice(&3u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        bytes[16..20].copy_from_slice(&2u32.to_le_bytes()); // ncmds
        bytes[20..24].copy_from_slice(&464u32.to_le_bytes()); // sizeofcmds

        let cmd = 32usize;
        bytes[cmd..cmd + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
        bytes[cmd + 4..cmd + 8].copy_from_slice(&152u32.to_le_bytes());
        bytes[cmd + 8..cmd + 14].copy_from_slice(b"__TEXT");
        bytes[cmd + 24..cmd + 32].copy_from_slice(&base.to_le_bytes());
        bytes[cmd + 40..cmd + 48].copy_from_slice(&0x200u64.to_le_bytes());
        bytes[cmd + 56..cmd + 60].copy_from_slice(&7u32.to_le_bytes());
        bytes[cmd + 60..cmd + 64].copy_from_slice(&5u32.to_le_bytes());
        bytes[cmd + 64..cmd + 68].copy_from_slice(&1u32.to_le_bytes());
        let sect = cmd + 72;
        bytes[sect..sect + 6].copy_from_slice(b"__text");
        bytes[sect + 16..sect + 22].copy_from_slice(b"__TEXT");
        bytes[sect + 32..sect + 40].copy_from_slice(&base.to_le_bytes());
        bytes[sect + 40..sect + 48].copy_from_slice(&0x40u64.to_le_bytes());
        bytes[sect + 48..sect + 52].copy_from_slice(&text_offset.to_le_bytes());
        bytes[sect + 64..sect + 68].copy_from_slice(&0x8000_0400u32.to_le_bytes());
        bytes[0x200..0x204].copy_from_slice(&[0x90, 0x90, 0xC3, 0x90]);

        let sections = dwarf::tests::fixture_sections();
        let entries = [
            ("__debug_abbrev", sections.get(".debug_abbrev").unwrap()),
            ("__debug_info", sections.get(".debug_info").unwrap()),
            ("__debug_line", sections.get(".debug_line").unwrap()),
        ];
        let dw_cmd = cmd + 152;
        bytes[dw_cmd..dw_cmd + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
        bytes[dw_cmd + 4..dw_cmd + 8].copy_from_slice(&312u32.to_le_bytes());
        bytes[dw_cmd + 8..dw_cmd + 15].copy_from_slice(b"__DWARF");
        bytes[dw_cmd + 64..dw_cmd + 68].copy_from_slice(&3u32.to_le_bytes());

        let mut cursor = 0x300usize;
        for (index, (name, data)) in entries.iter().enumerate() {
            let at = dw_cmd + 72 + index * 80;
            bytes[at..at + name.len()].copy_from_slice(name.as_bytes());
            bytes[at + 16..at + 23].copy_from_slice(b"__DWARF");
            bytes[at + 40..at + 48].copy_from_slice(&(data.len() as u64).to_le_bytes());
            bytes[at + 48..at + 52].copy_from_slice(&(cursor as u32).to_le_bytes());
            bytes[cursor..cursor + data.len()].copy_from_slice(data);
            cursor += data.len();
        }
        bytes
    }

    #[test]
    fn parses_macho_dwarf_segments_and_enriches_symbols() {
        let info = BinaryInfo::parse(&macho64_with_dwarf_fixture())
            .unwrap()
            .unwrap();
        let dwarf = info.dwarf.as_ref().expect("dwarf info");
        assert_eq!(dwarf.files, vec!["/src/test.c".to_string()]);
        assert_eq!(dwarf.functions.len(), 1);
        assert_eq!(dwarf.functions[0].name, "foo");
        assert_eq!(
            info.symbols
                .iter()
                .find(|symbol| symbol.name == "foo")
                .map(|symbol| (symbol.address, symbol.size)),
            Some((0x1000, 0x20))
        );
        assert!(
            info.sections
                .iter()
                .any(|section| { section.name == "__DWARF,__debug_info" && !section.executable })
        );
        assert_eq!(
            info.dwarf
                .as_ref()
                .and_then(|dwarf| dwarf.line_for(0x1000))
                .map(|line| line.line),
            Some(5)
        );
    }

    #[test]
    fn parses_macho64_sections_symbols_imports_and_function_starts() {
        let info = BinaryInfo::parse(&macho64_fixture()).unwrap().unwrap();
        assert_eq!(info.format, BinaryFormat::MachO64);
        assert_eq!(info.sections.len(), 1);
        let text = &info.sections[0];
        assert_eq!(text.name, "__TEXT,__text");
        assert!(text.executable);
        assert_eq!(text.offset, 0x300);
        assert_eq!(text.address, 0x1_0000_0300);
        assert_eq!(info.address_to_offset(0x1_0000_0310), Some(0x310));

        let main = info
            .symbols
            .iter()
            .find(|symbol| symbol.name == "_main")
            .expect("_main symbol");
        assert_eq!(main.address, 0x1_0000_0300);
        assert_eq!(main.size, 0x20);
        assert_eq!(main.kind, SymbolKind::Function);
        let helper = info
            .symbols
            .iter()
            .find(|symbol| symbol.name == "_helper")
            .expect("_helper symbol");
        assert_eq!(helper.size, 0x20);
        assert_eq!(
            info.imports
                .iter()
                .map(|import| import.name.as_str())
                .collect::<Vec<_>>(),
            vec!["_puts"]
        );
    }
}
