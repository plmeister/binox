//! ELF section-table parser (32- and 64-bit, little- and big-endian).

use super::{BinaryFormat, BinaryInfo, Import, Section, Symbol, SymbolKind, c_string, dwarf, read_u16, read_u32, read_u64};

const SHF_EXECINSTR: u64 = 0x4;
const MAX_SECTIONS: usize = 65_536;

/// Parse an ELF file using random-access reads, so huge documents do not have
/// to be loaded into memory just to list their sections.
pub fn parse_file(
    len: u64,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
) -> Result<Option<BinaryInfo>, String> {
    let head = read(0, len.min(64) as usize);
    if !head.starts_with(b"\x7fELF") {
        return Ok(None);
    }
    if head.len() < 16 {
        return Err("truncated ELF header".into());
    }
    let class = *head.get(4).ok_or_else(|| "truncated ELF ident".to_string())?;
    let data = *head.get(5).ok_or_else(|| "truncated ELF ident".to_string())?;
    let le = match data {
        1 => true,
        2 => false,
        other => return Err(format!("unknown ELF data encoding {other}")),
    };
    let is_64 = match class {
        1 => false,
        2 => true,
        other => return Err(format!("unknown ELF class {other}")),
    };

    let entry = if is_64 {
        read_u64(&head, 0x18, le).ok()
    } else {
        read_u32(&head, 0x18, le).ok().map(u64::from)
    }
    .filter(|value| *value != 0);
    let (format, shoff, shentsize, shnum, shstrndx) = if is_64 {
        (
            BinaryFormat::Elf64,
            read_u64(&head, 0x28, le)?,
            read_u16(&head, 0x3A, le)? as usize,
            read_u16(&head, 0x3C, le)? as usize,
            read_u16(&head, 0x3E, le)? as usize,
        )
    } else {
        (
            BinaryFormat::Elf32,
            read_u32(&head, 0x20, le)? as u64,
            read_u16(&head, 0x2E, le)? as usize,
            read_u16(&head, 0x30, le)? as usize,
            read_u16(&head, 0x32, le)? as usize,
        )
    };

    if shoff == 0 || shnum == 0 || shentsize == 0 {
        return Ok(Some(BinaryInfo {
            format,
            sections: Vec::new(),
            image_base: 0,
            entry,
            little_endian: le,
            symbols: Vec::new(),
            imports: Vec::new(),
            clr: None,
            java: None,
            pdb: None,
            wasm: None,
            dwarf: None,
        }));
    }
    if shnum > MAX_SECTIONS {
        return Err(format!("ELF section count {shnum} is too large"));
    }

    let table_len = shentsize.saturating_mul(shnum);
    let table_len_u64 = table_len as u64;
    if shoff.checked_add(table_len_u64).is_none_or(|end| end > len) {
        return Err("ELF section header table extends past end of file".into());
    }
    let table = read(shoff, table_len);
    if table.len() < table_len {
        return Err("truncated ELF section header table".into());
    }
    let headers: Vec<RawSection> = (0..shnum)
        .filter_map(|index| parse_header(&table, index * shentsize, is_64, le))
        .collect();

    // Section names live in the section named by `e_shstrndx`.
    let names = headers
        .get(shstrndx)
        .filter(|header| header.kind != 0 && header.size > 0)
        .map(|header| read(header.offset, clamp_usize(header.size)));

    let mut symbols = parse_symbols(&headers, is_64, le, read);
    let sections = headers
        .iter()
        .filter(|header| header.kind != 0)
        .map(|header| Section {
            name: section_name(header, names.as_deref()),
            offset: header.offset,
            size: header.size,
            address: header.address,
            executable: header.flags & SHF_EXECINSTR != 0,
        })
        .collect();
    let machine = read_u16(&head, 0x12, le).unwrap_or(0);
    let imports = parse_imports(
        &headers,
        names.as_deref(),
        is_64,
        le,
        machine,
        read,
        &mut symbols,
    );
    parse_eh_frame(
        &headers,
        names.as_deref(),
        is_64,
        le,
        read,
        &mut symbols,
    );
    let endian = if le {
        gimli::RunTimeEndian::Little
    } else {
        gimli::RunTimeEndian::Big
    };
    let mut debug_sections = Vec::new();
    for header in &headers {
        if header.size == 0 || header.kind == 8 {
            continue;
        }
        let name = section_name(header, names.as_deref());
        if dwarf::canonical_section_name(&name).is_some() {
            debug_sections.push((name, header.offset, header.size));
        }
    }
    let dwarf = if debug_sections.is_empty() {
        None
    } else {
        let loaded = dwarf::load_sections(&debug_sections, read);
        let dwarf = dwarf::parse(&loaded, endian);
        if let Some(info) = dwarf.as_ref() {
            dwarf::apply_symbols(info, &mut symbols);
        }
        dwarf
    };
    sort_symbols(&mut symbols);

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
        pdb: None,
        wasm: None,
        dwarf,
    }))
}

fn parse_eh_frame(
    headers: &[RawSection],
    names: Option<&[u8]>,
    is_64: bool,
    le: bool,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
    symbols: &mut Vec<Symbol>,
) {
    let Some(header) = headers.iter().find(|header| {
        header.kind == 1 && header.size > 0 && section_name(header, names) == ".eh_frame"
    }) else {
        return;
    };
    if header.size > 64 * 1024 * 1024 {
        return;
    }
    let data = read(header.offset, header.size as usize);
    let mut ranges = Vec::new();
    let bases = gimli::BaseAddresses::default().set_eh_frame(header.address);
    if le {
        collect_eh_frame_ranges(
            &data,
            gimli::LittleEndian,
            is_64,
            &bases,
            &mut ranges,
        );
    } else {
        collect_eh_frame_ranges(&data, gimli::BigEndian, is_64, &bases, &mut ranges);
    }
    let mut seen = std::collections::BTreeSet::new();
    for (start, len) in ranges {
        if start == 0 || len == 0 || !seen.insert(start) {
            continue;
        }
        let end = start.saturating_add(len);
        let in_code = headers.iter().any(|section| {
            section.flags & SHF_EXECINSTR != 0
                && start >= section.address
                && end <= section.address.saturating_add(section.size)
        });
        if !in_code {
            continue;
        }
        if let Some(symbol) = symbols
            .iter_mut()
            .find(|symbol| symbol.address == start && symbol.kind == SymbolKind::Function)
        {
            if symbol.size == 0 {
                symbol.size = len;
            }
            continue;
        }
        if symbols.iter().any(|symbol| symbol.address == start) {
            continue;
        }
        symbols.push(Symbol {
            name: format!("sub_{start:x}"),
            address: start,
            size: len,
            kind: SymbolKind::Function,
        });
    }
}

fn collect_eh_frame_ranges<E: gimli::Endianity>(
    data: &[u8],
    endian: E,
    is_64: bool,
    bases: &gimli::BaseAddresses,
    out: &mut Vec<(u64, u64)>,
) {
    use gimli::{CieOrFde, EhFrame, UnwindSection};
    let mut eh_frame = EhFrame::new(data, endian);
    eh_frame.set_address_size(if is_64 { 8 } else { 4 });
    let mut entries = eh_frame.entries(bases);
    while let Ok(Some(entry)) = entries.next() {
        if out.len() >= 200_000 {
            break;
        }
        if let CieOrFde::Fde(partial) = entry
            && let Ok(fde) = partial.parse(|section, bases, offset| {
                section.cie_from_offset(bases, offset)
            })
        {
            out.push((fde.initial_address(), fde.len()));
        }
    }
}

fn section_name(header: &RawSection, names: Option<&[u8]>) -> String {
    names
        .and_then(|table| {
            let at = usize::try_from(header.name_offset).ok()?;
            (at < table.len()).then(|| c_string(table, at))
        })
        .unwrap_or_else(|| format!("section_{}", header.name_offset))
}

fn sort_symbols(symbols: &mut Vec<Symbol>) {
    // Prefer functions when several symbols share an address, then dedupe.
    symbols.sort_by(|a, b| {
        a.address
            .cmp(&b.address)
            .then_with(|| kind_priority(a.kind).cmp(&kind_priority(b.kind)))
            .then_with(|| a.name.cmp(&b.name))
    });
    symbols.dedup_by(|a, b| a.address == b.address && a.name == b.name);
}

struct DynSym {
    name: String,
    kind: SymbolKind,
    defined: bool,
}

fn parse_imports(
    headers: &[RawSection],
    names: Option<&[u8]>,
    is_64: bool,
    le: bool,
    machine: u16,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
    symbols: &mut Vec<Symbol>,
) -> Vec<Import> {
    let Some(dynsym_header) = headers.iter().find(|header| header.kind == 11 && header.size > 0)
    else {
        return Vec::new();
    };
    let strings = headers
        .get(dynsym_header.link as usize)
        .filter(|header| header.size > 0)
        .map(|header| read(header.offset, clamp_usize(header.size)))
        .unwrap_or_default();
    let table = read(dynsym_header.offset, clamp_usize(dynsym_header.size));
    let entry_size = if is_64 { 24 } else { 16 };
    let mut dynsyms = Vec::new();
    for chunk in table.chunks_exact(entry_size) {
        let (name_offset, info, shndx) = if is_64 {
            let Some(&info) = chunk.get(4) else {
                break;
            };
            let Ok(shndx) = read_u16(chunk, 6, le) else {
                continue;
            };
            (read_u32(chunk, 0, le).unwrap_or(0), info, shndx)
        } else {
            let Some(&info) = chunk.get(12) else {
                break;
            };
            let Ok(shndx) = read_u16(chunk, 14, le) else {
                continue;
            };
            (read_u32(chunk, 0, le).unwrap_or(0), info, shndx)
        };
        let name = if name_offset == 0 {
            String::new()
        } else {
            usize::try_from(name_offset)
                .ok()
                .filter(|&at| at < strings.len())
                .map(|at| c_string(&strings, at))
                .unwrap_or_default()
        };
        let kind = match info & 0x0F {
            2 => SymbolKind::Function,
            1 => SymbolKind::Object,
            _ => SymbolKind::Other,
        };
        dynsyms.push(DynSym {
            name,
            kind,
            defined: shndx != 0,
        });
    }

    let mut imports: Vec<Import> = Vec::new();
    let mut plt_indices: Vec<usize> = Vec::new();
    for header in headers {
        if header.kind != 4 && header.kind != 9 {
            continue;
        }
        if header.size == 0 {
            continue;
        }
        let sec_name = section_name(header, names);
        let is_plt_sec = sec_name == ".rela.plt" || sec_name == ".rel.plt";
        let fallback_entry = if is_64 {
            if header.kind == 4 { 24 } else { 16 }
        } else if header.kind == 4 {
            12
        } else {
            8
        };
        let entry_size = if header.entsize > 0 {
            header.entsize as usize
        } else {
            fallback_entry
        };
        if entry_size < fallback_entry {
            continue;
        }
        let data = read(header.offset, clamp_usize(header.size));
        for chunk in data.chunks_exact(entry_size) {
            let (offset, info) = if is_64 {
                let (Ok(offset), Ok(info)) = (read_u64(chunk, 0, le), read_u64(chunk, 8, le)) else {
                    continue;
                };
                (offset, info)
            } else {
                let (Ok(offset), Ok(info)) = (read_u32(chunk, 0, le), read_u32(chunk, 4, le)) else {
                    continue;
                };
                (offset as u64, info as u64)
            };
            let (sym_index, reloc_type) = if is_64 {
                ((info >> 32) as usize, info & 0xFFFF_FFFF)
            } else {
                ((info >> 8) as usize, info & 0xFF)
            };
            let Some(dynsym) = dynsyms.get(sym_index) else {
                continue;
            };
            if dynsym.defined || dynsym.name.is_empty() {
                continue;
            }
            let is_jump_slot = matches!(
                (is_64, machine, reloc_type),
                (true, 62, 7) | (false, 3, 7) | (true, 183, 1026) | (true, 40, 22)
            );
            let kind = if is_plt_sec || is_jump_slot {
                SymbolKind::Function
            } else if dynsym.kind == SymbolKind::Other {
                SymbolKind::Object
            } else {
                dynsym.kind
            };
            let index = imports.len();
            imports.push(Import {
                name: dynsym.name.clone(),
                library: None,
                slot: Some(offset),
                stub: None,
                kind,
            });
            if is_plt_sec {
                plt_indices.push(index);
            }
        }
    }

    // Map PLT entries to their imported names so callers resolve to real APIs.
    if !plt_indices.is_empty() {
        let find = |wanted: &str| {
            headers.iter().find(|header| {
                header.address != 0 && section_name(header, names) == wanted && header.size > 0
            })
        };
        let plt = find(".plt.sec").map(|header| (header, 0u64, 16u64)).or_else(|| {
            find(".plt").and_then(|header| match (is_64, machine) {
                (true, 62) | (false, 3) => Some((header, 16, 16)),
                (true, 183) => Some((header, 32, 16)),
                _ => None,
            })
        });
        if let Some((plt, first_offset, entry_size)) = plt {
            for (index, &import_index) in plt_indices.iter().enumerate() {
                let delta = first_offset + index as u64 * entry_size;
                if delta + entry_size > plt.size {
                    continue;
                }
                let stub = plt.address + delta;
                imports[import_index].stub = Some(stub);
                symbols.push(Symbol {
                    name: imports[import_index].name.clone(),
                    address: stub,
                    size: 0,
                    kind: SymbolKind::Function,
                });
            }
        }
    }

    imports.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.slot.cmp(&b.slot))
            .then_with(|| a.stub.cmp(&b.stub))
    });
    imports.dedup_by(|a, b| a.name == b.name && a.slot == b.slot && a.stub == b.stub);
    imports
}

fn parse_symbols(
    headers: &[RawSection],
    is_64: bool,
    le: bool,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
) -> Vec<Symbol> {
    let mut symbols = Vec::new();
    for header in headers {
        // SHT_SYMTAB = 2, SHT_DYNSYM = 11.
        if header.kind != 2 && header.kind != 11 || header.size == 0 {
            continue;
        }
        let Some(strings_header) = headers.get(header.link as usize) else {
            continue;
        };
        if strings_header.size == 0 {
            continue;
        }
        let strings = read(strings_header.offset, clamp_usize(strings_header.size));
        let table = read(header.offset, clamp_usize(header.size));
        let entry_size = if is_64 { 24 } else { 16 };
        for chunk in table.chunks_exact(entry_size) {
            let (name_offset, info, shndx, value, size) = if is_64 {
                let Some(info) = chunk.get(4).copied() else {
                    continue;
                };
                let Ok(shndx) = read_u16(chunk, 6, le) else {
                    continue;
                };
                let (Ok(value), Ok(size)) = (read_u64(chunk, 8, le), read_u64(chunk, 16, le)) else {
                    continue;
                };
                (read_u32(chunk, 0, le).unwrap_or(0), info, shndx, value, size)
            } else {
                let Some(info) = chunk.get(12).copied() else {
                    continue;
                };
                let Ok(shndx) = read_u16(chunk, 14, le) else {
                    continue;
                };
                let (Ok(value), Ok(size)) = (read_u32(chunk, 4, le), read_u32(chunk, 8, le)) else {
                    continue;
                };
                (
                    read_u32(chunk, 0, le).unwrap_or(0),
                    info,
                    shndx,
                    value as u64,
                    size as u64,
                )
            };
            // Undefined symbols (imports) have no address in this image.
            if shndx == 0 || name_offset == 0 || value == 0 {
                continue;
            }
            let Some(name_at) = usize::try_from(name_offset).ok() else {
                continue;
            };
            if name_at >= strings.len() {
                continue;
            }
            let name = c_string(&strings, name_at);
            if name.is_empty() {
                continue;
            }
            let symbol_type = info & 0x0F;
            // STT_SECTION (3) and STT_FILE (4) are not useful code labels.
            if symbol_type == 3 || symbol_type == 4 {
                continue;
            }
            let kind = match symbol_type {
                2 => SymbolKind::Function,
                1 => SymbolKind::Object,
                _ => SymbolKind::Other,
            };
            symbols.push(Symbol {
                name,
                address: value,
                size,
                kind,
            });
        }
    }
    sort_symbols(&mut symbols);
    symbols
}

fn kind_priority(kind: SymbolKind) -> u8 {
    match kind {
        SymbolKind::Function => 0,
        SymbolKind::Object => 1,
        SymbolKind::Other => 2,
    }
}

fn clamp_usize(value: u64) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX).min(64 * 1024 * 1024)
}

struct RawSection {
    name_offset: u32,
    kind: u32,
    flags: u64,
    address: u64,
    offset: u64,
    size: u64,
    /// Section header table index of the linked string/string/symbol table.
    link: u32,
    info: u32,
    entsize: u64,
}

fn parse_header(table: &[u8], at: usize, is_64: bool, le: bool) -> Option<RawSection> {
    if at.checked_add(if is_64 { 64 } else { 40 })? > table.len() {
        return None;
    }
    if is_64 {
        Some(RawSection {
            name_offset: read_u32(table, at, le).ok()?,
            kind: read_u32(table, at + 4, le).ok()?,
            flags: read_u64(table, at + 8, le).ok()?,
            address: read_u64(table, at + 16, le).ok()?,
            offset: read_u64(table, at + 24, le).ok()?,
            size: read_u64(table, at + 32, le).ok()?,
            link: read_u32(table, at + 40, le).ok()?,
            info: read_u32(table, at + 44, le).ok()?,
            entsize: read_u64(table, at + 56, le).ok()?,
        })
    } else {
        Some(RawSection {
            name_offset: read_u32(table, at, le).ok()?,
            kind: read_u32(table, at + 4, le).ok()?,
            flags: read_u32(table, at + 8, le).ok()? as u64,
            address: read_u32(table, at + 12, le).ok()? as u64,
            offset: read_u32(table, at + 16, le).ok()? as u64,
            size: read_u32(table, at + 20, le).ok()? as u64,
            link: read_u32(table, at + 24, le).ok()?,
            info: read_u32(table, at + 28, le).ok()?,
            entsize: read_u32(table, at + 36, le).ok()? as u64,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary::BinaryInfo;

    /// Build a minimal little-endian ELF64 with `.text`, `.data`, `.strtab`,
    /// `.symtab`, and `.shstrtab` sections.
    fn elf64_fixture() -> Vec<u8> {
        let mut bytes = vec![0u8; 0x400];
        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2; // 64-bit
        bytes[5] = 1; // little-endian
        bytes[6] = 1;
        let shoff = 0x100u64;
        bytes[0x28..0x30].copy_from_slice(&shoff.to_le_bytes());
        bytes[0x3A..0x3C].copy_from_slice(&64u16.to_le_bytes()); // shentsize
        bytes[0x3C..0x3E].copy_from_slice(&6u16.to_le_bytes()); // shnum
        bytes[0x3E..0x40].copy_from_slice(&5u16.to_le_bytes()); // shstrndx

        // Section names: \0.text\0.data\0.strtab\0.symtab\0.shstrtab\0
        let names = b"\0.text\0.data\0.strtab\0.symtab\0.shstrtab\0";
        bytes[0x40..0x40 + names.len()].copy_from_slice(names);
        let write_section = |bytes: &mut Vec<u8>,
                             index: usize,
                             name: u32,
                             kind: u32,
                             flags: u64,
                             addr: u64,
                             off: u64,
                             size: u64,
                             link: u32| {
            let at = 0x100 + index * 64;
            bytes[at..at + 4].copy_from_slice(&name.to_le_bytes());
            bytes[at + 4..at + 8].copy_from_slice(&kind.to_le_bytes());
            bytes[at + 8..at + 16].copy_from_slice(&flags.to_le_bytes());
            bytes[at + 16..at + 24].copy_from_slice(&addr.to_le_bytes());
            bytes[at + 24..at + 32].copy_from_slice(&off.to_le_bytes());
            bytes[at + 32..at + 40].copy_from_slice(&size.to_le_bytes());
            bytes[at + 40..at + 44].copy_from_slice(&link.to_le_bytes());
        };
        // 0: null; 1: .text; 2: .data; 3: .strtab; 4: .symtab; 5: .shstrtab
        write_section(&mut bytes, 1, 1, 1, 0x6, 0x1000, 0x60, 0x10, 0);
        write_section(&mut bytes, 2, 7, 1, 0x3, 0x2000, 0x70, 0x10, 0);
        let strtab = b"\0main\0helper\0global_data\0";
        bytes[0x80..0x80 + strtab.len()].copy_from_slice(strtab);
        write_section(&mut bytes, 3, 13, 3, 0, 0, 0x80, strtab.len() as u64, 0);
        // Entry 0 null; entry 1 main; entry 2 helper; entry 3 global_data.
        let symtab_len = 4 * 24;
        let write_symbol = |bytes: &mut Vec<u8>,
                            index: usize,
                            name: u32,
                            info: u8,
                            shndx: u16,
                            value: u64,
                            size: u64| {
            let at = 0xA0 + index * 24;
            bytes[at..at + 4].copy_from_slice(&name.to_le_bytes());
            bytes[at + 4] = info;
            bytes[at + 6..at + 8].copy_from_slice(&shndx.to_le_bytes());
            bytes[at + 8..at + 16].copy_from_slice(&value.to_le_bytes());
            bytes[at + 16..at + 24].copy_from_slice(&size.to_le_bytes());
        };
        write_symbol(&mut bytes, 0, 0, 0, 0, 0, 0);
        write_symbol(&mut bytes, 1, 1, 0x12, 1, 0x1000, 8);
        write_symbol(&mut bytes, 2, 6, 0x12, 1, 0x1008, 8);
        write_symbol(&mut bytes, 3, 13, 0x11, 2, 0x2000, 16);
        write_section(
            &mut bytes,
            4,
            21,
            2,
            0,
            0,
            0xA0,
            symtab_len,
            3,
        );
        write_section(
            &mut bytes,
            5,
            29,
            3,
            0,
            0,
            0x40,
            names.len() as u64,
            0,
        );
        bytes[0x60..0x64].copy_from_slice(&[0x90, 0x90, 0xC3, 0x90]);
        bytes
    }

    #[test]
    fn parses_elf64_sections_and_exec_flags() {
        let info = BinaryInfo::parse(&elf64_fixture()).unwrap().unwrap();
        assert_eq!(info.format, BinaryFormat::Elf64);
        let text = info
            .sections
            .iter()
            .find(|section| section.name == ".text")
            .expect(".text section");
        assert!(text.executable);
        assert_eq!(text.offset, 0x60);
        assert_eq!(text.address, 0x1000);
        let data = info
            .sections
            .iter()
            .find(|section| section.name == ".data")
            .expect(".data section");
        assert!(!data.executable);
        assert_eq!(info.code_sections().count(), 1);
    }

    #[test]
    fn parses_elf64_symbols_from_symtab() {
        let info = BinaryInfo::parse(&elf64_fixture()).unwrap().unwrap();
        let summary: Vec<_> = info
            .symbols
            .iter()
            .map(|symbol| (symbol.address, symbol.name.as_str(), symbol.kind, symbol.size))
            .collect();
        assert_eq!(
            summary,
            vec![
                (0x1000, "main", SymbolKind::Function, 8),
                (0x1008, "helper", SymbolKind::Function, 8),
                (0x2000, "global_data", SymbolKind::Object, 16),
            ]
        );
    }

    /// Append a `.eh_frame` carrying one CIE/FDE for `0x1000..0x1010`.
    fn elf64_with_eh_frame() -> Vec<u8> {
        let mut bytes = elf64_fixture();
        bytes[0x3C..0x3E].copy_from_slice(&7u16.to_le_bytes()); // shnum
        let base_len = b"\0.text\0.data\0.strtab\0.symtab\0.shstrtab\0".len();
        let extra = b".eh_frame\0";
        bytes[0x40 + base_len..0x40 + base_len + extra.len()].copy_from_slice(extra);
        let shstr_size = (base_len + extra.len()) as u64;
        let shstr_at = 0x100 + 5 * 64;
        bytes[shstr_at + 32..shstr_at + 40].copy_from_slice(&shstr_size.to_le_bytes());

        let eh_offset = 0x300usize;
        let mut eh = Vec::new();
        // CIE: length=9, id=0, version=1, aug="", code_align=1,
        // data_align=-8, return_reg=16.
        eh.extend_from_slice(&9u32.to_le_bytes());
        eh.extend_from_slice(&0u32.to_le_bytes());
        eh.extend_from_slice(&[1, 0, 1, 0x78, 16]);
        // FDE: length=20, CIE pointer=17 (offset of pointer field),
        // initial_location=0x1000, address_range=0x10.
        eh.extend_from_slice(&20u32.to_le_bytes());
        eh.extend_from_slice(&17u32.to_le_bytes());
        eh.extend_from_slice(&0x1000u64.to_le_bytes());
        eh.extend_from_slice(&0x10u64.to_le_bytes());
        eh.extend_from_slice(&0u32.to_le_bytes());
        bytes[eh_offset..eh_offset + eh.len()].copy_from_slice(&eh);

        let at = 0x100 + 6 * 64;
        bytes[at..at + 4].copy_from_slice(&(base_len as u32).to_le_bytes());
        bytes[at + 4..at + 8].copy_from_slice(&1u32.to_le_bytes()); // PROGBITS
        bytes[at + 8..at + 16].copy_from_slice(&2u64.to_le_bytes()); // SHF_ALLOC
        bytes[at + 16..at + 24].copy_from_slice(&0x1100u64.to_le_bytes());
        bytes[at + 24..at + 32].copy_from_slice(&(eh_offset as u64).to_le_bytes());
        bytes[at + 32..at + 40].copy_from_slice(&(eh.len() as u64).to_le_bytes());
        bytes
    }

    #[test]
    fn parses_eh_frame_function_boundaries_for_stripped_functions() {
        let info = BinaryInfo::parse(&elf64_with_eh_frame()).unwrap().unwrap();
        let text = info
            .symbols
            .iter()
            .find(|symbol| symbol.address == 0x1000 && symbol.kind == SymbolKind::Function)
            .expect("function from eh_frame");
        assert_eq!(text.name, "main");
        assert_eq!(text.size, 8); // existing symtab size is kept

        let mut stripped = elf64_with_eh_frame();
        // Remove `.symtab` and `.strtab` names/content by zeroing symtab size.
        let symtab_at = 0x100 + 4 * 64;
        stripped[symtab_at + 32..symtab_at + 40].copy_from_slice(&0u64.to_le_bytes());
        let info = BinaryInfo::parse(&stripped).unwrap().unwrap();
        let synthesized = info
            .symbols
            .iter()
            .find(|symbol| symbol.address == 0x1000 && symbol.kind == SymbolKind::Function)
            .expect("synthesized eh_frame function");
        assert_eq!(synthesized.name, "sub_1000");
        assert_eq!(synthesized.size, 0x10);
    }

    /// ELF64 carrying the synthetic DWARF fixture sections with no symbol
    /// table, so DWARF subprograms supply the function symbols.
    fn elf64_with_dwarf() -> Vec<u8> {
        let mut bytes = elf64_fixture();
        let symtab_at = 0x100 + 4 * 64;
        bytes[symtab_at + 32..symtab_at + 40].copy_from_slice(&0u64.to_le_bytes());
        bytes[0x3C..0x3E].copy_from_slice(&9u16.to_le_bytes());

        let names = b"\0.text\0.data\0.strtab\0.symtab\0.shstrtab\0.debug_abbrev\0.debug_info\0.debug_line\0";
        let shstr_at = 0x400usize;
        bytes.resize(shstr_at + names.len(), 0);
        bytes[shstr_at..shstr_at + names.len()].copy_from_slice(names);
        let shstr_header = 0x100 + 5 * 64;
        bytes[shstr_header + 24..shstr_header + 32]
            .copy_from_slice(&(shstr_at as u64).to_le_bytes());
        bytes[shstr_header + 32..shstr_header + 40]
            .copy_from_slice(&(names.len() as u64).to_le_bytes());

        let sections = dwarf::tests::fixture_sections();
        let mut cursor = 0x500usize;
        for (index, name) in [
            (6usize, ".debug_abbrev"),
            (7, ".debug_info"),
            (8, ".debug_line"),
        ] {
            let data = sections.get(name).expect("fixture section");
            let name_offset = names
                .windows(name.len())
                .position(|window| window == name.as_bytes())
                .expect("section name offset") as u32;
            let at = 0x100 + index * 64;
            bytes[at..at + 4].copy_from_slice(&name_offset.to_le_bytes());
            bytes[at + 4..at + 8].copy_from_slice(&1u32.to_le_bytes()); // PROGBITS
            bytes[at + 16..at + 24].copy_from_slice(&0u64.to_le_bytes());
            bytes[at + 24..at + 32].copy_from_slice(&(cursor as u64).to_le_bytes());
            bytes[at + 32..at + 40].copy_from_slice(&(data.len() as u64).to_le_bytes());
            if bytes.len() < cursor + data.len() {
                bytes.resize(cursor + data.len(), 0);
            }
            bytes[cursor..cursor + data.len()].copy_from_slice(data);
            cursor += data.len();
        }
        bytes
    }

    #[test]
    fn parses_elf_dwarf_sections_and_enriches_symbols() {
        let info = BinaryInfo::parse(&elf64_with_dwarf()).unwrap().unwrap();
        let dwarf = info.dwarf.as_ref().expect("dwarf info");
        assert_eq!(dwarf.files, vec!["/src/test.c".to_string()]);
        assert_eq!(dwarf.lines.len(), 2);
        assert_eq!(info.symbols.len(), 1);
        assert_eq!(info.symbols[0].name, "foo");
        assert_eq!(info.symbols[0].address, 0x1000);
        assert_eq!(info.symbols[0].size, 0x20);
        assert_eq!(
            info.dwarf
                .as_ref()
                .and_then(|dwarf| dwarf.line_for(0x1010))
                .map(|line| line.line),
            Some(12)
        );
    }

    #[test]
    fn rejects_truncated_section_table() {
        let mut bytes = elf64_fixture();
        bytes.truncate(0x120);
        let err = BinaryInfo::parse(&bytes).unwrap_err();
        assert!(err.contains("section header table"), "{err}");
    }

    /// ELF64 with `.dynsym`, `.dynstr`, `.rela.plt` and `.plt`: imports
    /// `puts` and `exit` mapped to PLT stubs.
    fn elf64_imports_fixture() -> Vec<u8> {
        let mut bytes = vec![0u8; 0x400];
        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2;
        bytes[5] = 1;
        bytes[6] = 1;
        bytes[0x12..0x14].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        let shoff = 0x200u64;
        bytes[0x28..0x30].copy_from_slice(&shoff.to_le_bytes());
        bytes[0x3A..0x3C].copy_from_slice(&64u16.to_le_bytes());
        bytes[0x3C..0x3E].copy_from_slice(&7u16.to_le_bytes());
        bytes[0x3E..0x40].copy_from_slice(&6u16.to_le_bytes());

        let names = b"\0.text\0.plt\0.dynstr\0.dynsym\0.rela.plt\0.shstrtab\0";
        bytes[0x180..0x180 + names.len()].copy_from_slice(names);
        bytes[0x60..0x70].copy_from_slice(&[0x90, 0x90, 0xC3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90]);
        // .dynstr at 0xA0: \0puts\0exit\0
        let dynstr = b"\0puts\0exit\0";
        bytes[0xA0..0xA0 + dynstr.len()].copy_from_slice(dynstr);
        // .dynsym at 0xB0: null, puts (undefined), exit (undefined).
        let write_sym = |bytes: &mut Vec<u8>, index: usize, name: u32| {
            let at = 0xB0 + index * 24;
            bytes[at..at + 4].copy_from_slice(&name.to_le_bytes());
            bytes[at + 4] = 0x12; // STB_GLOBAL | STT_FUNC
            bytes[at + 6..at + 8].copy_from_slice(&0u16.to_le_bytes()); // SHN_UNDEF
        };
        write_sym(&mut bytes, 0, 0);
        write_sym(&mut bytes, 1, 1); // "puts"
        write_sym(&mut bytes, 2, 6); // "exit"
        // .rela.plt at 0x100: 2 * 24 bytes.
        for (index, (offset, sym)) in [(0x1010u64, 1u64), (0x1018, 2)].into_iter().enumerate() {
            let at = 0x100 + index * 24;
            bytes[at..at + 8].copy_from_slice(&offset.to_le_bytes());
            bytes[at + 8..at + 16].copy_from_slice(&((sym << 32) | 7).to_le_bytes());
        }

        let write_section = |bytes: &mut Vec<u8>,
                             index: usize,
                             name: u32,
                             kind: u32,
                             flags: u64,
                             addr: u64,
                             off: u64,
                             size: u64,
                             link: u32,
                             entsize: u64| {
            let at = 0x200 + index * 64;
            bytes[at..at + 4].copy_from_slice(&name.to_le_bytes());
            bytes[at + 4..at + 8].copy_from_slice(&kind.to_le_bytes());
            bytes[at + 8..at + 16].copy_from_slice(&flags.to_le_bytes());
            bytes[at + 16..at + 24].copy_from_slice(&addr.to_le_bytes());
            bytes[at + 24..at + 32].copy_from_slice(&off.to_le_bytes());
            bytes[at + 32..at + 40].copy_from_slice(&size.to_le_bytes());
            bytes[at + 40..at + 44].copy_from_slice(&link.to_le_bytes());
            bytes[at + 56..at + 64].copy_from_slice(&entsize.to_le_bytes());
        };
        write_section(&mut bytes, 1, 1, 1, 0x6, 0x1000, 0x60, 0x10, 0, 0);
        write_section(&mut bytes, 2, 7, 1, 0x6, 0x1100, 0x70, 0x30, 0, 16);
        write_section(&mut bytes, 3, 12, 3, 2, 0, 0xA0, dynstr.len() as u64, 0, 0);
        write_section(&mut bytes, 4, 20, 11, 2, 0, 0xB0, 72, 3, 24);
        write_section(&mut bytes, 5, 28, 4, 2, 0, 0x100, 48, 4, 24);
        write_section(&mut bytes, 6, 38, 3, 0, 0, 0x180, names.len() as u64, 0, 0);
        bytes
    }

    #[test]
    fn parses_elf_imports_and_plt_symbols() {
        let info = BinaryInfo::parse(&elf64_imports_fixture()).unwrap().unwrap();
        let imports: Vec<_> = info
            .imports
            .iter()
            .map(|import| {
                (
                    import.name.as_str(),
                    import.slot,
                    import.stub,
                    import.kind,
                )
            })
            .collect();
        assert_eq!(
            imports,
            vec![
                ("exit", Some(0x1018), Some(0x1120), SymbolKind::Function),
                ("puts", Some(0x1010), Some(0x1110), SymbolKind::Function),
            ]
        );
        assert!(info.symbols.iter().any(|symbol| {
            symbol.address == 0x1110
                && symbol.name == "puts"
                && symbol.kind == SymbolKind::Function
        }));
        assert!(info.symbols.iter().any(|symbol| {
            symbol.address == 0x1120
                && symbol.name == "exit"
                && symbol.kind == SymbolKind::Function
        }));
    }
}
