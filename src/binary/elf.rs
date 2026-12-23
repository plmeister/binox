//! ELF section-table parser (32- and 64-bit, little- and big-endian).

use super::{BinaryFormat, BinaryInfo, Section, Symbol, SymbolKind, c_string, read_u16, read_u32, read_u64};

const SHF_EXECINSTR: u64 = 0x4;
const MAX_SECTIONS: usize = 65_536;

/// Parse an ELF file using random-access reads, so huge documents do not have
/// to be loaded into memory just to list their sections.
pub fn parse_file(
    len: u64,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
) -> Result<Option<BinaryInfo>, String> {
    if len < 16 {
        return Ok(None);
    }
    let head = read(0, len.min(64) as usize);
    if !head.starts_with(b"\x7fELF") {
        return Ok(None);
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
            symbols: Vec::new(),
            clr: None,
            java: None,
            pdb: None,
        }));
    }
    if shnum > MAX_SECTIONS {
        return Err(format!("ELF section count {shnum} is too large"));
    }

    let table_len = shentsize.saturating_mul(shnum);
    let table = read(shoff, table_len);
    let headers: Vec<RawSection> = (0..shnum)
        .filter_map(|index| parse_header(&table, index * shentsize, is_64, le))
        .collect();

    // Section names live in the section named by `e_shstrndx`.
    let names = headers
        .get(shstrndx)
        .filter(|header| header.kind != 0 && header.size > 0)
        .map(|header| read(header.offset, clamp_usize(header.size)));

    let symbols = parse_symbols(&headers, is_64, le, read);
    let sections = headers
        .iter()
        .filter(|header| header.kind != 0)
        .map(|header| Section {
            name: names
                .as_deref()
                .and_then(|table| {
                    let at = usize::try_from(header.name_offset).ok()?;
                    (at < table.len()).then(|| c_string(table, at))
                })
                .unwrap_or_else(|| format!("section_{}", header.name_offset)),
            offset: header.offset,
            size: header.size,
            address: header.address,
            executable: header.flags & SHF_EXECINSTR != 0,
        })
        .collect();

    Ok(Some(BinaryInfo { format, sections, symbols, clr: None, java: None, pdb: None }))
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
    // Prefer functions when several symbols share an address, then dedupe.
    symbols.sort_by(|a, b| {
        a.address
            .cmp(&b.address)
            .then_with(|| kind_priority(a.kind).cmp(&kind_priority(b.kind)))
            .then_with(|| a.name.cmp(&b.name))
    });
    symbols.dedup_by(|a, b| a.address == b.address && a.name == b.name);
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
    /// Section header table index of the linked string table (for symbol tables).
    link: u32,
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

    #[test]
    fn rejects_truncated_section_table() {
        let mut bytes = elf64_fixture();
        bytes.truncate(0x120);
        let info = BinaryInfo::parse(&bytes).unwrap().unwrap();
        // It may stop early, but must not panic.
        assert!(info.sections.len() <= 1);
    }
}
