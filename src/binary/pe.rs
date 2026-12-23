//! PE/COFF section parser (PE32 and PE32+).

use super::{BinaryFormat, BinaryInfo, Section, Symbol, SymbolKind, c_string, read_u16, read_u32};

const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const MAX_SECTIONS: usize = 16_384;

pub fn looks_like_mz(head: &[u8]) -> bool {
    head.starts_with(b"MZ") && head.len() >= 0x40
}

pub fn parse_file(
    len: u64,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
) -> Result<Option<BinaryInfo>, String> {
    if len < 0x40 {
        return Ok(None);
    }
    let dos = read(0, 0x40);
    if !looks_like_mz(&dos) {
        return Ok(None);
    }
    let e_lfanew = read_u32(&dos, 0x3C, true)? as u64;
    if read(e_lfanew, 4) != b"PE\0\0" {
        return Ok(None);
    }
    let coff_at = e_lfanew
        .checked_add(4)
        .ok_or_else(|| "PE header overflow".to_string())?;
    let coff = read(coff_at, 20);
    let section_count = read_u16(&coff, 2, true)? as usize;
    let optional_size = read_u16(&coff, 16, true)? as usize;
    if section_count > MAX_SECTIONS {
        return Err(format!("PE section count {section_count} is too large"));
    }
    let optional_at = coff_at + 20;
    let symbol_table_ptr = read_u32(&coff, 8, true)? as u64;
    let symbol_count = read_u32(&coff, 12, true)? as usize;
    let optional_size_read = optional_size as u64;
    let optional = read(optional_at, optional_size as usize);
    let magic = read_u16(&optional, 0, true)?;
    let format = match magic {
        0x10B => BinaryFormat::Pe32,
        0x20B => BinaryFormat::Pe32Plus,
        other => return Err(format!("unknown PE optional header magic 0x{other:X}")),
    };

    let table_at = optional_at + optional_size as u64;
    let table = read(table_at, section_count.saturating_mul(40));
    let mut sections = Vec::with_capacity(section_count);
    for index in 0..section_count {
        let at = index * 40;
        if at + 40 > table.len() {
            break;
        }
        let name = c_string(&table[at..at + 8], 0);
        let virtual_size = read_u32(&table, at + 8, true)? as u64;
        let address = read_u32(&table, at + 12, true)? as u64;
        let raw_size = read_u32(&table, at + 16, true)? as u64;
        let offset = read_u32(&table, at + 20, true)? as u64;
        let characteristics = read_u32(&table, at + 36, true)?;
        let size = if raw_size > 0 { raw_size } else { virtual_size };
        let executable = characteristics & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE) != 0;
        sections.push(Section {
            name,
            offset,
            size,
            address,
            executable,
        });
    }

    let mut symbols = Vec::new();
    if symbol_table_ptr != 0 && symbol_count != 0 && symbol_count < 1_000_000 {
        parse_coff_symbols(
            len,
            read,
            symbol_table_ptr,
            symbol_count,
            &sections,
            &mut symbols,
        );
    }
    if optional_size_read >= 0x60 {
        parse_exports(len, read, &optional, magic, &sections, &mut symbols);
    }
    sort_dedupe_symbols(&mut symbols);
    Ok(Some(BinaryInfo {
        format,
        sections,
        symbols,
        clr: None,
        java: None,
        pdb: None,
    }))
}

fn rva_to_offset(sections: &[Section], rva: u64) -> Option<u64> {
    sections.iter().find_map(|section| {
        if rva >= section.address && rva < section.address.saturating_add(section.size) {
            Some(section.offset + (rva - section.address))
        } else {
            None
        }
    })
}

fn parse_coff_symbols(
    len: u64,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
    table_ptr: u64,
    symbol_count: usize,
    sections: &[Section],
    symbols: &mut Vec<Symbol>,
) {
    let table_len = symbol_count.saturating_mul(18) as u64;
    if table_ptr >= len {
        return;
    }
    let table = read(table_ptr, table_len.min(64 * 1024 * 1024) as usize);
    let string_table_at = table_ptr.saturating_add(table_len);
    let string_table_size = if string_table_at < len {
        let header = read(string_table_at, 4);
        read_u32(&header, 0, true).unwrap_or(0) as usize
    } else {
        0
    };
    let strings = if string_table_size >= 4 && string_table_size <= 64 * 1024 * 1024 {
        read(string_table_at, string_table_size)
    } else {
        Vec::new()
    };
    let mut index = 0usize;
    while index < symbol_count {
        let at = index * 18;
        if at + 18 > table.len() {
            break;
        }
        let record = &table[at..at + 18];
        let aux = record[17] as usize;
        index += 1 + aux;
        let raw_name = &record[..8];
        let name = if raw_name[..4] == [0, 0, 0, 0] {
            let Some(offset) = read_u32(raw_name, 4, true).ok().map(|v| v as usize) else {
                continue;
            };
            if offset >= strings.len() {
                continue;
            }
            c_string(&strings, offset)
        } else {
            c_string(raw_name, 0)
        };
        if name.is_empty() {
            continue;
        }
        let Ok(value) = read_u32(record, 8, true) else {
            continue;
        };
        let Ok(section_no) = read_u16(record, 12, true) else {
            continue;
        };
        let section_no = section_no as i16;
        if section_no <= 0 {
            continue;
        }
        let Some(section) = sections.get(section_no as usize - 1) else {
            continue;
        };
        let symbol_type = read_u16(record, 14, true).unwrap_or(0);
        let kind = if symbol_type & 0x20 != 0 {
            SymbolKind::Function
        } else {
            SymbolKind::Other
        };
        symbols.push(Symbol {
            name,
            address: section.address.saturating_add(value as u64),
            size: 0,
            kind,
        });
    }
}

fn parse_exports(
    len: u64,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
    optional: &[u8],
    magic: u16,
    sections: &[Section],
    symbols: &mut Vec<Symbol>,
) {
    let (count_at, dirs_at) = if magic == 0x20B {
        (108usize, 112usize)
    } else {
        (92usize, 96usize)
    };
    if optional.len() < dirs_at + 8 {
        return;
    }
    let Ok(dir_count) = read_u32(optional, count_at, true) else {
        return;
    };
    if dir_count == 0 {
        return;
    }
    let Ok(export_rva) = read_u32(optional, dirs_at, true) else {
        return;
    };
    let Ok(export_size) = read_u32(optional, dirs_at + 4, true) else {
        return;
    };
    let export_rva = export_rva as u64;
    let export_size = export_size as u64;
    if export_rva == 0 || export_size == 0 {
        return;
    }
    let Some(dir_offset) = rva_to_offset(sections, export_rva) else {
        return;
    };
    if dir_offset >= len {
        return;
    }
    let dir = read(dir_offset, 40);
    if dir.len() < 40 {
        return;
    }
    let Ok(num_functions) = read_u32(&dir, 20, true) else {
        return;
    };
    let Ok(num_names) = read_u32(&dir, 24, true) else {
        return;
    };
    let (Ok(functions_rva), Ok(names_rva), Ok(ordinals_rva)) = (
        read_u32(&dir, 28, true),
        read_u32(&dir, 32, true),
        read_u32(&dir, 36, true),
    ) else {
        return;
    };
    if num_names == 0 || num_names > 65_536 || num_functions == 0 {
        return;
    }
    let (Some(functions_off), Some(names_off), Some(ordinals_off)) = (
        rva_to_offset(sections, functions_rva as u64),
        rva_to_offset(sections, names_rva as u64),
        rva_to_offset(sections, ordinals_rva as u64),
    ) else {
        return;
    };
    let functions = read(functions_off, num_functions as usize * 4);
    let names = read(names_off, num_names as usize * 4);
    let ordinals = read(ordinals_off, num_names as usize * 2);
    for i in 0..num_names as usize {
        let Some(name_entry) = i.checked_mul(4) else {
            break;
        };
        let Ok(name_rva) = read_u32(&names, name_entry, true) else {
            continue;
        };
        let Some(name_off) = rva_to_offset(sections, name_rva as u64) else {
            continue;
        };
        if name_off >= len {
            continue;
        }
        let raw = read(name_off, 256);
        if raw.is_empty() {
            continue;
        }
        let name = c_string(&raw, 0);
        if name.is_empty() {
            continue;
        }
        let Some(ord_at) = i.checked_mul(2) else {
            continue;
        };
        let Ok(ordinal) = read_u16(&ordinals, ord_at, true) else {
            continue;
        };
        let Some(func_at) = (ordinal as usize).checked_mul(4) else {
            continue;
        };
        let Ok(func_rva) = read_u32(&functions, func_at, true) else {
            continue;
        };
        let func_rva = func_rva as u64;
        if func_rva == 0
            || (func_rva >= export_rva && func_rva < export_rva.saturating_add(export_size))
        {
            continue;
        }
        symbols.push(Symbol {
            name,
            address: func_rva,
            size: 0,
            kind: SymbolKind::Function,
        });
    }
}

fn sort_dedupe_symbols(symbols: &mut Vec<Symbol>) {
    symbols.sort_by(|a, b| {
        a.address
            .cmp(&b.address)
            .then_with(|| {
                let priority = |kind| match kind {
                    SymbolKind::Function => 0,
                    SymbolKind::Object => 1,
                    SymbolKind::Other => 2,
                };
                priority(a.kind).cmp(&priority(b.kind))
            })
            .then_with(|| a.name.cmp(&b.name))
    });
    symbols.dedup_by(|a, b| a.address == b.address && a.name == b.name);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary::BinaryInfo;

    /// Build a minimal PE32 with `.text` (code) and `.data` sections.
    fn pe_fixture() -> Vec<u8> {
        let mut bytes = vec![0u8; 0x400];
        bytes[..2].copy_from_slice(b"MZ");
        let e_lfanew = 0x80u32;
        bytes[0x3C..0x40].copy_from_slice(&e_lfanew.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        bytes[coff + 2..coff + 4].copy_from_slice(&2u16.to_le_bytes()); // sections
        bytes[coff + 16..coff + 18].copy_from_slice(&0xE0u16.to_le_bytes()); // optional size
        let optional = coff + 20;
        bytes[optional..optional + 2].copy_from_slice(&0x10Bu16.to_le_bytes());
        let table = optional + 0xE0;
        #[allow(clippy::too_many_arguments)]
        let write = |bytes: &mut Vec<u8>,
                     index: usize,
                     name: &[u8],
                     va: u32,
                     vs: u32,
                     raw: u32,
                     ptr: u32,
                     flags: u32| {
            let at = table + index * 40;
            bytes[at..at + name.len()].copy_from_slice(name);
            bytes[at + 8..at + 12].copy_from_slice(&vs.to_le_bytes());
            bytes[at + 12..at + 16].copy_from_slice(&va.to_le_bytes());
            bytes[at + 16..at + 20].copy_from_slice(&raw.to_le_bytes());
            bytes[at + 20..at + 24].copy_from_slice(&ptr.to_le_bytes());
            bytes[at + 36..at + 40].copy_from_slice(&flags.to_le_bytes());
        };
        write(&mut bytes, 0, b".text\0\0\0", 0x1000, 0x10, 0x10, 0x200, 0x6000_0020);
        write(&mut bytes, 1, b".data\0\0\0", 0x2000, 0x10, 0x10, 0x210, 0xC000_0040);
        bytes[0x200..0x204].copy_from_slice(&[0x90, 0x90, 0xC3, 0x90]);
        bytes
    }

    /// Build a PE32 with a `.text` and `.edata` section carrying one export
    /// and one COFF symbol.
    fn pe32_symbols_fixture() -> Vec<u8> {
        let mut bytes = vec![0u8; 0x400];
        bytes[..2].copy_from_slice(b"MZ");
        let e_lfanew = 0x80u32;
        bytes[0x3C..0x40].copy_from_slice(&e_lfanew.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        bytes[coff + 2..coff + 4].copy_from_slice(&2u16.to_le_bytes());
        bytes[coff + 8..coff + 12].copy_from_slice(&0x320u32.to_le_bytes());
        bytes[coff + 12..coff + 16].copy_from_slice(&1u32.to_le_bytes());
        bytes[coff + 16..coff + 18].copy_from_slice(&0xE0u16.to_le_bytes());
        let optional = coff + 20;
        bytes[optional..optional + 2].copy_from_slice(&0x10Bu16.to_le_bytes());
        bytes[optional + 92..optional + 96].copy_from_slice(&1u32.to_le_bytes());
        bytes[optional + 96..optional + 100].copy_from_slice(&0x2000u32.to_le_bytes());
        bytes[optional + 100..optional + 104].copy_from_slice(&0x100u32.to_le_bytes());
        let table = optional + 0xE0;
        let mut write_section = |index: usize,
                                 name: &[u8],
                                 va: u32,
                                 vs: u32,
                                 raw_size: u32,
                                 ptr: u32,
                                 flags: u32| {
            let at = table + index * 40;
            bytes[at..at + name.len()].copy_from_slice(name);
            bytes[at + 8..at + 12].copy_from_slice(&vs.to_le_bytes());
            bytes[at + 12..at + 16].copy_from_slice(&va.to_le_bytes());
            bytes[at + 16..at + 20].copy_from_slice(&raw_size.to_le_bytes());
            bytes[at + 20..at + 24].copy_from_slice(&ptr.to_le_bytes());
            bytes[at + 36..at + 40].copy_from_slice(&flags.to_le_bytes());
        };
        write_section(0, b".text\0\0\0", 0x1000, 0x10, 0x10, 0x200, 0x6000_0020);
        write_section(1, b".edata\0\0", 0x2000, 0x100, 0x100, 0x220, 0x4000_0040);
        bytes[0x200..0x204].copy_from_slice(&[0x90, 0x90, 0xC3, 0x90]);

        // IMAGE_EXPORT_DIRECTORY at RVA 0x2000 (file 0x220).
        let dir = 0x220;
        bytes[dir + 16..dir + 20].copy_from_slice(&1u32.to_le_bytes()); // Base
        bytes[dir + 20..dir + 24].copy_from_slice(&1u32.to_le_bytes()); // NumberOfFunctions
        bytes[dir + 24..dir + 28].copy_from_slice(&1u32.to_le_bytes()); // NumberOfNames
        bytes[dir + 28..dir + 32].copy_from_slice(&0x2040u32.to_le_bytes());
        bytes[dir + 32..dir + 36].copy_from_slice(&0x2044u32.to_le_bytes());
        bytes[dir + 36..dir + 40].copy_from_slice(&0x2048u32.to_le_bytes());
        bytes[0x260..0x264].copy_from_slice(&0x1000u32.to_le_bytes()); // functions[0]
        bytes[0x264..0x268].copy_from_slice(&0x204Cu32.to_le_bytes()); // names[0]
        bytes[0x268..0x26A].copy_from_slice(&0u16.to_le_bytes()); // ordinals[0]
        let export_name = b"exported_fn\0";
        bytes[0x26C..0x26C + export_name.len()].copy_from_slice(export_name);

        // One COFF symbol `coff_fn` at section 1 + 8.
        let sym = 0x320;
        let symbol_name = b"coff_fn\0";
        bytes[sym..sym + symbol_name.len()].copy_from_slice(symbol_name);
        bytes[sym + 8..sym + 12].copy_from_slice(&8u32.to_le_bytes());
        bytes[sym + 12..sym + 14].copy_from_slice(&1u16.to_le_bytes());
        bytes[sym + 14..sym + 16].copy_from_slice(&0x20u16.to_le_bytes());
        bytes[sym + 16] = 2; // IMAGE_SYM_CLASS_EXTERNAL
        bytes[sym + 18..sym + 22].copy_from_slice(&4u32.to_le_bytes());
        bytes
    }

    #[test]
    fn extracts_coff_symbols_and_exports() {
        let info = BinaryInfo::parse(&pe32_symbols_fixture()).unwrap().unwrap();
        let summary: Vec<_> = info
            .symbols
            .iter()
            .map(|symbol| (symbol.address, symbol.name.as_str(), symbol.kind))
            .collect();
        assert_eq!(
            summary,
            vec![
                (0x1000, "exported_fn", SymbolKind::Function),
                (0x1008, "coff_fn", SymbolKind::Function),
            ]
        );
    }

    #[test]
    fn parses_pe_sections_and_exec_flags() {
        let info = BinaryInfo::parse(&pe_fixture()).unwrap().unwrap();
        assert_eq!(info.format, BinaryFormat::Pe32);
        let text = info
            .sections
            .iter()
            .find(|section| section.name == ".text")
            .expect(".text section");
        assert!(text.executable);
        assert_eq!(text.offset, 0x200);
        assert_eq!(text.address, 0x1000);
        let data = info
            .sections
            .iter()
            .find(|section| section.name == ".data")
            .expect(".data section");
        assert!(!data.executable);
    }

    #[test]
    fn mz_without_pe_signature_is_not_pe() {
        let mut bytes = pe_fixture();
        bytes[0x80..0x84].copy_from_slice(b"NE\0\0");
        assert!(BinaryInfo::parse(&bytes).unwrap().is_none());
    }
}
