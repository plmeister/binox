//! PE/COFF section parser (PE32 and PE32+).

use super::{BinaryFormat, BinaryInfo, Import, Section, Symbol, SymbolKind, c_string, gopclntab, read_u16, read_u32, read_u64};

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
    let prefix = read(0, len.min(2) as usize);
    if prefix != b"MZ" {
        return Ok(None);
    }
    if len < 0x40 {
        return Err("truncated MZ/PE header".into());
    }
    let dos = read(0, 0x40);
    if !looks_like_mz(&dos) {
        return Ok(None);
    }
    let e_lfanew = read_u32(&dos, 0x3C, true)? as u64;
    if e_lfanew >= len {
        return Err("PE header offset lies past end of file".into());
    }
    let signature = read(e_lfanew, 4);
    if signature != b"PE\0\0" {
        if signature.len() < 4 && b"PE\0\0".starts_with(&signature) {
            return Err("truncated PE signature".into());
        }
        // Plain DOS executables are valid but unsupported containers.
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
    let table_len = section_count.saturating_mul(40) as u64;
    if table_at.checked_add(table_len).is_none_or(|end| end > len) {
        return Err("PE section table extends past end of file".into());
    }
    let table = read(table_at, table_len as usize);
    if table.len() < section_count.saturating_mul(40) {
        return Err("truncated PE section table".into());
    }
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
    let image_base = if magic == 0x20B {
        read_u64(&optional, 24, true).unwrap_or(0)
    } else {
        read_u32(&optional, 28, true).unwrap_or(0) as u64
    };
    let entry = read_u32(&optional, 16, true)
        .ok()
        .filter(|rva| *rva != 0)
        .map(u64::from);
    let mut imports = Vec::new();
    if optional_size_read >= 0x70 {
        parse_imports(len, read, &optional, magic, &sections, &mut imports);
        parse_import_thunks(
            len,
            read,
            magic,
            image_base,
            &sections,
            &mut imports,
            &mut symbols,
        );
        parse_pdata(len, read, &optional, magic, &sections, &mut symbols);
    }
    let go_pclntab = gopclntab::parse_in_sections(&sections, read);
    if let Some(info) = go_pclntab.as_ref() {
        gopclntab::apply_symbols(info, &mut symbols);
    }
    sort_dedupe_symbols(&mut symbols);
    Ok(Some(BinaryInfo {
        format,
        sections,
        image_base,
        entry,
        little_endian: true,
        symbols,
        imports,
        clr: None,
        java: None,
        dex: None,
        apk: None,
        pdb: None,
        wasm: None,
        dwarf: None,
        go_pclntab,
    }))
}

fn rva_to_offset(sections: &[Section], rva: u64) -> Option<u64> {
    sections.iter().find_map(|section| {
        (rva >= section.address && rva < section.address.saturating_add(section.size))
            .then(|| section.offset + (rva - section.address))
    })
}

fn parse_imports(
    len: u64,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
    optional: &[u8],
    magic: u16,
    sections: &[Section],
    imports: &mut Vec<Import>,
) {
    let (count_at, dirs_at) = if magic == 0x20B {
        (108usize, 112usize)
    } else {
        (92usize, 96usize)
    };
    let Ok(dir_count) = read_u32(optional, count_at, true) else {
        return;
    };
    if dir_count <= 1 || optional.len() < dirs_at + 16 {
        return;
    }
    let Ok(import_rva) = read_u32(optional, dirs_at + 8, true) else {
        return;
    };
    let Ok(import_size) = read_u32(optional, dirs_at + 12, true) else {
        return;
    };
    if import_rva == 0 || import_size == 0 || import_size > 16 * 1024 * 1024 {
        return;
    }
    let Some(dir_offset) = rva_to_offset(sections, import_rva as u64) else {
        return;
    };
    if dir_offset >= len {
        return;
    }
    let descriptors = read(dir_offset, import_size as usize);
    let ptr_size = if magic == 0x20B { 8usize } else { 4usize };
    for descriptor in descriptors.chunks_exact(20).take(1024) {
        let all_zero = descriptor.iter().all(|&b| b == 0);
        if all_zero {
            break;
        }
        let Ok(original_first_thunk) = read_u32(descriptor, 0, true) else {
            continue;
        };
        let Ok(name_rva) = read_u32(descriptor, 12, true) else {
            continue;
        };
        let Ok(first_thunk) = read_u32(descriptor, 16, true) else {
            continue;
        };
        let library = rva_to_offset(sections, name_rva as u64)
            .filter(|&offset| offset < len)
            .map(|offset| c_string(&read(offset, 256), 0))
            .filter(|name| !name.is_empty());
        let thunk_rva = if original_first_thunk != 0 {
            original_first_thunk
        } else {
            first_thunk
        };
        let Some(thunk_offset) = rva_to_offset(sections, thunk_rva as u64) else {
            continue;
        };
        for index in 0..4096usize {
            let at = thunk_offset.saturating_add((index * ptr_size) as u64);
            if at + ptr_size as u64 > len {
                break;
            }
            let entry = read(at, ptr_size);
            if entry.len() < ptr_size {
                break;
            }
            let value = if ptr_size == 8 {
                u64::from_le_bytes(entry[..8].try_into().unwrap())
            } else {
                u32::from_le_bytes(entry[..4].try_into().unwrap()) as u64
            };
            if value == 0 {
                break;
            }
            let ordinal_bit = if ptr_size == 8 {
                1u64 << 63
            } else {
                1u64 << 31
            };
            let name = if value & ordinal_bit != 0 {
                format!("ordinal_{}", value & 0xFFFF)
            } else {
                let name_rva = value as u32;
                let Some(name_offset) = rva_to_offset(sections, name_rva as u64) else {
                    continue;
                };
                let raw = read(name_offset, 256);
                if raw.len() < 3 {
                    continue;
                }
                c_string(&raw, 2)
            };
            if name.is_empty() {
                continue;
            }
            imports.push(Import {
                name,
                library: library.clone(),
                slot: Some(first_thunk as u64 + (index * ptr_size) as u64),
                stub: None,
                kind: SymbolKind::Function,
            });
        }
    }
}

fn parse_import_thunks(
    len: u64,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
    magic: u16,
    image_base: u64,
    sections: &[Section],
    imports: &mut [Import],
    symbols: &mut Vec<Symbol>,
) {
    use std::collections::BTreeMap;
    let mut slots: BTreeMap<u64, usize> = BTreeMap::new();
    for (index, import) in imports.iter().enumerate() {
        if import.kind == SymbolKind::Function
            && let Some(slot) = import.slot
        {
            slots.insert(slot, index);
        }
    }
    if slots.is_empty() {
        return;
    }
    let is_64 = magic == 0x20B;
    for section in sections.iter().filter(|section| section.executable) {
        if section.size == 0 {
            continue;
        }
        let take = section.size.min(16 * 1024 * 1024) as usize;
        if section.offset >= len {
            continue;
        }
        let take = take.min((len - section.offset) as usize);
        let data = read(section.offset, take);
        for at in 0..data.len().saturating_sub(5) {
            // x64: FF 25 disp32 (jmp qword ptr [rip+disp]); x86: FF 25 abs32.
            if data[at] != 0xFF || data[at + 1] != 0x25 {
                continue;
            }
            let raw = u32::from_le_bytes([
                data[at + 2],
                data[at + 3],
                data[at + 4],
                data[at + 5],
            ]) as u64;
            let target = if is_64 {
                let next = section.address + at as u64 + 6;
                next.wrapping_add((raw as u32 as i32) as i64 as u64)
            } else if raw >= image_base && image_base != 0 {
                raw - image_base
            } else {
                raw
            };
            let Some(&index) = slots.get(&target) else {
                continue;
            };
            let stub = section.address + at as u64;
            if imports[index].stub.is_none() {
                imports[index].stub = Some(stub);
            }
            symbols.push(Symbol {
                name: imports[index].name.clone(),
                address: stub,
                size: 0,
                kind: SymbolKind::Function,
            });
        }
    }
}

fn parse_pdata(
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
    let Ok(dir_count) = read_u32(optional, count_at, true) else {
        return;
    };
    if dir_count <= 3 || optional.len() < dirs_at + 4 * 8 {
        return;
    }
    let Ok(rva) = read_u32(optional, dirs_at + 3 * 8, true) else {
        return;
    };
    let Ok(size) = read_u32(optional, dirs_at + 3 * 8 + 4, true) else {
        return;
    };
    if rva == 0 || size == 0 || size > 4 * 1024 * 1024 {
        return;
    }
    let Some(offset) = rva_to_offset(sections, rva as u64) else {
        return;
    };
    if offset >= len {
        return;
    }
    let table = read(offset, size as usize);
    let mut seen = std::collections::BTreeSet::new();
    for entry in table.chunks_exact(12) {
        let (Ok(begin), Ok(end)) = (read_u32(entry, 0, true), read_u32(entry, 4, true)) else {
            continue;
        };
        if begin == 0 || end <= begin {
            continue;
        }
        let begin64 = begin as u64;
        let end64 = end as u64;
        let in_code = sections.iter().any(|section| {
            section.executable
                && begin64 >= section.address
                && end64 <= section.address.saturating_add(section.size)
        });
        if !in_code || !seen.insert(begin64) {
            continue;
        }
        let existing = symbols
            .iter_mut()
            .find(|symbol| symbol.address == begin64 && symbol.kind == SymbolKind::Function);
        if let Some(symbol) = existing {
            if symbol.size == 0 {
                symbol.size = end64 - begin64;
            }
        } else if !symbols.iter().any(|symbol| symbol.address == begin64) {
            symbols.push(Symbol {
                name: format!("sub_{begin:x}"),
                address: begin64,
                size: end64 - begin64,
                kind: SymbolKind::Function,
            });
        }
    }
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
    use crate::BinaryInfo;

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

    /// PE32 with one import (`KERNEL32.dll!CreateFileA`) and one `.pdata`
    /// RUNTIME_FUNCTION covering `0x1000..0x1010`.
    fn pe32_imports_pdata_fixture() -> Vec<u8> {
        let mut bytes = vec![0u8; 0x400];
        bytes[..2].copy_from_slice(b"MZ");
        let e_lfanew = 0x80u32;
        bytes[0x3C..0x40].copy_from_slice(&e_lfanew.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        bytes[coff + 2..coff + 4].copy_from_slice(&2u16.to_le_bytes());
        bytes[coff + 16..coff + 18].copy_from_slice(&0xE0u16.to_le_bytes());
        let optional = coff + 20;
        bytes[optional..optional + 2].copy_from_slice(&0x10Bu16.to_le_bytes());
        bytes[optional + 28..optional + 32].copy_from_slice(&0x400000u32.to_le_bytes());
        bytes[optional + 92..optional + 96].copy_from_slice(&4u32.to_le_bytes());
        let dirs = optional + 96;
        bytes[dirs + 8..dirs + 12].copy_from_slice(&0x2000u32.to_le_bytes());
        bytes[dirs + 12..dirs + 16].copy_from_slice(&0x40u32.to_le_bytes());
        bytes[dirs + 24..dirs + 28].copy_from_slice(&0x20A0u32.to_le_bytes());
        bytes[dirs + 28..dirs + 32].copy_from_slice(&24u32.to_le_bytes());

        let table = optional + 0xE0;
        let mut write_section = |index: usize,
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
        write_section(0, b".text\0\0\0", 0x1000, 0x40, 0x40, 0x200, 0x6000_0020);
        write_section(1, b".idata\0\0", 0x2000, 0x100, 0x100, 0x280, 0xC000_0040);
        // x86 import thunk at RVA 0x1000: FF 25 abs32 -> [VA 0x402040] (IAT slot).
        bytes[0x200..0x206].copy_from_slice(&[0xFF, 0x25, 0x40, 0x20, 0x40, 0x00]);
        bytes[0x206..0x208].copy_from_slice(&[0xC3, 0x90]);

        // `.idata` at file 0x280, RVA 0x2000.
        let descriptor = 0x280;
        bytes[descriptor..descriptor + 4].copy_from_slice(&0x2020u32.to_le_bytes());
        bytes[descriptor + 12..descriptor + 16].copy_from_slice(&0x2060u32.to_le_bytes());
        bytes[descriptor + 16..descriptor + 20].copy_from_slice(&0x2040u32.to_le_bytes());
        // OriginalFirstThunk at RVA 0x2020 (file 0x2A0) -> hint/name RVA 0x2080.
        bytes[0x2A0..0x2A4].copy_from_slice(&0x2080u32.to_le_bytes());
        // DLL name at RVA 0x2060 (file 0x2E0).
        bytes[0x2E0..0x2E0 + 13].copy_from_slice(b"KERNEL32.dll\0");
        // Hint/name at RVA 0x2080 (file 0x300).
        bytes[0x302..0x302 + 12].copy_from_slice(b"CreateFileA\0");
        // RUNTIME_FUNCTIONs at RVA 0x20A0 (file 0x320): thunk + plain function.
        bytes[0x320..0x324].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[0x324..0x328].copy_from_slice(&0x1008u32.to_le_bytes());
        bytes[0x32C..0x330].copy_from_slice(&0x1010u32.to_le_bytes());
        bytes[0x330..0x334].copy_from_slice(&0x1020u32.to_le_bytes());
        bytes
    }

    #[test]
    fn parses_pe_imports_image_base_and_pdata_functions() {
        let info = BinaryInfo::parse(&pe32_imports_pdata_fixture())
            .unwrap()
            .unwrap();
        assert_eq!(info.image_base, 0x400000);
        let imports: Vec<_> = info
            .imports
            .iter()
            .map(|import| {
                (
                    import.name.as_str(),
                    import.library.as_deref(),
                    import.slot,
                    import.kind,
                )
            })
            .collect();
        assert_eq!(
            imports,
            vec![(
                "CreateFileA",
                Some("KERNEL32.dll"),
                Some(0x2040),
                SymbolKind::Function
            )]
        );
        assert_eq!(info.imports[0].stub, Some(0x1000));
        let thunk_symbol = info
            .symbols
            .iter()
            .find(|symbol| symbol.address == 0x1000)
            .expect("import thunk symbol");
        assert_eq!(thunk_symbol.name, "CreateFileA");
        assert_eq!(thunk_symbol.size, 0x8);
        assert_eq!(thunk_symbol.kind, SymbolKind::Function);
        let pdata_symbol = info
            .symbols
            .iter()
            .find(|symbol| symbol.address == 0x1010)
            .expect("pdata function symbol");
        assert_eq!(pdata_symbol.name, "sub_1010");
        assert_eq!(pdata_symbol.size, 0x10);
        assert_eq!(pdata_symbol.kind, SymbolKind::Function);
        assert_eq!(info.address_to_offset(0x1000), Some(0x200));
        assert_eq!(info.address_to_offset(0x401000), Some(0x200));
        assert_eq!(info.offset_to_address(0x200), Some(0x1000));
    }
}
