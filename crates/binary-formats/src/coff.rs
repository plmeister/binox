//! COFF object file parser (.obj).

use super::{BinaryFormat, BinaryInfo, Section, Symbol, SymbolKind, c_string, read_u16, read_u32};

const COFF_HEADER_SIZE: usize = 20;
const SECTION_HEADER_SIZE: usize = 40;
const SYMBOL_RECORD_SIZE: usize = 18;

/// Parsed COFF object file metadata attached to a [`BinaryInfo`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CoffInfo {
    pub machine: u16,
    pub characteristics: u16,
    pub symbols_count: u32,
}

pub fn looks_like_coff(head: &[u8]) -> bool {
    if head.len() < COFF_HEADER_SIZE {
        return false;
    }
    let machine = u16::from_le_bytes([head[0], head[1]]);
    let sections = u16::from_le_bytes([head[2], head[3]]);
    let opt_header_size = u16::from_le_bytes([head[16], head[17]]);
    let characteristics = u16::from_le_bytes([head[18], head[19]]);

    let valid_machine = matches!(machine, 0x014c | 0x8664 | 0x01c0 | 0xaa64 | 0x0162 | 0x0166);
    valid_machine && sections > 0 && opt_header_size == 0 && (characteristics & 0x0002) != 0
}

pub fn parse_file(
    len: u64,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
) -> Result<Option<BinaryInfo>, String> {
    let head = read(0, len.min(1024) as usize);
    if !looks_like_coff(&head) {
        return Ok(None);
    }
    if len > 64 * 1024 * 1024 {
        return Err(format!("COFF object file is too large ({len} bytes)"));
    }
    let bytes = read(0, len as usize);
    if bytes.len() < COFF_HEADER_SIZE {
        return Err("truncated COFF header".into());
    }

    let _machine = read_u16(&bytes, 0, true)?;
    let section_count = read_u16(&bytes, 2, true)? as usize;
    let symbol_table_ptr = read_u32(&bytes, 8, true)? as usize;
    let symbol_count = read_u32(&bytes, 12, true)? as usize;
    let _characteristics = read_u16(&bytes, 18, true)?;

    let sections_start = COFF_HEADER_SIZE;
    let sections_end = sections_start
        .checked_add(
            section_count
                .checked_mul(SECTION_HEADER_SIZE)
                .ok_or("COFF sections overflow")?,
        )
        .ok_or("COFF sections offset overflow")?;
    if sections_end > bytes.len() {
        return Err("COFF section headers extend past end of file".into());
    }

    let mut sections = Vec::with_capacity(section_count);
    for idx in 0..section_count {
        let entry_off = sections_start + idx * SECTION_HEADER_SIZE;
        let name_bytes = &bytes[entry_off..entry_off + 8];
        let name = if name_bytes.starts_with(b"/") {
            let offset_str = std::str::from_utf8(&name_bytes[1..])
                .unwrap_or("0")
                .trim_end_matches('\0');
            let str_off = offset_str.parse::<usize>().unwrap_or(0);
            let string_table_offset = symbol_table_ptr + symbol_count * SYMBOL_RECORD_SIZE;
            parse_string_table_entry(&bytes, string_table_offset + str_off)
        } else {
            c_string(name_bytes, 0)
        };

        let size_of_raw_data = read_u32(&bytes, entry_off + 16, true)? as u64;
        let pointer_to_raw_data = read_u32(&bytes, entry_off + 20, true)? as u64;
        let characteristics_sec = read_u32(&bytes, entry_off + 36, true)?;
        let executable =
            (characteristics_sec & 0x20_0000) != 0 || (characteristics_sec & 0x0000_0020) != 0;

        if pointer_to_raw_data != 0 && size_of_raw_data > 0 {
            let end = pointer_to_raw_data.saturating_add(size_of_raw_data);
            if end <= len {
                sections.push(Section {
                    name,
                    offset: pointer_to_raw_data,
                    size: size_of_raw_data,
                    address: 0,
                    executable,
                    nobits: false,
                });
            }
        }
    }

    let mut symbols = Vec::new();
    if symbol_table_ptr != 0 && symbol_count > 0 {
        let string_table_offset = symbol_table_ptr + symbol_count * SYMBOL_RECORD_SIZE;
        let mut idx = 0usize;
        while idx < symbol_count {
            let sym_off = symbol_table_ptr + idx * SYMBOL_RECORD_SIZE;
            if sym_off + SYMBOL_RECORD_SIZE > bytes.len() {
                break;
            }
            let name_raw = &bytes[sym_off..sym_off + 8];
            let name = if let [0, 0, 0, 0, rest @ ..] = name_raw {
                let str_off = u32::from_le_bytes(rest.try_into().unwrap()) as usize;
                parse_string_table_entry(&bytes, string_table_offset + str_off)
            } else {
                c_string(name_raw, 0)
            };
            let value = read_u32(&bytes, sym_off + 8, true)? as u64;
            let section_number = read_u16(&bytes, sym_off + 12, true)? as i16;
            let num_aux = bytes[sym_off + 17] as usize;

            if section_number > 0 && (section_number as usize) <= sections.len() && !name.is_empty()
            {
                let sec = &sections[section_number as usize - 1];
                let address = sec.offset.saturating_add(value);
                symbols.push(Symbol {
                    name,
                    address,
                    size: 0,
                    kind: SymbolKind::Function,
                });
            }
            idx += 1 + num_aux;
        }
    }

    Ok(Some(BinaryInfo {
        format: BinaryFormat::CoffObj,
        sections,
        image_base: 0,
        entry: None,
        little_endian: true,
        symbols,
        imports: Vec::new(),
        clr: None,
        java: None,
        dex: None,
        apk: None,
        pdb: None,
        wasm: None,
        dwarf: None,
        go_pclntab: None,
    }))
}

fn parse_string_table_entry(bytes: &[u8], offset: usize) -> String {
    if offset + 4 > bytes.len() {
        return String::new();
    }
    let mut end = offset;
    while end < bytes.len() && bytes[end] != 0 {
        end += 1;
    }
    String::from_utf8_lossy(&bytes[offset..end]).into_owned()
}
