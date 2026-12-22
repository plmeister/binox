//! PE/COFF section parser (PE32 and PE32+).

use super::{BinaryFormat, BinaryInfo, Section, c_string, read_u16, read_u32};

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
    let magic = read_u16(&read(optional_at, 2), 0, true)?;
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

    Ok(Some(BinaryInfo { format, sections }))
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
