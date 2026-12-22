//! ELF section-table parser (32- and 64-bit, little- and big-endian).

use super::{BinaryFormat, BinaryInfo, Section, c_string, read_u16, read_u32, read_u64};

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

    Ok(Some(BinaryInfo { format, sections }))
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
        })
    } else {
        Some(RawSection {
            name_offset: read_u32(table, at, le).ok()?,
            kind: read_u32(table, at + 4, le).ok()?,
            flags: read_u32(table, at + 8, le).ok()? as u64,
            address: read_u32(table, at + 12, le).ok()? as u64,
            offset: read_u32(table, at + 16, le).ok()? as u64,
            size: read_u32(table, at + 20, le).ok()? as u64,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary::BinaryInfo;

    /// Build a minimal little-endian ELF64 with a `.text` and `.data` section.
    fn elf64_fixture() -> Vec<u8> {
        let mut bytes = vec![0u8; 0x200];
        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2; // 64-bit
        bytes[5] = 1; // little-endian
        bytes[6] = 1;
        let shoff = 0x100u64;
        bytes[0x28..0x30].copy_from_slice(&shoff.to_le_bytes());
        bytes[0x3A..0x3C].copy_from_slice(&64u16.to_le_bytes()); // shentsize
        bytes[0x3C..0x3E].copy_from_slice(&4u16.to_le_bytes()); // shnum
        bytes[0x3E..0x40].copy_from_slice(&3u16.to_le_bytes()); // shstrndx

        // Section name string table at 0x40, size 0x20 (contents at 0x60/0x70).
        bytes[0x40..0x4E].copy_from_slice(b"\0.text\0\0.data\0");
        let write_section = |bytes: &mut Vec<u8>,
                             index: usize,
                             name: u32,
                             kind: u32,
                             flags: u64,
                             addr: u64,
                             off: u64,
                             size: u64| {
            let at = 0x100 + index * 64;
            bytes[at..at + 4].copy_from_slice(&name.to_le_bytes());
            bytes[at + 4..at + 8].copy_from_slice(&kind.to_le_bytes());
            bytes[at + 8..at + 16].copy_from_slice(&flags.to_le_bytes());
            bytes[at + 16..at + 24].copy_from_slice(&addr.to_le_bytes());
            bytes[at + 24..at + 32].copy_from_slice(&off.to_le_bytes());
            bytes[at + 32..at + 40].copy_from_slice(&size.to_le_bytes());
        };
        // 0: null section; 1: .text; 2: .data; 3: .shstrtab
        write_section(&mut bytes, 1, 1, 1, 0x6, 0x1000, 0x60, 0x10);
        write_section(&mut bytes, 2, 8, 1, 0x3, 0x2000, 0x70, 0x10);
        write_section(&mut bytes, 3, 13, 3, 0, 0, 0x40, 0x20);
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
    fn rejects_truncated_section_table() {
        let mut bytes = elf64_fixture();
        bytes.truncate(0x120);
        let info = BinaryInfo::parse(&bytes).unwrap().unwrap();
        // It may stop early, but must not panic.
        assert!(info.sections.len() <= 1);
    }
}
