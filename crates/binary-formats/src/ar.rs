//! Unix archive parser (`.ar` / static libraries).

use super::{BinaryFormat, BinaryInfo, Section, Symbol, SymbolKind};

const AR_MAGIC: &[u8; 8] = b"!<arch>\n";
const HEADER_SIZE: usize = 60;

pub fn looks_like_ar(head: &[u8]) -> bool {
    head.starts_with(AR_MAGIC)
}

pub fn parse_file(
    len: u64,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
) -> Result<Option<BinaryInfo>, String> {
    let head = read(0, len.min(64) as usize);
    if !looks_like_ar(&head) {
        return Ok(None);
    }
    if len > 256 * 1024 * 1024 {
        return Err(format!("Archive file is too large ({len} bytes)"));
    }
    let bytes = read(0, len as usize);
    if bytes.len() < 8 {
        return Err("truncated archive header".into());
    }

    let mut pos = 8usize;
    let mut sections = Vec::new();
    let mut symbols = Vec::new();

    while pos + HEADER_SIZE <= bytes.len() {
        let header = &bytes[pos..pos + HEADER_SIZE];
        if header.ends_with(b"\n") == false && &header[58..60] != b"`\n" {
            break;
        }
        let name_raw = &header[0..16];
        let name = std::str::from_utf8(name_raw)
            .unwrap_or("")
            .trim_end_matches(|c: char| c == ' ' || c == '/' || c == '\0')
            .to_string();
        let size_raw = &header[48..58];
        let size_str = std::str::from_utf8(size_raw).unwrap_or("0").trim();
        let size = size_str.parse::<u64>().unwrap_or(0);

        let data_off = pos + HEADER_SIZE;
        let data_end = data_off
            .checked_add(size as usize)
            .ok_or("archive member size overflow")?;
        if data_end > bytes.len() {
            return Err("archive member extends past end of file".into());
        }

        if !name.is_empty() && name != "/" && name != "//" && name != "__.SYMDEF" {
            sections.push(Section {
                name: name.clone(),
                offset: data_off as u64,
                size,
                address: data_off as u64,
                executable: false,
                nobits: false,
            });
            symbols.push(Symbol {
                name,
                address: data_off as u64,
                size,
                kind: SymbolKind::Object,
            });
        }

        pos = data_end;
        if pos % 2 != 0 {
            pos += 1;
        }
    }

    Ok(Some(BinaryInfo {
        format: BinaryFormat::ArArchive,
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
