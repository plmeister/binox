//! Generic binary container parsing: detect ELF and PE files and expose their
//! sections so the disassembler can target executable regions.
//!
//! Parsing is intentionally read-only and bounds-checked; malformed headers
//! return an error instead of panicking.

pub mod clr;
pub mod elf;
pub mod java;
pub mod pdb;
pub mod pe;

/// Container format of an open file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinaryFormat {
    Elf32,
    Elf64,
    Pe32,
    Pe32Plus,
    JavaClass,
    PortablePdb,
    NativePdb,
}

impl BinaryFormat {
    pub fn label(self) -> &'static str {
        match self {
            BinaryFormat::Elf32 => "ELF32",
            BinaryFormat::Elf64 => "ELF64",
            BinaryFormat::Pe32 => "PE32",
            BinaryFormat::Pe32Plus => "PE32+",
            BinaryFormat::JavaClass => "Java class",
            BinaryFormat::PortablePdb => "Portable PDB",
            BinaryFormat::NativePdb => "Windows PDB",
        }
    }
}

/// One section/segment of a binary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Section {
    pub name: String,
    /// File offset of the section contents.
    pub offset: u64,
    /// Size in bytes within the file.
    pub size: u64,
    /// Virtual address the section is mapped at.
    pub address: u64,
    /// True for sections marked executable (code).
    pub executable: bool,
}

impl Section {
    #[allow(dead_code)]
    pub fn end(&self) -> u64 {
        self.offset.saturating_add(self.size)
    }
}

/// Pseudo-section covering a raw (non-ELF/PE) document.
///
/// Addresses inside it are plain file offsets, so disassembly and string
/// cross-references work for unrecognised files too.
pub fn raw_section(len: u64) -> Section {
    Section {
        name: "(raw file)".into(),
        offset: 0,
        size: len,
        address: 0,
        executable: true,
    }
}

/// What a named symbol refers to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymbolKind {
    Function,
    Object,
    Other,
}

/// A named address imported from a symbol/export table or managed metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Symbol {
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub kind: SymbolKind,
}

/// Parsed view of a binary file.
#[derive(Clone, Debug)]
pub struct BinaryInfo {
    pub format: BinaryFormat,
    pub sections: Vec<Section>,
    /// Named functions/objects from ELF/PE symbol or export tables.
    pub symbols: Vec<Symbol>,
    /// Parsed CLI metadata and IL method bodies, when the PE contains a CLR header.
    pub clr: Option<clr::ClrInfo>,
    /// Parsed Java class metadata and method bytecode, when the file is a class.
    pub java: Option<java::JavaInfo>,
    /// Parsed debug metadata when the file is a portable or native PDB.
    pub pdb: Option<pdb::PdbInfo>,
}

impl BinaryInfo {
    /// Parse a binary container, returning `Ok(None)` for unrecognized files.
    #[allow(dead_code)]
    pub fn parse(bytes: &[u8]) -> Result<Option<BinaryInfo>, String> {
        parse_file(bytes.len() as u64, &|offset, len| {
            let start = (offset as usize).min(bytes.len());
            let end = start.saturating_add(len).min(bytes.len());
            bytes[start..end].to_vec()
        })
    }

    /// Sections the disassembler should offer by default.
    #[allow(dead_code)]
    pub fn code_sections(&self) -> impl Iterator<Item = &Section> {
        self.sections.iter().filter(|section| section.executable)
    }

    /// Sections with a non-empty file range, code first.
    #[allow(dead_code)]
    pub fn display_sections(&self) -> Vec<&Section> {
        let mut sections: Vec<&Section> = self
            .sections
            .iter()
            .filter(|section| section.size > 0)
            .collect();
        sections.sort_by_key(|section| (!section.executable, section.offset));
        sections
    }
}

/// Parse ELF/PE headers using random-access reads, so large documents do not
/// have to be loaded into memory to discover their sections.
pub fn parse_file(
    len: u64,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
) -> Result<Option<BinaryInfo>, String> {
    let head = read(0, len.min(64) as usize);
    if head.starts_with(b"\x7fELF") {
        return elf::parse_file(len, read);
    }
    if java::looks_like_class(&head) {
        return java::parse_file(len, read);
    }
    if pe::looks_like_mz(&head) {
        let Some(mut info) = pe::parse_file(len, read)? else {
            return Ok(None);
        };
        if let Some(clr) = clr::parse_file(len, read, &info.sections)? {
            info.clr = Some(clr);
        }
        if let Ok(Some(pdb)) = pdb::parse_embedded_portable(len, read, &info.sections) {
            info.pdb = Some(pdb);
        }
        return Ok(Some(info));
    }
    if pdb::looks_like_native(&head) || pdb::looks_like_portable(&head) {
        return pdb::parse_file(len, read);
    }
    Ok(None)
}

fn read_u16(bytes: &[u8], at: usize, le: bool) -> Result<u16, String> {
    let raw: [u8; 2] = bytes
        .get(at..at + 2)
        .ok_or_else(|| format!("truncated 16-bit field at 0x{at:X}"))?
        .try_into()
        .map_err(|_| "bad slice".to_string())?;
    Ok(if le {
        u16::from_le_bytes(raw)
    } else {
        u16::from_be_bytes(raw)
    })
}

fn read_u32(bytes: &[u8], at: usize, le: bool) -> Result<u32, String> {
    let raw: [u8; 4] = bytes
        .get(at..at + 4)
        .ok_or_else(|| format!("truncated 32-bit field at 0x{at:X}"))?
        .try_into()
        .map_err(|_| "bad slice".to_string())?;
    Ok(if le {
        u32::from_le_bytes(raw)
    } else {
        u32::from_be_bytes(raw)
    })
}

fn read_u64(bytes: &[u8], at: usize, le: bool) -> Result<u64, String> {
    let raw: [u8; 8] = bytes
        .get(at..at + 8)
        .ok_or_else(|| format!("truncated 64-bit field at 0x{at:X}"))?
        .try_into()
        .map_err(|_| "bad slice".to_string())?;
    Ok(if le {
        u64::from_le_bytes(raw)
    } else {
        u64::from_be_bytes(raw)
    })
}

fn c_string(bytes: &[u8], at: usize) -> String {
    let end = bytes[at..]
        .iter()
        .position(|&b| b == 0)
        .map(|len| at + len)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[at..end]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unrecognized_files_return_none() {
        assert!(BinaryInfo::parse(b"hello world").unwrap().is_none());
        assert!(BinaryInfo::parse(b"").unwrap().is_none());
    }

    #[test]
    fn code_sections_are_listed_first() {
        let info = BinaryInfo {
            format: BinaryFormat::Elf64,
            symbols: Vec::new(),
            clr: None,
            java: None,
            pdb: None,
            sections: vec![
                Section {
                    name: ".data".into(),
                    offset: 0,
                    size: 8,
                    address: 0x1000,
                    executable: false,
                },
                Section {
                    name: ".text".into(),
                    offset: 8,
                    size: 16,
                    address: 0x2000,
                    executable: true,
                },
            ],
        };
        assert_eq!(info.code_sections().count(), 1);
        let display = info.display_sections();
        assert_eq!(display[0].name, ".text");
        assert_eq!(display[1].name, ".data");
    }
}
