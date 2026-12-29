//! Generic binary container parsing: detect ELF and PE files and expose their
//! sections so the disassembler can target executable regions.
//!
//! Parsing is intentionally read-only and bounds-checked; malformed headers
//! return an error instead of panicking.

use std::collections::BTreeMap;
use std::path::Path;

pub mod clr;
pub mod demangle;
pub mod dwarf;
pub mod elf;
pub mod gopclntab;
pub mod java;
pub mod macho;
pub mod pdb;
pub mod pe;
pub mod wasm;

/// Container format of an open file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinaryFormat {
    Elf32,
    Elf64,
    Pe32,
    Pe32Plus,
    MachO32,
    MachO64,
    JavaClass,
    Wasm,
    PortablePdb,
    NativePdb,
}

/// Result of trying to detect and parse a container format.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DetectionStatus {
    /// A supported container parsed successfully.
    Recognized(BinaryFormat),
    /// Valid or unknown data that Binox does not recognise as a supported
    /// binary container; raw inspection remains available.
    Unsupported,
    /// The file matched a supported container's signature but parsing failed.
    Malformed(String),
}

impl DetectionStatus {
    pub fn is_malformed(&self) -> bool {
        matches!(self, DetectionStatus::Malformed(_))
    }

    pub fn is_recognized(&self) -> bool {
        matches!(self, DetectionStatus::Recognized(_))
    }

    /// Human-readable status suitable for status bars and console output.
    pub fn message(&self) -> String {
        match self {
            DetectionStatus::Recognized(format) => {
                format!("Recognised {}", format.label())
            }
            DetectionStatus::Unsupported => {
                "Unsupported format (not a recognised binary container); showing raw bytes"
                    .to_string()
            }
            DetectionStatus::Malformed(reason) => {
                format!("Malformed binary: {reason}; showing raw bytes")
            }
        }
    }
}

impl BinaryFormat {
    pub fn label(self) -> &'static str {
        match self {
            BinaryFormat::Elf32 => "ELF32",
            BinaryFormat::Elf64 => "ELF64",
            BinaryFormat::Pe32 => "PE32",
            BinaryFormat::Pe32Plus => "PE32+",
            BinaryFormat::MachO32 => "Mach-O 32",
            BinaryFormat::MachO64 => "Mach-O 64",
            BinaryFormat::JavaClass => "Java class",
            BinaryFormat::Wasm => "WebAssembly",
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
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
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

impl Symbol {
    /// Display name with C++/Rust/MSVC mangling removed when recognised.
    pub fn display_name(&self) -> std::borrow::Cow<'_, str> {
        demangle::demangle(&self.name)
    }
}

/// An imported function or object from a shared library.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Import {
    pub name: String,
    /// Library name (PE import descriptor; ELF libraries are not mapped yet).
    pub library: Option<String>,
    /// Address of the GOT/IAT slot that holds the resolved address
    /// (image-relative, same addressing as `Section::address`).
    pub slot: Option<u64>,
    /// Address of the PLT/thunk stub in this image, when one is known.
    pub stub: Option<u64>,
    pub kind: SymbolKind,
}

impl Import {
    pub fn display_name(&self) -> std::borrow::Cow<'_, str> {
        demangle::demangle(&self.name)
    }
}

/// Parsed view of a binary file.
#[derive(Clone, Debug)]
pub struct BinaryInfo {
    pub format: BinaryFormat,
    pub sections: Vec<Section>,
    /// Preferred image load address (PE `ImageBase`; 0 for formats whose
    /// section addresses are already absolute or bytecode-relative).
    pub image_base: u64,
    /// Entry point address in the same addressing scheme as `sections`.
    pub entry: Option<u64>,
    /// True when the file's scalar fields and instruction/data tables use
    /// little-endian byte order.
    pub little_endian: bool,
    /// Named functions/objects from ELF/PE symbol or export tables.
    pub symbols: Vec<Symbol>,
    /// Imported functions/objects resolved through ELF relocations / PE IAT.
    pub imports: Vec<Import>,
    /// Parsed CLI metadata and IL method bodies, when the PE contains a CLR header.
    pub clr: Option<clr::ClrInfo>,
    /// Parsed Java class metadata and method bytecode, when the file is a class.
    pub java: Option<java::JavaInfo>,
    /// Parsed debug metadata when the file is a portable or native PDB.
    pub pdb: Option<pdb::PdbInfo>,
    /// Parsed WebAssembly module details when the file is a wasm module.
    pub wasm: Option<wasm::WasmInfo>,
    /// Parsed DWARF line tables, functions and inlines (ELF/Mach-O).
    pub dwarf: Option<dwarf::DwarfInfo>,
    /// Parsed Go pclntab functions and source lines (stripped Go binaries).
    pub go_pclntab: Option<gopclntab::GoPclntabInfo>,
}

/// Address-space interpretation of a numeric value: file offset, RVA and VA.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressDescription {
    pub input: u64,
    /// Virtual address (stored address for ELF/Mach-O, base-relative for PE).
    pub va: Option<u64>,
    /// Relative virtual address, when the image has a non-zero image base.
    pub rva: Option<u64>,
    pub offset: Option<u64>,
    pub section: Option<String>,
}

impl BinaryInfo {
    /// Effective image base after applying an optional rebase override.
    pub fn effective_image_base(&self, base_override: Option<u64>) -> u64 {
        base_override.unwrap_or(self.image_base)
    }

    fn stored_address(&self, value: u64, base_override: Option<u64>) -> Option<u64> {
        if self.image_base != 0 {
            let base = self.effective_image_base(base_override);
            if let Some(rva) = value.checked_sub(base)
                && self.address_to_offset(rva).is_some()
            {
                return Some(rva);
            }
            self.address_to_offset(value).is_some().then_some(value)
        } else {
            let bias = base_override.unwrap_or(0);
            if bias != 0
                && let Some(stored) = value.checked_sub(bias)
                && self.address_to_offset(stored).is_some()
            {
                return Some(stored);
            }
            self.address_to_offset(value).is_some().then_some(value)
        }
    }

    fn offset_for_stored(&self, stored: u64) -> Option<u64> {
        self.sections.iter().find_map(|section| {
            (stored >= section.address
                && stored < section.address.saturating_add(section.size))
            .then(|| section.offset + (stored - section.address))
        })
    }

    /// Describe `value` as a file offset, RVA and/or VA. Both PE-style virtual
    /// addresses and stored RVAs are accepted.
    pub fn describe_address(&self, value: u64) -> AddressDescription {
        self.describe_address_with_base(value, None)
    }

    /// Like [`describe_address`](Self::describe_address), interpreting PE
    /// addresses relative to `base_override` (or adding it as a load bias for
    /// formats without an image base).
    pub fn describe_address_with_base(
        &self,
        value: u64,
        base_override: Option<u64>,
    ) -> AddressDescription {
        let stored = self.stored_address(value, base_override);
        let Some(stored) = stored else {
            return AddressDescription {
                input: value,
                va: (self.image_base == 0 && base_override.is_none()).then_some(value),
                rva: None,
                offset: None,
                section: None,
            };
        };
        let offset = self.offset_for_stored(stored);
        let section = self.sections.iter().find_map(|section| {
            (stored >= section.address
                && stored < section.address.saturating_add(section.size))
                .then(|| section.name.clone())
        });
        let (va, rva) = if self.image_base != 0 {
            let base = self.effective_image_base(base_override);
            (Some(base.saturating_add(stored)), Some(stored))
        } else {
            (
                Some(stored.saturating_add(base_override.unwrap_or(0))),
                None,
            )
        };
        AddressDescription {
            input: value,
            va,
            rva,
            offset,
            section,
        }
    }

    /// Describe a file offset, including both stored and effective addresses.
    pub fn describe_offset_with_base(
        &self,
        offset: u64,
        base_override: Option<u64>,
    ) -> Option<AddressDescription> {
        let section = self.sections.iter().find(|section| {
            offset >= section.offset
                && offset < section.offset.saturating_add(section.size)
        })?;
        let stored = section.address + (offset - section.offset);
        let (va, rva) = if self.image_base != 0 {
            let base = self.effective_image_base(base_override);
            (Some(base.saturating_add(stored)), Some(stored))
        } else {
            (
                Some(stored.saturating_add(base_override.unwrap_or(0))),
                None,
            )
        };
        Some(AddressDescription {
            input: offset,
            va,
            rva,
            offset: Some(offset),
            section: Some(section.name.clone()),
        })
    }

    /// Convert an address (VA or stored RVA) to a file offset, applying an
    /// optional rebase override.
    pub fn address_to_offset_with_base(
        &self,
        address: u64,
        base_override: Option<u64>,
    ) -> Option<u64> {
        self.stored_address(address, base_override)
            .and_then(|stored| self.offset_for_stored(stored))
    }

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

    /// Convert an address to a file offset. For PE files both ImageBase-based
    /// virtual addresses and stored RVAs are accepted.
    pub fn address_to_offset(&self, address: u64) -> Option<u64> {
        let map = |candidate: u64| {
            self.sections.iter().find_map(|section| {
                (candidate >= section.address
                    && candidate < section.address.saturating_add(section.size))
                .then(|| section.offset + (candidate - section.address))
            })
        };
        if let Some(offset) = map(address) {
            return Some(offset);
        }
        if self.image_base != 0 && address >= self.image_base {
            return map(address - self.image_base);
        }
        None
    }

    /// Address -> display name map including symbols plus import slot/stub
    /// names, used by listings and analysis to label GOT/IAT calls.
    pub fn named_addresses(&self) -> BTreeMap<u64, String> {
        let mut names = BTreeMap::new();
        for symbol in &self.symbols {
            names
                .entry(symbol.address)
                .or_insert_with(|| symbol.display_name().into_owned());
        }
        for import in &self.imports {
            let label = import.display_name().into_owned();
            for address in [import.slot, import.stub].into_iter().flatten() {
                names.entry(address).or_insert_with(|| label.clone());
            }
        }
        names
    }

    /// Convert a file offset to its stored image address (RVA for PE, VA for ELF).
    pub fn offset_to_address(&self, offset: u64) -> Option<u64> {
        self.sections.iter().find_map(|section| {
            (offset >= section.offset && offset < section.offset.saturating_add(section.size))
                .then(|| section.address + (offset - section.offset))
        })
    }
}

/// Parse ELF/PE headers using random-access reads, so large documents do not
/// have to be loaded into memory to discover their sections.
pub fn parse_file(
    len: u64,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
) -> Result<Option<BinaryInfo>, String> {
    parse_file_with_macho_slice(len, read, None)
}

/// Like [`parse_file`], optionally selecting a zero-based slice of a Mach-O
/// universal binary (`None` uses the first slice).
pub fn parse_file_with_macho_slice(
    len: u64,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
    macho_slice: Option<usize>,
) -> Result<Option<BinaryInfo>, String> {
    let head = read(0, len.min(64) as usize);
    if head.starts_with(b"\x7fELF") {
        return elf::parse_file(len, read);
    }
    if macho::looks_like_macho(&head) {
        return macho::parse_file_with_slice(len, read, macho_slice.unwrap_or(0));
    }
    if java::looks_like_class(&head) {
        return java::parse_file(len, read);
    }
    if wasm::looks_like_wasm(&head) {
        return wasm::parse_file(len, read);
    }
    if macho::looks_like_fat(&head) {
        return macho::parse_file_with_slice(len, read, macho_slice.unwrap_or(0));
    }
    if head.starts_with(b"MZ") {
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

/// Attach a sibling `.pdb` file next to `path` when the main binary does not
/// already carry debug information. Native PDB symbols fill an empty symbol
/// table; portable PDBs provide source-line mappings for CLR methods.
pub fn attach_sibling_pdb(info: &mut BinaryInfo, path: Option<&Path>) {
    if info.pdb.is_some() {
        return;
    }
    let Some(path) = path else {
        return;
    };
    let pdb_path = path.with_extension("pdb");
    let Ok(metadata) = std::fs::metadata(&pdb_path) else {
        return;
    };
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > 64 * 1024 * 1024 {
        return;
    }
    let Ok(bytes) = std::fs::read(&pdb_path) else {
        return;
    };
    let len = bytes.len() as u64;
    let read = |offset: u64, read_len: usize| -> Vec<u8> {
        let start = offset as usize;
        if start >= bytes.len() {
            return Vec::new();
        }
        let end = start.saturating_add(read_len).min(bytes.len());
        bytes[start..end].to_vec()
    };
    if let Ok(Some(parsed)) = pdb::parse_file(len, &read) {
        if let Some(pdb) = parsed.pdb {
            info.pdb = Some(pdb);
        }
        if info.symbols.is_empty() && !parsed.symbols.is_empty() {
            info.symbols = parsed.symbols;
        }
    }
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
    fn malformed_containers_report_errors_instead_of_falling_back_silently() {
        // ELF: signature present but header truncated.
        let err = BinaryInfo::parse(b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0")
            .unwrap_err();
        assert!(err.contains("truncated"), "{err}");

        // ELF: valid ident but section table lies past EOF.
        let mut elf = vec![0u8; 0x40];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        elf[0x28..0x30].copy_from_slice(&0x1000u64.to_le_bytes());
        elf[0x3A..0x3C].copy_from_slice(&64u16.to_le_bytes());
        elf[0x3C..0x3E].copy_from_slice(&2u16.to_le_bytes());
        let err = BinaryInfo::parse(&elf).unwrap_err();
        assert!(err.contains("section header table"), "{err}");

        // PE: MZ prefix but truncated DOS header.
        let err = BinaryInfo::parse(b"MZ").unwrap_err();
        assert!(err.contains("MZ") || err.contains("PE"), "{err}");
        // PE: DOS header with e_lfanew past EOF.
        let mut pe = vec![0u8; 0x40];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0x200u32.to_le_bytes());
        let err = BinaryInfo::parse(&pe).unwrap_err();
        assert!(err.contains("PE"), "{err}");

        // Mach-O: magic present but thin header truncated.
        let err = BinaryInfo::parse(&[0xCF, 0xFA, 0xED, 0xFE, 0, 0]).unwrap_err();
        assert!(err.contains("Mach-O"), "{err}");
        // Mach-O universal header truncated.
        let err = BinaryInfo::parse(&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 0]).unwrap_err();
        assert!(err.contains("Mach-O") || err.contains("Java"), "{err}");

        // WASM: magic present but header version missing.
        let err = BinaryInfo::parse(b"\0asm").unwrap_err();
        assert!(err.contains("wasm"), "{err}");
        // WASM: unsupported version is malformed, not silently ignored.
        let err = BinaryInfo::parse(b"\0asm\x02\0\0\0").unwrap_err();
        assert!(err.contains("version"), "{err}");

        // Java class file with signature + version but truncated metadata.
        let mut class = vec![0u8; 8];
        class[0..4].copy_from_slice(&0xCAFE_BABEu32.to_be_bytes());
        class[4..6].copy_from_slice(&0u16.to_be_bytes());
        class[6..8].copy_from_slice(&52u16.to_be_bytes());
        let err = BinaryInfo::parse(&class).unwrap_err();
        assert!(err.contains("Java") || err.contains("class"), "{err}");
    }

    #[test]
    fn truncated_magic_inputs_never_panic() {
        let magics: &[&[u8]] = &[
            b"\x7fELF",
            b"MZ",
            &[0xCF, 0xFA, 0xED, 0xFE],
            &[0xFE, 0xED, 0xFA, 0xCF],
            &[0xCA, 0xFE, 0xBA, 0xBE],
            &[0xCA, 0xFE, 0xBA, 0xBF],
            b"\0asm",
        ];
        for magic in magics {
            for extra in 0..80usize {
                let mut bytes = magic.to_vec();
                bytes.extend(std::iter::repeat_n(0xA5, extra));
                let _ = BinaryInfo::parse(&bytes);
            }
        }
    }

    #[test]
    fn code_sections_are_listed_first() {
        let info = BinaryInfo {
            format: BinaryFormat::Elf64,
            image_base: 0,
            entry: None,
            little_endian: true,
            symbols: Vec::new(),
            imports: Vec::new(),
            clr: None,
            java: None,
            pdb: None,
            wasm: None,
            dwarf: None,
            go_pclntab: None,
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

    #[test]
    fn describes_pe_relative_and_virtual_addresses() {
        let info = BinaryInfo {
            format: BinaryFormat::Pe32Plus,
            image_base: 0x1_4000_0000,
            entry: None,
            little_endian: true,
            symbols: Vec::new(),
            imports: Vec::new(),
            clr: None,
            java: None,
            pdb: None,
            wasm: None,
            dwarf: None,
            go_pclntab: None,
            sections: vec![Section {
                name: ".text".into(),
                offset: 0x400,
                size: 0x200,
                address: 0x1000,
                executable: true,
            }],
        };
        let from_rva = info.describe_address(0x1010);
        assert_eq!(from_rva.rva, Some(0x1010));
        assert_eq!(from_rva.va, Some(0x1_4000_1010));
        assert_eq!(from_rva.offset, Some(0x410));
        assert_eq!(from_rva.section.as_deref(), Some(".text"));
        let from_va = info.describe_address(0x1_4000_1020);
        assert_eq!(from_va.rva, Some(0x1020));
        assert_eq!(from_va.offset, Some(0x420));
        assert_eq!(from_va.section.as_deref(), Some(".text"));

        let elf = BinaryInfo {
            format: BinaryFormat::Elf64,
            image_base: 0,
            entry: None,
            little_endian: true,
            symbols: Vec::new(),
            imports: Vec::new(),
            clr: None,
            java: None,
            pdb: None,
            wasm: None,
            dwarf: None,
            go_pclntab: None,
            sections: vec![Section {
                name: ".text".into(),
                offset: 0x10,
                size: 0x20,
                address: 0x401000,
                executable: true,
            }],
        };
        let described = elf.describe_address(0x401004);
        assert_eq!(described.va, Some(0x401004));
        assert_eq!(described.rva, None);
        assert_eq!(described.offset, Some(0x14));
        assert_eq!(described.section.as_deref(), Some(".text"));

        // Rebase a PE to a different preferred load address.
        let rebased = info.describe_address_with_base(0x2000_1010, Some(0x2000_0000));
        assert_eq!(rebased.rva, Some(0x1010));
        assert_eq!(rebased.va, Some(0x2000_1010));
        assert_eq!(rebased.offset, Some(0x410));
        assert_eq!(
            info.address_to_offset_with_base(0x2000_1010, Some(0x2000_0000)),
            Some(0x410)
        );
        // Load-bias rebase for an ELF image.
        let biased = elf.describe_address_with_base(0x401004 + 0x1000, Some(0x1000));
        assert_eq!(biased.va, Some(0x402004));
        assert_eq!(biased.offset, Some(0x14));
    }
}
