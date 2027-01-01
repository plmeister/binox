//! Binary container parsing: detect and parse ELF, PE, Mach-O, Java class,
//! DEX/APK, WebAssembly, CLR, PDB and debug metadata files.
//!
//! Parsing is intentionally read-only and bounds-checked; malformed headers
//! return an error instead of panicking.

use std::collections::BTreeMap;
use std::path::Path;

use binary_core::{
    BinaryFormat, Import, Section, Symbol, SymbolKind, c_string, read_u16, read_u32, read_u64,
};

pub mod apk;
pub mod ar;
pub mod axml;
pub mod clr;
pub mod coff;
pub mod dex;
pub mod dwarf;
pub mod elf;
pub mod gopclntab;
pub mod java;
pub mod macho;
pub mod pdb;
pub mod pe;
pub mod wasm;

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
    /// Parsed DEX metadata and method bytecode, when the file is a standalone DEX.
    pub dex: Option<dex::DexInfo>,
    /// Parsed Android APK entry list and embedded DEX metadata.
    pub apk: Option<apk::ApkInfo>,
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
            (stored >= section.address && stored < section.address.saturating_add(section.size))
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
            (stored >= section.address && stored < section.address.saturating_add(section.size))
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
            offset >= section.offset && offset < section.offset.saturating_add(section.size)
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
    if dex::looks_like_dex_prefix(&head) {
        return dex::parse_file(len, read);
    }
    if coff::looks_like_coff(&head) {
        return coff::parse_file(len, read);
    }
    if ar::looks_like_ar(&head) {
        return ar::parse_file(len, read);
    }
    if apk::looks_like_zip(&head) {
        return apk::parse_file(len, read);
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

/// Load an external debug-info file for an ELF binary using its GNU build-id
/// or `.gnu_debuglink` section. Distribution debug packages keep the full
/// symbol table and DWARF at `/usr/lib/debug/.build-id/xx/yyyy.debug` (often
/// with zlib-compressed debug sections, handled by the ELF parser).
///
/// Populates `info.dwarf` (with `source` set to the loaded path) and enriches
/// `info.symbols` with named functions from the debug file.
pub fn attach_external_debug(info: &mut BinaryInfo, path: Option<&Path>) {
    if info.dwarf.is_some() {
        return;
    }
    let Some(path) = path else {
        return;
    };
    if !matches!(info.format, BinaryFormat::Elf32 | BinaryFormat::Elf64) {
        return;
    }
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
    let read_section = |name: &str| -> Option<Vec<u8>> {
        let section = info.sections.iter().find(|section| {
            section.name == name
                && !section.nobits
                && section.size > 0
                && section.size <= 1024 * 1024
        })?;
        read_file_range(path, section.offset, section.size as usize)
    };
    if let Some(note) = read_section(".note.gnu.build-id")
        && let Some(build_id) = parse_gnu_build_id(&note, info.little_endian)
        && build_id.len() >= 3
    {
        candidates.push(
            Path::new("/usr/lib/debug/.build-id")
                .join(&build_id[..2])
                .join(format!("{}.debug", &build_id[2..])),
        );
    }
    if let Some(link) = read_section(".gnu_debuglink")
        && let Some(debug_name) = c_string_name(&link)
    {
        if let Some(parent) = path.parent() {
            candidates.push(parent.join(&debug_name));
            candidates.push(parent.join(".debug").join(&debug_name));
        }
        if let Ok(relative) = path.strip_prefix("/") {
            if let Some(parent) = relative.parent() {
                candidates.push(Path::new("/usr/lib/debug").join(parent).join(&debug_name));
            }
            candidates
                .push(Path::new("/usr/lib/debug").join(format!("{}.debug", relative.display())));
        }
    }
    candidates.sort();
    candidates.dedup();
    for candidate in candidates {
        let Ok(metadata) = std::fs::metadata(&candidate) else {
            continue;
        };
        if !metadata.is_file() || metadata.len() == 0 || metadata.len() > 512 * 1024 * 1024 {
            continue;
        }
        let Ok(bytes) = std::fs::read(&candidate) else {
            continue;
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
        let Ok(Some(mut debug_info)) = parse_file(len, &read) else {
            continue;
        };
        let source = candidate.display().to_string();
        merge_debug_symbols(info, &debug_info);
        if let Some(mut dwarf) = debug_info.dwarf.take() {
            dwarf.source = Some(source.clone());
            info.dwarf = Some(dwarf);
            if let Some(dwarf) = info.dwarf.as_ref() {
                dwarf::apply_symbols(dwarf, &mut info.symbols);
            }
        }
        info.symbols
            .sort_by(|a, b| a.address.cmp(&b.address).then_with(|| a.name.cmp(&b.name)));
        info.symbols
            .dedup_by(|a, b| a.address == b.address && a.name == b.name);
        // If the debug file only carried symbols (no DWARF), still remember
        // where they came from in the symbol-only case via no DWARF change.
        let _ = source;
        break;
    }
}

fn merge_debug_symbols(info: &mut BinaryInfo, debug_info: &BinaryInfo) {
    for symbol in &debug_info.symbols {
        if let Some(existing) = info
            .symbols
            .iter_mut()
            .find(|existing| existing.address == symbol.address && existing.kind == symbol.kind)
        {
            if (existing.name.is_empty() || existing.name.starts_with("sub_"))
                && !symbol.name.starts_with("sub_")
            {
                existing.name = symbol.name.clone();
            }
            if existing.size == 0 {
                existing.size = symbol.size;
            }
        } else if !info
            .symbols
            .iter()
            .any(|existing| existing.address == symbol.address && existing.name == symbol.name)
        {
            info.symbols.push(symbol.clone());
        }
    }
}

fn read_file_range(path: &Path, offset: u64, size: usize) -> Option<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(path).ok()?;
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut buf = vec![0u8; size];
    let mut filled = 0;
    while filled < size {
        let n = file.read(&mut buf[filled..]).ok()?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    buf.truncate(filled);
    Some(buf)
}

fn c_string_name(data: &[u8]) -> Option<String> {
    let end = data.iter().position(|&byte| byte == 0)?;
    let name = std::str::from_utf8(&data[..end]).ok()?.trim();
    if name.is_empty() || name.contains('/') || name.contains('\\') {
        return None;
    }
    Some(name.to_string())
}

fn parse_gnu_build_id(data: &[u8], le: bool) -> Option<String> {
    let mut pos = 0usize;
    while pos + 12 <= data.len() {
        let namesz = read_u32(data, pos, le).ok()? as usize;
        let descsz = read_u32(data, pos + 4, le).ok()? as usize;
        let kind = read_u32(data, pos + 8, le).ok()?;
        let name_start = pos + 12;
        let name_end = name_start.checked_add(namesz)?;
        let desc_start = (name_end + 3) & !3;
        let desc_end = desc_start.checked_add(descsz)?;
        if desc_end > data.len() {
            return None;
        }
        let name = &data[name_start..name_end];
        if kind == 3 && name.starts_with(b"GNU") {
            let mut id = String::with_capacity(descsz * 2);
            for byte in &data[desc_start..desc_end] {
                id.push_str(&format!("{byte:02x}"));
            }
            return Some(id);
        }
        pos = (desc_end + 3) & !3;
    }
    None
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
        let err = BinaryInfo::parse(b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0").unwrap_err();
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
            dex: None,
            apk: None,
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
                    nobits: false,
                },
                Section {
                    name: ".text".into(),
                    offset: 8,
                    size: 16,
                    address: 0x2000,
                    executable: true,
                    nobits: false,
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
            dex: None,
            apk: None,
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
                nobits: false,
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
            dex: None,
            apk: None,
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
                nobits: false,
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
