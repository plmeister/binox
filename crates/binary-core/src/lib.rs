//! Shared binary container model and low-level parsing helpers.
//!
//! This crate defines the format-agnostic types shared by binary parsers and
//! consumers: container format labels, sections, symbols, imports and common
//! bounds-checked scalar readers.

pub mod demangle;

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
    Dex,
    Apk,
    Wasm,
    PortablePdb,
    NativePdb,
    CoffObj,
    ArArchive,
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
            BinaryFormat::Dex => "DEX",
            BinaryFormat::Apk => "Android APK",
            BinaryFormat::Wasm => "WebAssembly",
            BinaryFormat::PortablePdb => "Portable PDB",
            BinaryFormat::NativePdb => "Windows PDB",
            BinaryFormat::CoffObj => "COFF object",
            BinaryFormat::ArArchive => "Unix archive",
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
    /// True for zero-filled sections with no file-backed contents (ELF SHT_NOBITS).
    pub nobits: bool,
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
        nobits: false,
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

/// Read a 16-bit scalar at `at`, in little- or big-endian byte order.
pub fn read_u16(bytes: &[u8], at: usize, le: bool) -> Result<u16, String> {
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

/// Read a 32-bit scalar at `at`, in little- or big-endian byte order.
pub fn read_u32(bytes: &[u8], at: usize, le: bool) -> Result<u32, String> {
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

/// Read a 64-bit scalar at `at`, in little- or big-endian byte order.
pub fn read_u64(bytes: &[u8], at: usize, le: bool) -> Result<u64, String> {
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

/// Read a NUL-terminated string at `at`, decoding invalid UTF-8 lossily.
pub fn c_string(bytes: &[u8], at: usize) -> String {
    let end = bytes[at..]
        .iter()
        .position(|&b| b == 0)
        .map(|len| at + len)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[at..end]).into_owned()
}
