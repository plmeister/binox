//! Binary container types and parsers.
//!
//! The implementation lives in the `binary-core` and `binary-formats`
//! workspace crates; this module keeps the application-facing paths stable.

// Keep the full pre-extraction surface available even where this binary does
// not currently use every re-export.
#[allow(unused_imports)]
pub use binary_core::{
    BinaryFormat, DetectionStatus, Import, Section, Symbol, SymbolKind, demangle, raw_section,
};
#[allow(unused_imports)]
pub use binary_formats::{
    AddressDescription, BinaryInfo, apk, attach_external_debug, attach_sibling_pdb, axml, clr, dex,
    dwarf, elf, gopclntab, java, macho, parse_file, parse_file_with_macho_slice, pdb, pe, wasm,
};
