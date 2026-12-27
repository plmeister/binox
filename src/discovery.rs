//! Application-level recursive-descent discovery for native binaries.
//!
//! Bridges the common-model discovery pass in `inst-analysis` to the open
//! document buffer: executable sections supply decode ranges, entry points,
//! symbols, DWARF functions and import stubs seed traversal, and jump-table
//! reads can reach non-executable data sections in the same image.

use std::collections::{BTreeMap, BTreeSet};

use inst_analysis::{DiscoveryResult, Endian, discover_functions_with_endian};
use inst_model::Instruction;

use crate::binary::{self, BinaryInfo, Section, SymbolKind};
use crate::buffer::DocumentBuffer;
use crate::disasm::{self, Arch, DisasmOptions};

/// Maximum bytes decoded per executable section (mirrors console analysis).
const MAX_SECTION_BYTES: u64 = 8 * 1024 * 1024;
/// Enough bytes for any single instruction across supported architectures.
const MAX_INSTRUCTION_BYTES: u64 = 32;

#[derive(Clone, Copy, Debug)]
struct CodeRange {
    start: u64,
    end: u64,
    offset: u64,
}

impl CodeRange {
    fn contains(self, address: u64) -> bool {
        address >= self.start && address < self.end
    }
}

/// Executable sections in file order, or one raw pseudo-section covering the
/// whole document when no container was recognized (or none are executable).
pub fn executable_sections(info: Option<&BinaryInfo>, len: u64) -> Vec<Section> {
    let mut sections: Vec<Section> = info
        .map(|info| {
            info.sections
                .iter()
                .filter(|section| section.executable && section.size > 0)
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    sections.sort_by_key(|section| section.offset);
    if sections.is_empty() {
        vec![binary::raw_section(len)]
    } else {
        sections
    }
}

/// Recursively discover reachable instructions, functions and jump tables.
///
/// Returns `None` for managed bytecode architectures or when the file has no
/// decodable executable range. A non-empty result is normally guaranteed for
/// readable native code because sections are seeded even without symbols.
pub fn discover(
    arch: Arch,
    info: Option<&BinaryInfo>,
    buffer: &DocumentBuffer,
    max_instructions: usize,
) -> Option<DiscoveryResult> {
    discover_with_options(
        arch,
        info,
        buffer,
        max_instructions,
        DisasmOptions::default(),
    )
}

/// Like [`discover`], with explicit instruction rendering options.
pub fn discover_with_options(
    arch: Arch,
    info: Option<&BinaryInfo>,
    buffer: &DocumentBuffer,
    max_instructions: usize,
    options: DisasmOptions,
) -> Option<DiscoveryResult> {
    if max_instructions == 0 || matches!(arch, Arch::Clr | Arch::Jvm | Arch::Wasm) {
        return None;
    }
    let sections = executable_sections(info, buffer.len());
    let ranges: Vec<CodeRange> = sections
        .iter()
        .filter_map(|section| {
            let size = section.size.min(MAX_SECTION_BYTES);
            if size == 0 {
                return None;
            }
            Some(CodeRange {
                start: section.address,
                end: section.address.saturating_add(size),
                offset: section.offset,
            })
        })
        .collect();
    if ranges.is_empty() {
        return None;
    }

    let mut roots: BTreeSet<u64> = BTreeSet::new();
    let mut add_root = |address: u64| {
        if ranges.iter().any(|range| range.contains(address)) {
            roots.insert(address);
        }
    };
    if let Some(info) = info {
        if let Some(entry) = info.entry {
            add_root(entry);
        }
        for symbol in &info.symbols {
            if symbol.kind == SymbolKind::Function {
                add_root(symbol.address);
            }
        }
        for import in &info.imports {
            if let Some(stub) = import.stub {
                add_root(stub);
            }
        }
        if let Some(dwarf) = info.dwarf.as_ref() {
            for function in &dwarf.functions {
                add_root(function.low_pc);
            }
        }
    }
    // Never leave an executable section completely unseeded: stripped
    // binaries still expose otherwise unreferenced code regions this way.
    for range in &ranges {
        if !roots
            .iter()
            .any(|root| *root >= range.start && *root < range.end)
        {
            roots.insert(range.start);
        }
    }
    if roots.is_empty() {
        return None;
    }

    let names: BTreeMap<u64, String> = info
        .map(BinaryInfo::named_addresses)
        .unwrap_or_default();
    let endian = match info.map(|info| info.little_endian) {
        Some(false) => Endian::Big,
        _ => Endian::Little,
    };
    let decode = |address: u64| -> Option<Instruction> {
        let range = ranges.iter().find(|range| range.contains(address))?;
        let offset = range.offset.checked_add(address - range.start)?;
        let take = (range.end - address).min(MAX_INSTRUCTION_BYTES) as usize;
        let bytes = buffer.slice(offset, take);
        if bytes.is_empty() {
            return None;
        }
        let mut decoded =
            disasm::disassemble_with_options(arch, &bytes, address, 1, options).ok()?;
        let instruction = decoded.pop()?;
        if instruction.size == 0
            || address.checked_add(instruction.size as u64)? > range.end
        {
            return None;
        }
        Some(instruction)
    };
    let read_memory = |address: u64, len: usize| -> Option<Vec<u8>> {
        if len == 0 || len > 64 {
            return None;
        }
        let offset = match info {
            Some(info) => info.address_to_offset(address)?,
            None => address,
        };
        if offset.checked_add(len as u64)? > buffer.len() {
            return None;
        }
        let bytes = buffer.slice(offset, len);
        (bytes.len() == len).then_some(bytes)
    };

    let root_list: Vec<u64> = roots.into_iter().collect();
    Some(discover_functions_with_endian(
        &root_list,
        &names,
        decode,
        read_memory,
        endian,
        max_instructions,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disasm::InstructionExt;
    use std::collections::BTreeSet;

    fn buffer_with(bytes: &[u8]) -> DocumentBuffer {
        let mut buffer = DocumentBuffer::empty();
        buffer.insert(0, bytes).unwrap();
        buffer
    }

    fn addresses(result: &DiscoveryResult) -> Vec<u64> {
        result
            .instructions
            .iter()
            .map(InstructionExt::address_u64)
            .collect()
    }

    #[test]
    fn bytecode_architectures_are_not_native_recursive_discovery() {
        let buffer = buffer_with(&[0x01, 0x41, 0x00, 0x0B]);
        assert!(discover(Arch::Clr, None, &buffer, 100).is_none());
        assert!(discover(Arch::Jvm, None, &buffer, 100).is_none());
        assert!(discover(Arch::Wasm, None, &buffer, 100).is_none());
    }

    #[test]
    fn raw_switch_discovery_skips_padding_and_resolves_relative_table() {
        // 0x00: cmp edi, 1
        // 0x03: ja 0x30
        // 0x09: lea rdx, [rip + 0x10]   -> 0x20 table
        // 0x10: movsxd rax, [rdx + rdi*4]
        // 0x14: add rax, rdx
        // 0x17: jmp rax
        // 0x20: table [0x20, 0x28]      -> targets 0x40, 0x48
        // 0x30: mov eax, 9; ret
        // 0x40: mov eax, 1; ret
        // 0x48: mov eax, 2; ret
        let mut bytes = vec![0xCCu8; 0x50];
        bytes[0x00..0x03].copy_from_slice(&[0x83, 0xFF, 0x01]);
        bytes[0x03..0x09].copy_from_slice(&[0x0F, 0x87, 0x27, 0x00, 0x00, 0x00]);
        bytes[0x09..0x10].copy_from_slice(&[0x48, 0x8D, 0x15, 0x10, 0x00, 0x00, 0x00]);
        bytes[0x10..0x14].copy_from_slice(&[0x48, 0x63, 0x04, 0xBA]);
        bytes[0x14..0x17].copy_from_slice(&[0x48, 0x01, 0xD0]);
        bytes[0x17..0x19].copy_from_slice(&[0xFF, 0xE0]);
        bytes[0x20..0x24].copy_from_slice(&0x20u32.to_le_bytes());
        bytes[0x24..0x28].copy_from_slice(&0x28u32.to_le_bytes());
        bytes[0x30..0x36].copy_from_slice(&[0xB8, 0x09, 0x00, 0x00, 0x00, 0xC3]);
        bytes[0x40..0x46].copy_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3]);
        bytes[0x48..0x4E].copy_from_slice(&[0xB8, 0x02, 0x00, 0x00, 0x00, 0xC3]);
        let buffer = buffer_with(&bytes);
        let result = discover(Arch::X86_64, None, &buffer, 1000).expect("discovery");

        let found: Vec<u64> = addresses(&result);
        assert_eq!(found, vec![0x00, 0x03, 0x09, 0x10, 0x14, 0x17, 0x30, 0x35, 0x40, 0x45, 0x48, 0x4D]);
        assert!(!found.contains(&0x19), "padding decoded");
        assert!(!found.contains(&0x20), "table bytes decoded");

        assert_eq!(result.jump_tables.len(), 1);
        let table = &result.jump_tables[0];
        assert_eq!(table.branch, 0x17);
        assert_eq!(table.table, 0x20);
        assert_eq!(table.entry_size, 4);
        assert!(table.relative);
        assert_eq!(table.targets, vec![0x40, 0x48]);
        assert_eq!(result.functions.len(), 1);
        assert_eq!(result.functions[0].instruction_count, found.len());
    }

    #[test]
    fn raw_calls_follow_callees_across_embedded_data() {
        // 0x00: call +0x0B (0x10); ret; padding; 0x10: ret
        let bytes = [
            0xE8, 0x0B, 0x00, 0x00, 0x00, // call 0x10
            0xC3, // ret
            0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, // padding
            0xC3, // 0x10 ret
        ];
        let buffer = buffer_with(&bytes);
        let result = discover(Arch::X86_64, None, &buffer, 100).expect("discovery");
        assert_eq!(addresses(&result), vec![0x00, 0x05, 0x10]);
        assert_eq!(result.functions.len(), 2);
        assert_eq!(result.functions[0].start, 0);
        assert_eq!(result.functions[1].start, 0x10);
        // No indirect branch, so no reads attempted.
        assert!(result.jump_tables.is_empty());
        let roots: BTreeSet<u64> = result.roots.iter().copied().collect();
        assert_eq!(roots, BTreeSet::from([0]));
    }
}
