//! Application-level recursive-descent discovery for native binaries.
//!
//! Bridges the common-model discovery pass in `inst-analysis` to the open
//! document buffer: executable sections supply decode ranges, entry points,
//! symbols, DWARF functions and import stubs seed traversal, and jump-table
//! reads can reach non-executable data sections in the same image.

use std::collections::{BTreeMap, BTreeSet};

use inst_analysis::{
    DiscoverSeed, DiscoveryResult, Endian, FunctionOrigin, discover_functions_with_state,
};
use inst_model::{ExecutionState, Instruction, ItState};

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
#[allow(dead_code)]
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
#[allow(dead_code)]
pub fn discover_with_options(
    arch: Arch,
    info: Option<&BinaryInfo>,
    buffer: &DocumentBuffer,
    max_instructions: usize,
    options: DisasmOptions,
) -> Option<DiscoveryResult> {
    discover_with_options_and_user_functions(arch, info, buffer, max_instructions, options, &[])
}

/// Like [`discover_with_options`], also seeding user-defined function
/// boundaries. A user boundary outranks inferred origins at the same address
/// while all candidate origins remain recorded with the resulting function.
pub fn discover_with_options_and_user_functions(
    arch: Arch,
    info: Option<&BinaryInfo>,
    buffer: &DocumentBuffer,
    max_instructions: usize,
    options: DisasmOptions,
    user_functions: &[u64],
) -> Option<DiscoveryResult> {
    if max_instructions == 0 || matches!(arch, Arch::Clr | Arch::Jvm | Arch::Dex | Arch::Wasm) {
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

    let mut seed_origins: BTreeMap<u64, BTreeSet<FunctionOrigin>> = BTreeMap::new();
    let mut add_seed = |address: u64, origin: FunctionOrigin| {
        if ranges.iter().any(|range| range.contains(address)) {
            seed_origins.entry(address).or_default().insert(origin);
        }
    };
    if let Some(info) = info {
        if let Some(entry) = info.entry {
            add_seed(entry, FunctionOrigin::EntryPoint);
        }
        for symbol in &info.symbols {
            if symbol.kind == SymbolKind::Function {
                add_seed(symbol.address, FunctionOrigin::Symbol);
            }
        }
        for import in &info.imports {
            if let Some(stub) = import.stub {
                add_seed(stub, FunctionOrigin::Import);
            }
        }
        if let Some(dwarf) = info.dwarf.as_ref() {
            for function in &dwarf.functions {
                add_seed(function.low_pc, FunctionOrigin::DebugInfo);
            }
        }
        if let Some(go) = info.go_pclntab.as_ref() {
            for function in &go.functions {
                add_seed(function.entry, FunctionOrigin::DebugInfo);
            }
        }
    }
    for &address in user_functions {
        add_seed(address, FunctionOrigin::UserDefined);
    }
    // Never leave an executable section completely unseeded: stripped
    // binaries still expose otherwise unreferenced code regions this way.
    // These fallback roots are heuristic, not proven function starts.
    for range in &ranges {
        if !seed_origins
            .keys()
            .any(|root| *root >= range.start && *root < range.end)
        {
            seed_origins
                .entry(range.start)
                .or_default()
                .insert(FunctionOrigin::Heuristic);
        }
    }
    if seed_origins.is_empty() {
        return None;
    }

    let names: BTreeMap<u64, String> = info.map(BinaryInfo::named_addresses).unwrap_or_default();
    let endian = match info.map(|info| info.little_endian) {
        Some(false) => Endian::Big,
        _ => Endian::Little,
    };
    let arm_family = matches!(arch, Arch::Arm | Arch::Thumb);
    let default_state = match arch {
        Arch::Arm => ExecutionState::Arm,
        Arch::Thumb => ExecutionState::Thumb,
        _ => ExecutionState::Unknown,
    };
    // ELF mapping symbols (`$a`, `$t`, `$d` and suffixed variants) record the
    // instruction set for following addresses. Use them as state hints for
    // seed addresses without turning data markers into code roots.
    let mut mapping_states: Vec<(u64, ExecutionState)> = Vec::new();
    if arm_family && let Some(info) = info {
        for symbol in &info.symbols {
            if symbol.kind != SymbolKind::Other {
                continue;
            }
            let state = if symbol.name == "$a" || symbol.name.starts_with("$a.") {
                Some(ExecutionState::Arm)
            } else if symbol.name == "$t" || symbol.name.starts_with("$t.") {
                Some(ExecutionState::Thumb)
            } else {
                None
            };
            if let Some(state) = state {
                mapping_states.push((symbol.address, state));
            }
        }
        mapping_states.sort_by_key(|(address, _)| *address);
    }
    let state_for_seed = |address: u64| -> ExecutionState {
        if !arm_family {
            return ExecutionState::Unknown;
        }
        mapping_states
            .iter()
            .rev()
            .find(|(marker, _)| *marker <= address)
            .map(|(_, state)| *state)
            .unwrap_or(default_state)
    };
    let decode =
        |address: u64, state: ExecutionState, it_state: Option<ItState>| -> Option<Instruction> {
            let range = ranges.iter().find(|range| range.contains(address))?;
            let offset = range.offset.checked_add(address - range.start)?;
            let take = (range.end - address).min(MAX_INSTRUCTION_BYTES) as usize;
            let bytes = buffer.slice(offset, take);
            if bytes.is_empty() {
                return None;
            }
            let instruction =
                disasm::decode_with_state(arch, &bytes, address, state, it_state, options)?;
            if instruction.size == 0 || address.checked_add(instruction.size as u64)? > range.end {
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

    let seeds: Vec<DiscoverSeed> = seed_origins
        .into_iter()
        .flat_map(|(address, origins)| {
            let state = state_for_seed(address);
            origins
                .into_iter()
                .map(move |origin| DiscoverSeed::new(address, origin).with_execution_state(state))
        })
        .collect();
    Some(discover_functions_with_state(
        &seeds,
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
        assert!(discover(Arch::Dex, None, &buffer, 100).is_none());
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
        assert_eq!(
            found,
            vec![
                0x00, 0x03, 0x09, 0x10, 0x14, 0x17, 0x30, 0x35, 0x40, 0x45, 0x48, 0x4D
            ]
        );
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
    fn binary_info_with_symbol(entry: Option<u64>, symbol: Option<&str>) -> BinaryInfo {
        BinaryInfo {
            format: crate::binary::BinaryFormat::Elf64,
            sections: vec![Section {
                name: ".text".into(),
                offset: 0,
                size: 1,
                address: 0x401000,
                executable: true,
                nobits: false,
            }],
            image_base: 0,
            entry,
            little_endian: true,
            symbols: symbol
                .map(|name| {
                    vec![crate::binary::Symbol {
                        name: name.into(),
                        address: 0x401000,
                        size: 1,
                        kind: SymbolKind::Function,
                    }]
                })
                .unwrap_or_default(),
            imports: Vec::new(),
            clr: None,
            java: None,
            dex: None,
            apk: None,
            pdb: None,
            wasm: None,
            dwarf: None,
            go_pclntab: None,
        }
    }

    #[test]
    fn stripped_and_unstripped_binaries_report_distinct_provenance() {
        // 0x401000: ret
        let buffer = buffer_with(&[0xC3]);

        let unstripped = binary_info_with_symbol(Some(0x401000), Some("main"));
        let result = discover(Arch::X86_64, Some(&unstripped), &buffer, 100).expect("unstripped");
        assert_eq!(result.functions.len(), 1);
        let function = &result.functions[0];
        assert_eq!(function.name, "main");
        assert_eq!(function.origin, FunctionOrigin::Symbol);
        assert_eq!(function.confidence, 100);
        assert!(function.candidate_origins.contains(&FunctionOrigin::Symbol));
        assert!(
            function
                .candidate_origins
                .contains(&FunctionOrigin::EntryPoint)
        );

        // Stripped: still has an entry point, so it is not a bare heuristic.
        let stripped_entry = binary_info_with_symbol(Some(0x401000), None);
        let result =
            discover(Arch::X86_64, Some(&stripped_entry), &buffer, 100).expect("stripped entry");
        let function = &result.functions[0];
        assert_eq!(function.name, "sub_401000");
        assert_eq!(function.origin, FunctionOrigin::EntryPoint);
        assert_eq!(function.confidence, FunctionOrigin::EntryPoint.confidence());

        // Fully stripped: no entry/symbol/debug info, only a heuristic section root.
        let bare = binary_info_with_symbol(None, None);
        let result = discover(Arch::X86_64, Some(&bare), &buffer, 100).expect("bare");
        let function = &result.functions[0];
        assert_eq!(function.origin, FunctionOrigin::Heuristic);
        assert_eq!(function.confidence, FunctionOrigin::Heuristic.confidence());
        assert_eq!(function.candidate_origins, vec![FunctionOrigin::Heuristic]);
    }

    #[test]
    fn user_defined_boundary_is_seeded_and_kept_as_candidate() {
        // 0x401000: nop (4 bytes: 90 90 90 90 at raw offset 0) then ret at 0x401004
        let bytes = [0x90, 0x90, 0x90, 0x90, 0xC3];
        let buffer = buffer_with(&bytes);
        let mut info = binary_info_with_symbol(Some(0x401000), Some("main"));
        info.sections[0].size = bytes.len() as u64;
        let result = discover_with_options_and_user_functions(
            Arch::X86_64,
            Some(&info),
            &buffer,
            100,
            DisasmOptions::default(),
            &[0x401002],
        )
        .expect("user discovery");
        assert_eq!(result.functions.len(), 2);
        assert_eq!(result.functions[0].start, 0x401000);
        assert_eq!(result.functions[1].start, 0x401002);
        assert_eq!(result.functions[1].origin, FunctionOrigin::UserDefined);
        assert_eq!(result.functions[1].confidence, 100);
        assert!(result.roots.contains(&0x401002));
        assert!(
            result
                .hints
                .origins
                .get(&0x401002)
                .is_some_and(|origins| { origins.contains(&FunctionOrigin::UserDefined) })
        );
    }
}
