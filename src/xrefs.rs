//! Cross-reference index between strings and instruction operands.
//!
//! Strings are keyed both by file offset and (when inside a mapped section) by
//! virtual address. Disassembly instructions resolve their referenced
//! addresses with [`referenced_addresses`]; the same resolution lets the
//! Strings explorer find instructions that reference a selected string.

use std::collections::BTreeMap;

use crate::annotations::Location;
use crate::binary::Section;
use crate::disasm::listing::referenced_addresses;
use crate::disasm::{self, Arch, DisasmOptions, Instruction, InstructionExt};
use crate::strings::StringHit;

/// A string together with its file offset and mapped virtual address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StringRef {
    pub offset: u64,
    /// Virtual address when mapped, otherwise the file offset.
    pub address: u64,
    pub length: u64,
    pub value: String,
}

/// An instruction in an executable section that references a target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeRef {
    pub section_offset: u64,
    pub section_name: String,
    pub address: u64,
    pub text: String,
}

/// Map a file offset to a virtual address using the section table.
pub fn map_offset_to_address(offset: u64, sections: &[Section]) -> Option<u64> {
    sections.iter().find_map(|section| {
        let end = section.offset.checked_add(section.size)?;
        if offset >= section.offset && offset < end && section.address != 0 {
            Some(section.address + (offset - section.offset))
        } else {
            None
        }
    })
}

#[derive(Clone, Debug, Default)]
pub struct StringIndex {
    by_location: BTreeMap<Location, StringRef>,
}

impl StringIndex {
    /// Build an index from scanned hits and the document's section table.
    pub fn from_hits(hits: &[StringHit], sections: &[Section]) -> Self {
        let mut by_location = BTreeMap::new();
        for hit in hits {
            let address = map_offset_to_address(hit.offset, sections).unwrap_or(hit.offset);
            let entry = StringRef {
                offset: hit.offset,
                address,
                length: hit.length,
                value: hit.value.clone(),
            };
            by_location.insert(Location::offset(hit.offset), entry.clone());
            if address != hit.offset {
                by_location.insert(Location::va(address), entry);
            }
        }
        Self { by_location }
    }

    /// Look up a string by virtual address first, then by file offset.
    pub fn lookup(&self, value: u64) -> Option<&StringRef> {
        self.by_location
            .get(&Location::va(value))
            .or_else(|| self.by_location.get(&Location::offset(value)))
    }

    /// First string referenced by the instruction's operands, if any.
    pub fn for_instruction(&self, instruction: &Instruction) -> Option<&StringRef> {
        referenced_addresses(instruction)
            .into_iter()
            .find_map(|address| self.lookup(address))
    }
}

/// Decode executable sections and list instructions whose operands reference
/// any of `targets`.
#[allow(dead_code)]
pub fn find_code_refs(
    arch: Arch,
    sections: &[Section],
    read: &dyn Fn(u64, usize) -> Vec<u8>,
    targets: &[u64],
    max_section_bytes: u64,
    max_instructions: usize,
) -> Vec<CodeRef> {
    find_code_refs_with_options(
        arch,
        sections,
        read,
        targets,
        max_section_bytes,
        max_instructions,
        DisasmOptions::default(),
    )
}

/// Like [`find_code_refs`], with explicit instruction rendering options.
pub fn find_code_refs_with_options(
    arch: Arch,
    sections: &[Section],
    read: &dyn Fn(u64, usize) -> Vec<u8>,
    targets: &[u64],
    max_section_bytes: u64,
    max_instructions: usize,
    options: DisasmOptions,
) -> Vec<CodeRef> {
    if targets.is_empty() {
        return Vec::new();
    }
    let mut found = Vec::new();
    for section in sections.iter().filter(|section| section.executable) {
        let take = section.size.min(max_section_bytes) as usize;
        if take == 0 {
            continue;
        }
        let bytes = read(section.offset, take);
        if bytes.is_empty() {
            continue;
        }
        let base = if section.address != 0 {
            section.address
        } else {
            section.offset
        };
        let Ok(instructions) =
            disasm::disassemble_with_options(arch, &bytes, base, max_instructions, options)
        else {
            continue;
        };
        for instruction in instructions {
            let hit = referenced_addresses(&instruction)
                .into_iter()
                .any(|value| targets.contains(&value));
            if hit {
                found.push(CodeRef {
                    section_offset: section.offset,
                    section_name: section.name.clone(),
                    address: instruction.address_u64(),
                    text: instruction.text(),
                });
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::strings;

    #[test]
    fn index_maps_offsets_and_virtual_addresses() {
        let mut data = vec![0u8; 0x100];
        data.extend_from_slice(b"config-value\0");
        let hits = strings::scan_bytes(&data, 4);
        let sections = vec![Section {
            name: ".rodata".into(),
            offset: 0x100,
            size: 0x20,
            address: 0x402000,
            executable: false,
            nobits: false,
        }];
        let index = StringIndex::from_hits(&hits, &sections);
        let by_va = index.lookup(0x402000).expect("virtual address");
        let by_offset = index.lookup(0x100).expect("file offset");
        assert_eq!(by_va.value, "config-value");
        assert_eq!(by_va.offset, 0x100);
        assert_eq!(by_va.address, 0x402000);
        assert_eq!(by_va, by_offset);
        assert!(index.lookup(0xDEAD).is_none());
    }

    #[test]
    fn instruction_resolves_referenced_string() {
        // lea rdi, [rip + 0x10] at 0x1000 -> target VA 0x1017 (= file offset
        // 0x17 in a section mapped at 0x1000).
        let mut data = vec![0x48, 0x8D, 0x3D, 0x10, 0x00, 0x00, 0x00];
        data.resize(0x17, 0);
        data.extend_from_slice(b"hello_string\0");
        let section = Section {
            name: ".text+data".into(),
            offset: 0,
            size: data.len() as u64,
            address: 0x1000,
            executable: true,
            nobits: false,
        };
        let hits = strings::scan_bytes(&data, 4);
        let index = StringIndex::from_hits(&hits, std::slice::from_ref(&section));
        let lea = disasm::disassemble(Arch::X86_64, &data[..7], 0x1000, 1)
            .unwrap()
            .remove(0);
        let found = index.for_instruction(&lea).expect("referenced string");
        assert_eq!(found.value, "hello_string");
        assert_eq!(found.offset, 0x17);
        assert_eq!(found.address, 0x1017);
    }

    #[test]
    fn find_code_refs_matches_rip_relative_target() {
        let data = vec![0x48, 0x8D, 0x3D, 0x10, 0x00, 0x00, 0x00, 0x90, 0x90];
        let section = Section {
            name: ".text".into(),
            offset: 0,
            size: data.len() as u64,
            address: 0x1000,
            executable: true,
            nobits: false,
        };
        let refs = find_code_refs(
            Arch::X86_64,
            std::slice::from_ref(&section),
            &|offset, len| {
                let start = offset as usize;
                data[start..(start + len).min(data.len())].to_vec()
            },
            &[0x1017],
            1024,
            16,
        );
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].address, 0x1000);
        assert_eq!(refs[0].section_offset, 0);
        assert_eq!(refs[0].section_name, ".text");
        assert!(refs[0].text.starts_with("lea rdi"));
    }
}
