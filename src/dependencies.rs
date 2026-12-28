//! Register dependency views over the common instruction model (BIN-011).
//!
//! This is the presentation layer for `inst-analysis`'s CFG-aware reaching
//! definitions. Queries operate on canonical [`RegisterKey`]s from the
//! analysis crate, so partial-register aliases (`eax`/`rax`/`al`, `w0`/`x0`)
//! share definitions and branch merges retain every reaching definition.

use std::collections::BTreeSet;

use inst_analysis::{DataFlow, RegisterKey, analyze_dataflow};
use inst_model::analysis::register_effects;
use inst_model::{Instruction, Register};

use crate::disasm::InstructionExt;

/// One definition or use site related to the selected instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DependencyLink {
    /// Actual register name at the related instruction (alias preserved).
    pub register: String,
    pub address: u64,
    pub size: u8,
    pub text: String,
    /// True when the related use has more than one reaching definition
    /// (a branch/path merge).
    pub branch_merge: bool,
    pub instruction_index: usize,
}

impl DependencyLink {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "register": self.register,
            "address": self.address,
            "size": self.size,
            "text": self.text,
            "branch_merge": self.branch_merge,
        })
    }
}

/// Register dependency summary for one selected instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DependencySnapshot {
    pub selected_index: usize,
    pub selected_address: u64,
    pub selected_size: u8,
    pub selected_text: String,
    /// Register names read (including read/write) by the selected instruction.
    pub reads: Vec<String>,
    /// Register names written (including read/write) by the selected instruction.
    pub writes: Vec<String>,
    pub filter: Option<String>,
    /// False when a register filter did not match any register in the listing.
    pub filter_matched: bool,
    /// Definitions reaching the selected instruction's register reads.
    pub backward: Vec<DependencyLink>,
    /// Uses reached by the selected instruction's register writes.
    pub forward: Vec<DependencyLink>,
    /// Previous definitions overwritten by the selected instruction's writes.
    pub overwritten: Vec<DependencyLink>,
}

impl DependencySnapshot {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "command": "deps",
            "ok": true,
            "address": self.selected_address,
            "index": self.selected_index,
            "size": self.selected_size,
            "text": self.selected_text,
            "reads": self.reads,
            "writes": self.writes,
            "filter": self.filter,
            "filter_matched": self.filter_matched,
            "backward": self.backward.iter().map(DependencyLink::to_json).collect::<Vec<_>>(),
            "forward": self.forward.iter().map(DependencyLink::to_json).collect::<Vec<_>>(),
            "overwritten": self.overwritten.iter().map(DependencyLink::to_json).collect::<Vec<_>>(),
        })
    }
}

/// Instruction indices to highlight for the selected instruction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DependencyHighlights {
    /// Definition and use rows related to the selection.
    pub related: BTreeSet<usize>,
    /// Previous definitions overwritten by the selected instruction.
    pub overwritten: BTreeSet<usize>,
}

/// Normalize a register name to its canonical family spelling so filters like
/// `eax` match a `rax` site (and `w0` matches `x0`) even when that exact alias
/// does not appear in the listing.
pub fn normalize_register_name(name: &str) -> String {
    let lower = name.trim().to_ascii_lowercase();
    if let Some(canonical) = x86_canonical(&lower) {
        return canonical.to_string();
    }
    if let Some(rest) = lower.strip_prefix('w')
        && let Ok(number) = rest.parse::<u16>()
        && number <= 30
    {
        return format!("x{number}");
    }
    if lower == "wsp" {
        return "sp".into();
    }
    lower
}

fn x86_canonical(name: &str) -> Option<&'static str> {
    Some(match name {
        "rax" | "eax" | "ax" | "al" | "ah" => "rax",
        "rcx" | "ecx" | "cx" | "cl" | "ch" => "rcx",
        "rdx" | "edx" | "dx" | "dl" | "dh" => "rdx",
        "rbx" | "ebx" | "bx" | "bl" | "bh" => "rbx",
        "rsp" | "esp" | "sp" | "spl" => "rsp",
        "rbp" | "ebp" | "bp" | "bpl" => "rbp",
        "rsi" | "esi" | "si" | "sil" => "rsi",
        "rdi" | "edi" | "di" | "dil" => "rdi",
        "rip" | "eip" | "ip" => "rip",
        "r8" | "r8d" | "r8w" | "r8b" => "r8",
        "r9" | "r9d" | "r9w" | "r9b" => "r9",
        "r10" | "r10d" | "r10w" | "r10b" => "r10",
        "r11" | "r11d" | "r11w" | "r11b" => "r11",
        "r12" | "r12d" | "r12w" | "r12b" => "r12",
        "r13" | "r13d" | "r13w" | "r13b" => "r13",
        "r14" | "r14d" | "r14w" | "r14b" => "r14",
        "r15" | "r15d" | "r15w" | "r15b" => "r15",
        _ => return None,
    })
}

fn register_name(register: &Register) -> String {
    register
        .name
        .as_ref()
        .map(|name| name.to_string())
        .unwrap_or_else(|| format!("{:?}_{}", register.class, register.index))
}

fn push_unique_name(names: &mut Vec<String>, name: String) {
    if !names.iter().any(|existing| existing == &name) {
        names.push(name);
    }
}

/// Compute the dependency snapshot for `selected` using a prebuilt dataflow.
pub fn snapshot_with_flow(
    instructions: &[Instruction],
    flow: &DataFlow,
    selected: usize,
    filter: Option<&str>,
) -> Option<DependencySnapshot> {
    let selected_instruction = instructions.get(selected)?;
    let effects = register_effects(selected_instruction);
    let mut reads = Vec::new();
    let mut read_keys = BTreeSet::new();
    for register in effects
        .reads
        .iter()
        .chain(effects.read_writes.iter())
    {
        if read_keys.insert(RegisterKey::from_register(register)) {
            push_unique_name(&mut reads, register_name(register));
        }
    }
    let mut writes = Vec::new();
    let mut write_keys = BTreeSet::new();
    for register in effects
        .writes
        .iter()
        .chain(effects.read_writes.iter())
    {
        if write_keys.insert(RegisterKey::from_register(register)) {
            push_unique_name(&mut writes, register_name(register));
        }
    }

    let filter = filter.map(str::trim).filter(|value| !value.is_empty());
    let matching_keys: Option<BTreeSet<RegisterKey>> = filter.map(|raw| {
        let wanted = normalize_register_name(raw);
        let mut keys = BTreeSet::new();
        for site in &flow.definitions {
            if normalize_register_name(&register_name(&site.register)) == wanted {
                keys.insert(site.key);
            }
        }
        for site in &flow.uses {
            if normalize_register_name(&register_name(&site.register)) == wanted {
                keys.insert(site.key);
            }
        }
        keys
    });
    let filter_matched = matching_keys.as_ref().is_none_or(|keys| !keys.is_empty());
    let key_selected = |key: RegisterKey| {
        matching_keys
            .as_ref()
            .is_none_or(|keys| keys.contains(&key))
    };

    let mut snapshot = DependencySnapshot {
        selected_index: selected,
        selected_address: selected_instruction.address_u64(),
        selected_size: selected_instruction.size,
        selected_text: selected_instruction.text(),
        reads,
        writes,
        filter: filter.map(str::to_string),
        filter_matched,
        backward: Vec::new(),
        forward: Vec::new(),
        overwritten: Vec::new(),
    };
    if !filter_matched {
        return Some(snapshot);
    }

    let link_for = |instruction_index: usize, register: &Register, branch_merge: bool| -> Option<DependencyLink> {
        let instruction = instructions.get(instruction_index)?;
        Some(DependencyLink {
            register: register_name(register),
            address: instruction.address_u64(),
            size: instruction.size,
            text: instruction.text(),
            branch_merge,
            instruction_index,
        })
    };

    // Backward: definitions reaching uses in the selected instruction.
    for use_site in flow
        .uses
        .iter()
        .filter(|site| site.instruction == selected && key_selected(site.key))
    {
        let branch_merge = use_site.reaching_definitions.len() > 1;
        for &definition_id in &use_site.reaching_definitions {
            let Some(definition) = flow.definitions.get(definition_id) else {
                continue;
            };
            if let Some(link) = link_for(definition.instruction, &definition.register, branch_merge) {
                push_unique_link(&mut snapshot.backward, link);
            }
        }
    }

    // Forward: uses reached by definitions in the selected instruction.
    for (definition_id, definition) in flow.definitions.iter().enumerate() {
        if definition.instruction != selected || !key_selected(definition.key) {
            continue;
        }
        // Overwritten values: definitions killed by this write.
        for &overwritten_id in &definition.overwritten {
            let Some(previous) = flow.definitions.get(overwritten_id) else {
                continue;
            };
            if let Some(link) = link_for(previous.instruction, &previous.register, false) {
                push_unique_link(&mut snapshot.overwritten, link);
            }
        }
        for use_site in &flow.uses {
            if !use_site.reaching_definitions.contains(&definition_id) {
                continue;
            }
            let branch_merge = use_site.reaching_definitions.len() > 1;
            if let Some(link) = link_for(use_site.instruction, &use_site.register, branch_merge) {
                push_unique_link(&mut snapshot.forward, link);
            }
        }
    }

    snapshot.backward.sort_by_key(|link| (link.address, link.register.clone()));
    snapshot.forward.sort_by_key(|link| (link.address, link.register.clone()));
    snapshot.overwritten.sort_by_key(|link| (link.address, link.register.clone()));
    Some(snapshot)
}

fn push_unique_link(links: &mut Vec<DependencyLink>, link: DependencyLink) {
    if !links.iter().any(|existing| {
        existing.instruction_index == link.instruction_index && existing.register == link.register
    }) {
        links.push(link);
    }
}

/// Compute the dependency snapshot for a slice of decoded instructions.
#[allow(dead_code)]
pub fn snapshot_for_instruction(
    instructions: &[Instruction],
    selected: usize,
    filter: Option<&str>,
) -> Option<DependencySnapshot> {
    let flow = analyze_dataflow(instructions);
    snapshot_with_flow(instructions, &flow, selected, filter)
}

/// Instruction-row highlights for the selected instruction.
pub fn highlights_for(flow: &DataFlow, selected: usize) -> DependencyHighlights {
    let mut highlights = DependencyHighlights::default();
    for use_site in flow.uses.iter().filter(|site| site.instruction == selected) {
        for &definition_id in &use_site.reaching_definitions {
            if let Some(definition) = flow.definitions.get(definition_id)
                && definition.instruction != selected
            {
                highlights.related.insert(definition.instruction);
            }
        }
    }
    for (definition_id, definition) in flow.definitions.iter().enumerate() {
        if definition.instruction != selected {
            continue;
        }
        for &overwritten_id in &definition.overwritten {
            if let Some(previous) = flow.definitions.get(overwritten_id)
                && previous.instruction != selected
            {
                highlights.overwritten.insert(previous.instruction);
            }
        }
        for use_site in &flow.uses {
            if use_site.reaching_definitions.contains(&definition_id)
                && use_site.instruction != selected
            {
                highlights.related.insert(use_site.instruction);
            }
        }
    }
    highlights.overwritten.retain(|index| !highlights.related.contains(index));
    highlights
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disasm::{Arch, disassemble};

    fn decode(arch: Arch, bytes: &[u8], base: u64) -> Vec<Instruction> {
        disassemble(arch, bytes, base, 64).unwrap_or_else(|err| panic!("{arch:?}: {err}"))
    }

    fn index_of(instructions: &[Instruction], address: u64) -> usize {
        instructions
            .iter()
            .position(|insn| insn.address_u64() == address)
            .unwrap_or_else(|| panic!("no instruction at {address:#x}"))
    }

    #[test]
    fn traces_register_through_basic_block_and_highlights_overwrites() {
        // 0x1000: mov rax, 1 ; 0x1007: add rax, 2 ; 0x100b: mov rbx, rax ; ret
        let bytes = [
            0x48, 0xC7, 0xC0, 0x01, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC0, 0x02, 0x48, 0x89,
            0xC3, 0xC3,
        ];
        let instructions = decode(Arch::X86_64, &bytes, 0x1000);
        let add = index_of(&instructions, 0x1007);
        let snapshot = snapshot_for_instruction(&instructions, add, Some("eax")).unwrap();
        assert!(snapshot.filter_matched);
        assert!(snapshot.reads.iter().any(|name| name.eq_ignore_ascii_case("rax")));
        // rax/eax canonical family: the earlier mov defines rax and reaches add.
        assert_eq!(snapshot.backward.len(), 1, "{snapshot:#?}");
        assert_eq!(snapshot.backward[0].address, 0x1000);
        assert_eq!(snapshot.backward[0].register, "rax");
        // add writes rax, consumed later by mov rbx, rax.
        assert_eq!(snapshot.forward.len(), 1, "{snapshot:#?}");
        assert_eq!(snapshot.forward[0].address, 0x100b);
        assert!(!snapshot.forward[0].branch_merge);

        // Selecting the second definition shows the first as overwritten.
        let instructions = decode(
            Arch::X86_64,
            &[0x48, 0xC7, 0xC0, 0x01, 0, 0, 0, 0x48, 0xC7, 0xC0, 0x02, 0, 0, 0],
            0x2000,
        );
        let second = index_of(&instructions, 0x2007);
        let snapshot = snapshot_for_instruction(&instructions, second, None).unwrap();
        assert_eq!(snapshot.overwritten.len(), 1, "{snapshot:#?}");
        assert_eq!(snapshot.overwritten[0].address, 0x2000);
    }

    #[test]
    fn traces_register_across_basic_blocks_and_represents_branch_merge() {
        // 0x1000: mov eax, 1 ; 0x1005: test eax, eax ; 0x1007: jz 0x100e
        // 0x1009: mov eax, 2 ; 0x100e: add eax, 3 ; 0x1011: ret
        let bytes = [
            0xB8, 0x01, 0x00, 0x00, 0x00, 0x85, 0xC0, 0x74, 0x05, 0xB8, 0x02, 0x00, 0x00,
            0x00, 0x83, 0xC0, 0x03, 0xC3,
        ];
        let instructions = decode(Arch::X86_64, &bytes, 0x1000);
        let add = index_of(&instructions, 0x100e);
        let snapshot = snapshot_for_instruction(&instructions, add, Some("rax")).unwrap();
        let definitions: Vec<u64> = snapshot.backward.iter().map(|link| link.address).collect();
        assert_eq!(definitions, vec![0x1000, 0x1009], "{snapshot:#?}");
        assert!(snapshot.backward.iter().all(|link| link.branch_merge));
        let flow = analyze_dataflow(&instructions);
        let highlights = highlights_for(&flow, add);
        assert!(highlights.related.contains(&0));
        assert!(highlights.related.contains(&index_of(&instructions, 0x1009)));
        assert!(highlights.overwritten.is_empty());
    }

    #[test]
    fn resolves_register_aliases_and_architecture_widths() {
        // x86-64: mov rax, huge ; mov al, 2 ; add rbx, rax
        let mut bytes = vec![0x48, 0xB8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11];
        bytes.extend_from_slice(&[0xB0, 0x02]);
        bytes.extend_from_slice(&[0x48, 0x01, 0xC3]);
        let instructions = decode(Arch::X86_64, &bytes, 0x3000);
        let add = index_of(&instructions, 0x300c);
        let snapshot = snapshot_for_instruction(&instructions, add, Some("eax")).unwrap();
        assert_eq!(snapshot.backward.len(), 1, "{snapshot:#?}");
        assert_eq!(snapshot.backward[0].address, 0x300a);
        assert_eq!(snapshot.backward[0].register, "al");

        // AArch64: mov x0, #1 ; mov w0, #2 ; add x1, x0, #3
        let bytes = [
            0x20, 0x00, 0x80, 0xD2, // mov x0, #1
            0x40, 0x00, 0x80, 0x52, // mov w0, #2
            0x01, 0x0C, 0x00, 0x91, // add x1, x0, #3
        ];
        let instructions = decode(Arch::Arm64, &bytes, 0x4000);
        let add = index_of(&instructions, 0x4008);
        let snapshot = snapshot_for_instruction(&instructions, add, Some("w0")).unwrap();
        assert!(snapshot.filter_matched);
        assert_eq!(snapshot.backward.len(), 1, "{snapshot:#?}");
        assert_eq!(snapshot.backward[0].address, 0x4004);
        assert_eq!(snapshot.backward[0].register, "w0");
        // Unknown filter reports no match instead of silently returning all.
        let snapshot = snapshot_for_instruction(&instructions, add, Some("nosuchreg")).unwrap();
        assert!(!snapshot.filter_matched);
        assert!(snapshot.backward.is_empty());
    }

    #[test]
    fn json_snapshot_includes_all_dependency_kinds() {
        let bytes = [0x48, 0xC7, 0xC0, 0x01, 0, 0, 0, 0x48, 0x83, 0xC0, 0x02, 0xC3];
        let instructions = decode(Arch::X86_64, &bytes, 0x5000);
        let add = index_of(&instructions, 0x5007);
        let snapshot = snapshot_for_instruction(&instructions, add, None).unwrap();
        let json = snapshot.to_json();
        assert_eq!(json["command"], "deps");
        assert_eq!(json["ok"], true);
        assert_eq!(json["address"], 0x5007);
        assert_eq!(json["backward"][0]["address"], 0x5000);
        assert!(json["forward"].is_array());
        assert!(json["overwritten"].is_array());
    }
}
