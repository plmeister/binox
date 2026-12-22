//! Disassembly listings: decode a byte range and annotate branch targets with
//! labels plus user-supplied labels/notes.

use std::collections::{BTreeMap, BTreeSet};

use crate::annotations::{Annotations, Location};

use super::{Arch, Instruction, InstructionExt, disassemble};

#[derive(Clone, Debug)]
pub struct ListingRow {
    pub instruction: Instruction,
    /// Label shown at this address (user label wins over the auto label).
    pub label: Option<String>,
    pub note: Option<String>,
    pub is_branch: bool,
    pub target: Option<u64>,
    /// Label of the branch target, when known.
    pub target_label: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct Listing {
    pub rows: Vec<ListingRow>,
    /// All labels in effect for this listing (address -> text).
    #[allow(dead_code)]
    pub labels: BTreeMap<u64, String>,
}

impl Listing {
    #[allow(dead_code)]
    pub fn label_at(&self, address: u64) -> Option<&str> {
        self.labels.get(&address).map(String::as_str)
    }
}

/// Build a listing for `bytes` mapped at `address`.
pub fn build(
    arch: Arch,
    bytes: &[u8],
    address: u64,
    max_instructions: usize,
    annotations: &Annotations,
) -> Result<Listing, String> {
    let instructions = disassemble(arch, bytes, address, max_instructions)?;
    let end = address.saturating_add(bytes.len() as u64);

    // First pass: collect in-range branch/call targets.
    let mut targets = BTreeSet::new();
    let mut branches = Vec::with_capacity(instructions.len());
    for insn in &instructions {
        let target = if is_branch_instruction(insn) {
            branch_target(insn)
        } else {
            None
        };
        if let Some(target) = target
            && target >= address
            && target < end
        {
            targets.insert(target);
        }
        branches.push(target);
    }

    // Auto labels for branch targets; user labels override them.
    let mut labels: BTreeMap<u64, String> = targets
        .iter()
        .map(|&target| (target, format!("loc_{target:X}")))
        .collect();
    for (address, label) in annotations.virtual_labels() {
        labels.insert(address, label.to_string());
    }

    let rows = instructions
        .into_iter()
        .zip(branches)
        .map(|(instruction, target)| {
            let addr = instruction.address_u64();
            ListingRow {
                label: labels.get(&addr).cloned(),
                note: annotations.note(Location::va(addr)).map(str::to_string),
                target_label: target.and_then(|target| labels.get(&target).cloned()),
                is_branch: is_branch_instruction(&instruction),
                target,
                instruction,
            }
        })
        .collect();

    Ok(Listing { rows, labels })
}

/// True when the instruction is a direct/indirect branch or call.
pub(crate) fn is_branch_instruction(instruction: &Instruction) -> bool {
    matches!(
        &instruction.control_flow,
        inst_model::ControlFlow::Branch { .. }
            | inst_model::ControlFlow::IndirectBranch { .. }
            | inst_model::ControlFlow::Call { .. }
    )
}

/// Candidate addresses referenced by an instruction's model operands.
///
/// PC-relative memory operands are resolved against the end of the
/// instruction, absolute memory displacements and immediates are taken as
/// addresses, and direct branch/call targets come from the control-flow fact.
pub fn referenced_addresses(instruction: &Instruction) -> Vec<u64> {
    use inst_model::{Address, AddressingMode, Operand, RegisterClass, Target};

    let mut out: Vec<u64> = Vec::new();
    let addr = instruction.address_u64();
    let next = addr.saturating_add(instruction.size as u64);

    if let Some(target) = instruction.control_flow.target()
        && let Target::Direct(address) = target
        && let Some(value) = address.as_u64()
    {
        out.push(value);
    }

    for entry in &instruction.operands {
        match &entry.operand {
            Operand::Immediate(imm) => {
                if imm.bytes.is_none()
                    && let Ok(value) = u64::try_from(imm.value)
                {
                    out.push(value);
                }
            }
            Operand::Memory(mem) => match mem.mode {
                AddressingMode::PcRelative => {
                    let pc_relative = mem
                        .base
                        .as_ref()
                        .is_some_and(|r| r.class == RegisterClass::InstructionPointer);
                    if pc_relative {
                        out.push(next.wrapping_add(mem.displacement as u64));
                    }
                }
                AddressingMode::Absolute if mem.base.is_none() && mem.index.is_none() => {
                    if mem.displacement >= 0 {
                        out.push(mem.displacement as u64);
                    }
                }
                _ => {}
            },
            Operand::BranchTarget(Target::Direct(address)) => {
                if let Address::Virtual(v) | Address::FileOffset(v) = address {
                    out.push(*v);
                } else if let Address::MethodOffset(v) = address {
                    out.push(*v as u64);
                }
            }
            _ => {}
        }
    }

    // Keep references from sequential instructions and the branch target
    // itself deduplicated, preserving first-seen order.
    let mut seen = BTreeSet::new();
    out.retain(|value| seen.insert(*value));
    out
}

/// Direct target address of a branch/call instruction, derived from the model.
pub(crate) fn branch_target(instruction: &Instruction) -> Option<u64> {
    use inst_model::{Address, Operand, Target};
    if let Some(target) = instruction.control_flow.target() {
        if let Target::Direct(address) = target {
            return match address {
                Address::Virtual(v) | Address::FileOffset(v) => Some(v),
                Address::MethodOffset(v) => Some(v as u64),
            };
        }
        return None;
    }
    instruction.operands.iter().find_map(|entry| match &entry.operand {
        Operand::BranchTarget(Target::Direct(Address::Virtual(v))) => Some(*v),
        Operand::BranchTarget(Target::Direct(Address::FileOffset(v))) => Some(*v),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn branch_targets_get_auto_labels_and_user_labels_override() {
        // x86-64: jmp +3 ; nop ; nop ; nop ; ret  -> target 0x1005
        let bytes = [0xEB, 0x03, 0x90, 0x90, 0x90, 0xC3];
        let listing = build(Arch::X86_64, &bytes, 0x1000, 16, &Annotations::default()).unwrap();
        assert_eq!(listing.rows.len(), 5);
        let jump = &listing.rows[0];
        assert!(jump.is_branch);
        assert_eq!(jump.target, Some(0x1005));
        assert_eq!(jump.target_label.as_deref(), Some("loc_1005"));
        assert_eq!(listing.rows[4].label.as_deref(), Some("loc_1005"));

        let mut annotations = Annotations::default();
        annotations.set_label(Location::va(0x1005), "done");
        annotations.set_note(Location::va(0x1005), "falls through to the epilogue");
        let annotated =
            build(Arch::X86_64, &bytes, 0x1000, 16, &annotations).unwrap();
        assert_eq!(annotated.rows[0].target_label.as_deref(), Some("done"));
        assert_eq!(annotated.rows[4].label.as_deref(), Some("done"));
        assert_eq!(
            annotated.rows[4].note.as_deref(),
            Some("falls through to the epilogue")
        );
    }

    #[test]
    fn out_of_range_branch_targets_are_not_labelled() {
        // jmp 0x2000 while the listing covers 0x1000..0x1006
        let bytes = [0xE9, 0xFB, 0x0F, 0x00, 0x00, 0xC3];
        let listing = build(Arch::X86_64, &bytes, 0x1000, 16, &Annotations::default()).unwrap();
        assert_eq!(listing.rows[0].target, Some(0x2000));
        assert_eq!(listing.rows[0].target_label, None);
        assert!(listing.labels.is_empty());
    }

    #[test]
    fn referenced_addresses_resolves_rip_relative_and_immediates() {
        // lea rdi, [rip + 0x10] at 0x1000 -> next 0x1007 + 0x10 = 0x1017.
        let lea = disassemble(Arch::X86_64, &[0x48, 0x8D, 0x3D, 0x10, 0x00, 0x00, 0x00], 0x1000, 4)
            .unwrap()
            .remove(0);
        assert_eq!(referenced_addresses(&lea), [0x1017]);

        // lea rdi, [rip - 0x10] -> 0x1007 - 0x10 = 0xFF7.
        let back = disassemble(Arch::X86_64, &[0x48, 0x8D, 0x3D, 0xF0, 0xFF, 0xFF, 0xFF], 0x1000, 4)
            .unwrap()
            .remove(0);
        assert_eq!(referenced_addresses(&back), [0xFF7]);

        // movabs rax, 0x402000 -> absolute immediate.
        let mov = disassemble(
            Arch::X86_64,
            &[0x48, 0xB8, 0x00, 0x20, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00],
            0x1000,
            4,
        )
        .unwrap()
        .remove(0);
        assert_eq!(referenced_addresses(&mov), [0x402000]);

        // The RIP displacement alone must not also be reported as absolute.
        assert!(!referenced_addresses(&lea).contains(&0x10));
    }

    #[test]
    fn arm64_branch_target_parsing() {
        // b #0x1008 (AArch64): imm26=2 -> 02 00 00 14 little-endian
        let bytes = [0x02, 0x00, 0x00, 0x14];
        let listing = build(Arch::Arm64, &bytes, 0x1000, 8, &Annotations::default()).unwrap();
        assert_eq!(listing.rows[0].target, Some(0x1008));
        assert!(listing.rows[0].is_branch);
    }
}
