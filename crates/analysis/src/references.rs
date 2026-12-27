//! Address references and cross-reference indexing derived from model facts.

use std::collections::BTreeMap;

use inst_model::{
    AddressingMode, ControlFlow, Instruction, MetadataKind, Operand, OperandAccess, RegisterClass,
};

/// Why an instruction references an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReferenceKind {
    BranchTarget,
    CallTarget,
    MemoryAddress,
    Constant,
    String,
    Metadata,
}

/// One address referenced by an instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reference {
    pub address: u64,
    pub kind: ReferenceKind,
    pub access: OperandAccess,
}

/// A cross-reference edge between a source instruction and a target address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Xref {
    pub from: u64,
    pub to: u64,
    pub kind: ReferenceKind,
}

/// Cross-reference index keyed by target address.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct XrefIndex {
    by_target: BTreeMap<u64, Vec<Xref>>,
}

impl XrefIndex {
    pub fn build(instructions: &[Instruction]) -> Self {
        let mut by_target: BTreeMap<u64, Vec<Xref>> = BTreeMap::new();
        for instruction in instructions {
            let from = address_value(instruction.address);
            for reference in references(instruction) {
                by_target.entry(reference.address).or_default().push(Xref {
                    from,
                    to: reference.address,
                    kind: reference.kind,
                });
            }
        }
        Self { by_target }
    }

    pub fn references_to(&self, target: u64) -> &[Xref] {
        self.by_target.get(&target).map_or(&[], Vec::as_slice)
    }

    pub fn iter(&self) -> impl Iterator<Item = (u64, &[Xref])> {
        self.by_target
            .iter()
            .map(|(&target, refs)| (target, refs.as_slice()))
    }

    pub fn is_empty(&self) -> bool {
        self.by_target.is_empty()
    }
}

/// Build a cross-reference index for a disassembled sequence.
pub fn build_xrefs(instructions: &[Instruction]) -> XrefIndex {
    XrefIndex::build(instructions)
}

fn address_value(address: inst_model::Address) -> u64 {
    match address {
        inst_model::Address::Virtual(value) | inst_model::Address::FileOffset(value) => value,
        inst_model::Address::MethodOffset(value) => value as u64,
    }
}

/// All candidate addresses referenced by an instruction.
///
/// Direct control-flow targets, PC-relative memory operands (resolved against
/// the end of the instruction), absolute memory displacements, branch-target
/// operands and non-negative immediates are included. Duplicate addresses are
/// emitted once, preserving first-seen order and kind.
pub fn references(instruction: &Instruction) -> Vec<Reference> {
    let next = address_value(instruction.address).saturating_add(instruction.size as u64);
    let indirect_call_memory = matches!(
        &instruction.control_flow,
        ControlFlow::Call { target } if !target.is_direct()
    )
    .then_some(ReferenceKind::CallTarget);
    let mut out = Vec::new();
    let mut push = |address: u64, kind: ReferenceKind, access: OperandAccess| {
        if !out.iter().any(|existing: &Reference| existing.address == address) {
            out.push(Reference {
                address,
                kind,
                access,
            });
        }
    };

    match &instruction.control_flow {
        ControlFlow::Branch { target, .. } | ControlFlow::IndirectBranch { target } => {
            if let Some(address) = instruction.resolved_target(*target) {
                push(
                    address_value(address),
                    ReferenceKind::BranchTarget,
                    OperandAccess::READ,
                );
            }
        }
        ControlFlow::Call { target } => {
            if let Some(address) = instruction.resolved_target(*target) {
                push(
                    address_value(address),
                    ReferenceKind::CallTarget,
                    OperandAccess::READ,
                );
            }
        }
        ControlFlow::Sequential | ControlFlow::Return | ControlFlow::Trap | ControlFlow::Syscall => {
        }
    }

    for entry in &instruction.operands {
        match &entry.operand {
            Operand::Memory(mem) => match mem.mode {
                AddressingMode::PcRelative
                    if mem
                        .base
                        .as_ref()
                        .is_some_and(|r| r.class == RegisterClass::InstructionPointer) =>
                {
                    push(
                        next.wrapping_add(mem.displacement as u64),
                        indirect_call_memory.unwrap_or(ReferenceKind::MemoryAddress),
                        entry.access,
                    );
                }
                AddressingMode::Absolute if mem.base.is_none() && mem.index.is_none() => {
                    if mem.displacement >= 0 {
                        push(
                            mem.displacement as u64,
                            indirect_call_memory.unwrap_or(ReferenceKind::MemoryAddress),
                            entry.access,
                        );
                    }
                }
                _ => {}
            },
            Operand::Immediate(imm) => {
                if imm.bytes.is_none()
                    && let Ok(value) = u64::try_from(imm.value)
                {
                    push(value, ReferenceKind::Constant, entry.access);
                }
            }
            Operand::MetadataRef(meta) => {
                let address = meta.token as u64;
                let kind = match meta.kind {
                    MetadataKind::String => ReferenceKind::String,
                    MetadataKind::Constant => ReferenceKind::Constant,
                    _ => ReferenceKind::Metadata,
                };
                push(address, kind, entry.access);
            }
            Operand::BranchTarget(target) => {
                if let Some(address) = instruction.resolved_target(*target) {
                    push(address_value(address), ReferenceKind::BranchTarget, entry.access);
                }
            }
            _ => {}
        }
    }

    out
}

/// Candidate addresses referenced by an instruction's model operands.
pub fn referenced_addresses(instruction: &Instruction) -> Vec<u64> {
    references(instruction)
        .into_iter()
        .map(|reference| reference.address)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use inst_model::{
        Address, Condition, Immediate, InstructionSet, MetadataRef, Memory, MetadataKind, OperandEntry,
        Target,
    };

    fn reg(class: RegisterClass, index: u16, width: u16) -> inst_model::Register {
        inst_model::Register::new(InstructionSet::X86_64, class, index, width)
    }

    #[test]
    fn resolves_pc_relative_memory_and_absolute_immediate() {
        let rip = reg(RegisterClass::InstructionPointer, 0, 64);
        let lea = Instruction::new(Address::Virtual(0x1000), 7, InstructionSet::X86_64, "lea", 0)
            .with_operand(OperandEntry::explicit(
                Operand::Memory(
                    Memory::new(AddressingMode::PcRelative)
                        .base(rip)
                        .displacement(0x10),
                ),
                OperandAccess::READ,
            ));
        let refs = references(&lea);
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].address, 0x1017);
        assert_eq!(refs[0].kind, ReferenceKind::MemoryAddress);
        assert_eq!(referenced_addresses(&lea), [0x1017]);

        let mov = Instruction::new(Address::Virtual(0x1000), 5, InstructionSet::X86_64, "mov", 0)
            .with_operand(OperandEntry::explicit(
                Operand::Immediate(Immediate::new(0x402000, 32, false)),
                OperandAccess::READ,
            ));
        let refs = references(&mov);
        assert_eq!(refs[0].address, 0x402000);
        assert_eq!(refs[0].kind, ReferenceKind::Constant);
    }

    #[test]
    fn direct_branch_and_xref_index_record_call_and_branch_kinds() {
        let branch = Instruction::new(Address::Virtual(0x1000), 2, InstructionSet::X86_64, "jmp", 0)
            .with_control_flow(ControlFlow::Branch {
                target: Target::Direct(Address::Virtual(0x1008)),
                condition: Condition::Always,
            });
        let call = Instruction::new(Address::Virtual(0x1002), 5, InstructionSet::X86_64, "call", 2)
            .with_control_flow(ControlFlow::Call {
                target: Target::Direct(Address::Virtual(0x2000)),
            });

        let refs = references(&branch);
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].kind, ReferenceKind::BranchTarget);
        assert_eq!(refs[0].address, 0x1008);

        let index = build_xrefs(&[branch, call]);
        assert_eq!(index.references_to(0x1008).len(), 1);
        assert_eq!(index.references_to(0x1008)[0].from, 0x1000);
        assert_eq!(index.references_to(0x2000)[0].kind, ReferenceKind::CallTarget);
        assert!(index.references_to(0xDEAD).is_empty());
    }

    #[test]
    fn indirect_call_memory_operand_is_a_call_target_reference() {
        let rip = reg(RegisterClass::InstructionPointer, 0, 64);
        let call = Instruction::new(Address::Virtual(0x1000), 6, InstructionSet::X86_64, "call", 0)
            .with_control_flow(ControlFlow::Call {
                target: Target::Indirect,
            })
            .with_operand(OperandEntry::explicit(
                Operand::Memory(
                    Memory::new(AddressingMode::PcRelative)
                        .base(rip)
                        .displacement(0x100),
                ),
                OperandAccess::READ,
            ));
        let refs = references(&call);
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].address, 0x1106);
        assert_eq!(refs[0].kind, ReferenceKind::CallTarget);
    }

    #[test]
    fn metadata_ref_records_constant_string_and_metadata_kinds() {
        let meta = |kind: MetadataKind| {
            Operand::MetadataRef(MetadataRef {
                kind,
                token: 0x06000001,
                name: None,
                owner: None,
            })
        };
        let constant = Instruction::new(Address::Virtual(0x1000), 1, InstructionSet::X86_64, "ldc", 0)
            .with_operand(OperandEntry::explicit(meta(MetadataKind::Constant), OperandAccess::READ));
        assert_eq!(references(&constant)[0].kind, ReferenceKind::Constant);
        assert_eq!(references(&constant)[0].address, 0x06000001);

        let string = Instruction::new(Address::Virtual(0x1000), 1, InstructionSet::X86_64, "ldstr", 0)
            .with_operand(OperandEntry::explicit(meta(MetadataKind::String), OperandAccess::READ));
        assert_eq!(references(&string)[0].kind, ReferenceKind::String);

        let method = Instruction::new(Address::Virtual(0x1000), 1, InstructionSet::X86_64, "call", 0)
            .with_operand(OperandEntry::explicit(meta(MetadataKind::Method), OperandAccess::READ));
        assert_eq!(references(&method)[0].kind, ReferenceKind::Metadata);
    }
    #[test]
    fn relative_branch_and_call_targets_are_indexed() {
        let branch = Instruction::new(Address::Virtual(0x1000), 2, InstructionSet::X86_64, "jmp", 0)
            .with_control_flow(ControlFlow::Branch {
                target: Target::Relative(3),
                condition: Condition::Always,
            });
        let call = Instruction::new(Address::Virtual(0x1002), 5, InstructionSet::X86_64, "call", 0)
            .with_control_flow(ControlFlow::Call {
                target: Target::Relative(-0x0C),
            });
        let refs = references(&branch);
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].address, 0x1005);
        assert_eq!(refs[0].kind, ReferenceKind::BranchTarget);
        let call_refs = references(&call);
        assert_eq!(call_refs[0].address, 0x0FFB);
        assert_eq!(call_refs[0].kind, ReferenceKind::CallTarget);
        let index = build_xrefs(&[branch, call]);
        assert_eq!(index.references_to(0x1005)[0].from, 0x1000);
        assert_eq!(index.references_to(0x0FFB)[0].kind, ReferenceKind::CallTarget);
    }

}
