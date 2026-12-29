//! Constant and address resolution derived from model facts.
//!
//! Resolves immediates, PC-relative and absolute memory addresses and branch
//! target addresses to plain `u64` values, tagging each with the fact it came
//! from. No instruction text is inspected.

use inst_model::{
    AddressingMode, ControlFlow, Instruction, Operand, RegisterClass,
};

/// Where a resolved constant value came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ConstantSource {
    /// Literal immediate operand.
    Immediate,
    /// Direct control-flow target (branch, call or indirect branch).
    BranchTarget,
    /// PC-relative memory operand resolved against instruction end.
    MemoryPcRelative,
    /// Absolute memory displacement.
    MemoryAbsolute,
    /// Metadata token/constant referenced by an operand.
    Metadata,
}

/// One resolved constant value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedConstant {
    /// The resolved value.
    pub value: u64,
    /// Which model fact produced the value.
    pub source: ConstantSource,
    /// Index of the owning operand, if any.
    pub operand_index: Option<usize>,
    /// Whether the value is sign-extended from a narrower immediate.
    pub signed: bool,
}

fn address_value(address: inst_model::Address) -> u64 {
    match address {
        inst_model::Address::Virtual(v) | inst_model::Address::FileOffset(v) => v,
        inst_model::Address::MethodOffset(v) => v as u64,
    }
}

/// Resolve all constant values used by one instruction.
pub fn resolve_constants(instruction: &Instruction) -> Vec<ResolvedConstant> {
    let next = address_value(instruction.address).saturating_add(instruction.size as u64);
    let mut out = Vec::new();

    match &instruction.control_flow {
        ControlFlow::Branch { target, .. }
        | ControlFlow::Call { target }
        | ControlFlow::IndirectBranch { target } => {
            if let Some(address) = instruction.resolved_target(*target) {
                out.push(ResolvedConstant {
                    value: address_value(address),
                    source: ConstantSource::BranchTarget,
                    operand_index: None,
                    signed: false,
                });
            }
        }
        ControlFlow::Sequential | ControlFlow::Return | ControlFlow::Trap | ControlFlow::Syscall => {}
    }

    for (index, entry) in instruction.operands.iter().enumerate() {
        match &entry.operand {
            Operand::Memory(mem) => match mem.mode {
                AddressingMode::PcRelative
                    if mem
                        .base
                        .as_ref()
                        .is_some_and(|r| r.class == RegisterClass::InstructionPointer) =>
                {
                    out.push(ResolvedConstant {
                        value: next.wrapping_add(mem.displacement as u64),
                        source: ConstantSource::MemoryPcRelative,
                        operand_index: Some(index),
                        signed: false,
                    });
                }
                AddressingMode::Absolute if mem.base.is_none() && mem.index.is_none() => {
                    if mem.displacement >= 0 {
                        out.push(ResolvedConstant {
                            value: mem.displacement as u64,
                            source: ConstantSource::MemoryAbsolute,
                            operand_index: Some(index),
                            signed: false,
                        });
                    }
                }
                _ => {}
            },
            Operand::Immediate(imm) => {
                if let Ok(value) = u64::try_from(imm.value) {
                    out.push(ResolvedConstant {
                        value,
                        source: ConstantSource::Immediate,
                        operand_index: Some(index),
                        signed: imm.value < 0,
                    });
                }
            }
            Operand::MetadataRef(meta) => {
                out.push(ResolvedConstant {
                    value: meta.token as u64,
                    source: ConstantSource::Metadata,
                    operand_index: Some(index),
                    signed: false,
                });
            }
            Operand::BranchTarget(target) => {
                if let Some(address) = instruction.resolved_target(*target) {
                    out.push(ResolvedConstant {
                        value: address_value(address),
                        source: ConstantSource::BranchTarget,
                        operand_index: Some(index),
                        signed: false,
                    });
                }
            }
            _ => {}
        }
    }

    out
}

/// Resolve constants for a sequence, returning them per instruction address.
pub fn resolve_sequence(instructions: &[Instruction]) -> Vec<(u64, Vec<ResolvedConstant>)> {
    instructions
        .iter()
        .map(|instruction| {
            (
                address_value(instruction.address),
                resolve_constants(instruction),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use inst_model::{
        Address, Immediate, InstructionSet, Memory, OperandAccess, OperandEntry, Register,
        Target,
    };

    #[test]
    fn resolves_immediate_and_branch_target() {
        let mov = Instruction::new(Address::Virtual(0x1000), 5, InstructionSet::X86_64, "mov", 0)
            .with_operand(OperandEntry::explicit(
                Operand::Immediate(Immediate::new(42, 32, false)),
                OperandAccess::READ,
            ));
        let constants = resolve_constants(&mov);
        assert_eq!(constants.len(), 1);
        assert_eq!(constants[0].value, 42);
        assert_eq!(constants[0].source, ConstantSource::Immediate);
        assert_eq!(constants[0].operand_index, Some(0));

        let branch = Instruction::new(Address::Virtual(0x2000), 5, InstructionSet::X86_64, "jmp", 0)
            .with_control_flow(ControlFlow::Branch {
                target: Target::Direct(Address::Virtual(0x3000)),
                condition: inst_model::Condition::Always,
            });
        let constants = resolve_constants(&branch);
        assert_eq!(constants[0].value, 0x3000);
        assert_eq!(constants[0].source, ConstantSource::BranchTarget);
    }

    #[test]
    fn resolves_pc_relative_and_absolute_memory_addresses() {
        let rip = Register::new(
            InstructionSet::X86_64,
            RegisterClass::InstructionPointer,
            0,
            64,
        );
        let lea = Instruction::new(Address::Virtual(0x1000), 7, InstructionSet::X86_64, "lea", 0)
            .with_operand(OperandEntry::explicit(
                Operand::Memory(
                    Memory::new(AddressingMode::PcRelative)
                        .base(rip)
                        .displacement(0x20),
                ),
                OperandAccess::READ,
            ));
        let constants = resolve_constants(&lea);
        assert_eq!(constants[0].value, 0x1027);
        assert_eq!(constants[0].source, ConstantSource::MemoryPcRelative);

        let abs = Instruction::new(Address::Virtual(0x2000), 4, InstructionSet::X86_64, "mov", 0)
            .with_operand(OperandEntry::explicit(
                Operand::Memory(
                    Memory::new(AddressingMode::Absolute).displacement(0x402000),
                ),
                OperandAccess::READ,
            ));
        let constants = resolve_constants(&abs);
        assert_eq!(constants[0].value, 0x402000);
        assert_eq!(constants[0].source, ConstantSource::MemoryAbsolute);
    }
    #[test]
    fn relative_branch_constants_resolve_from_instruction_end() {
        let branch = Instruction::new(Address::Virtual(0x1000), 4, InstructionSet::X86_64, "jmp", 0)
            .with_control_flow(ControlFlow::Branch {
                target: Target::Relative(-0x18),
                condition: inst_model::Condition::Always,
            });
        let constants = resolve_constants(&branch);
        assert_eq!(constants.len(), 1);
        assert_eq!(constants[0].value, 0x0FEC);
        assert_eq!(constants[0].source, ConstantSource::BranchTarget);
    }

}
