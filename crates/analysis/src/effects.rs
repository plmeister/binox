//! Register and memory read/write tracking.

use std::collections::BTreeSet;

use inst_model::{Instruction, InstructionSet, Memory, Register, RegisterClass};

pub use inst_model::analysis::{
    FlowEffects, InstructionAnalysis, MemoryEffects, RegisterEffects, analyze as analyze_instruction,
    flow_effects, memory_effects, register_effects,
};

/// Canonical identity for a register alias.
///
/// Partial views such as `al`, `ah`, `eax` and `rax` share the same key, as do
/// `w1` and `x1` on AArch64. This is intentionally conservative: a write to one
/// view invalidates definitions of the whole canonical register.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RegisterKey {
    pub arch: InstructionSet,
    pub class: RegisterClass,
    pub index: u16,
}

impl RegisterKey {
    pub fn from_register(register: &Register) -> Self {
        Self {
            arch: register.arch,
            class: register.class,
            index: register.alias_of.unwrap_or(register.index),
        }
    }
}

/// Aggregated read/write effects across an instruction sequence, preserving the
/// per-instruction analyses.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SequenceEffects {
    pub registers_read: Vec<Register>,
    pub registers_written: Vec<Register>,
    pub memory_read: Vec<Memory>,
    pub memory_written: Vec<Memory>,
    pub instructions: Vec<InstructionAnalysis>,
}

/// Analyze every instruction and aggregate unique register/memory accesses by
/// canonical register key and memory operand shape.
pub fn analyze_sequence(instructions: &[Instruction]) -> SequenceEffects {
    let mut out = SequenceEffects::default();
    let mut read_keys = BTreeSet::new();
    let mut written_keys = BTreeSet::new();

    for instruction in instructions {
        let effects = analyze_instruction(instruction);

        for register in effects
            .registers
            .reads
            .iter()
            .chain(effects.registers.read_writes.iter())
        {
            if read_keys.insert(RegisterKey::from_register(register)) {
                out.registers_read.push(register.clone());
            }
        }
        for register in effects
            .registers
            .writes
            .iter()
            .chain(effects.registers.read_writes.iter())
        {
            if written_keys.insert(RegisterKey::from_register(register)) {
                out.registers_written.push(register.clone());
            }
        }
        for memory in effects
            .memory
            .reads
            .iter()
            .chain(effects.memory.read_writes.iter())
        {
            if !out.memory_read.contains(memory) {
                out.memory_read.push(memory.clone());
            }
        }
        for memory in effects
            .memory
            .writes
            .iter()
            .chain(effects.memory.read_writes.iter())
        {
            if !out.memory_written.contains(memory) {
                out.memory_written.push(memory.clone());
            }
        }
        out.instructions.push(effects);
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use inst_model::{
        Address, InstructionFlags, Memory as ModelMemory, Operand, OperandAccess, OperandEntry,
        RegisterClass,
    };

    fn reg(index: u16, width: u16) -> Register {
        Register::new(InstructionSet::X86_64, RegisterClass::GeneralPurpose, index, width)
    }

    #[test]
    fn sequence_effects_merge_canonical_aliases_and_memory() {
        let rax = reg(0, 64).named("rax");
        let al = Register::new(InstructionSet::X86_64, RegisterClass::GeneralPurpose, 0, 8)
            .partial(0, 8, 0)
            .named("al");
        let rcx = reg(1, 64).named("rcx");
        let mem = ModelMemory::new(inst_model::AddressingMode::BaseDisplacement)
            .base(rcx.clone())
            .displacement(8);

        let mut insn = Instruction::new(
            Address::Virtual(0x1000),
            3,
            InstructionSet::X86_64,
            "mov",
            0,
        );
        insn.operands.push(OperandEntry::explicit(
            Operand::Register(rax.clone()),
            OperandAccess::WRITE,
        ));
        insn.operands.push(OperandEntry::explicit(
            Operand::Memory(mem.clone()),
            OperandAccess::READ,
        ));
        insn.flags = InstructionFlags::MEMORY_ACCESS;

        let mut second = Instruction::new(
            Address::Virtual(0x1003),
            2,
            InstructionSet::X86_64,
            "inc",
            3,
        );
        second.operands.push(OperandEntry::explicit(
            Operand::Register(al.clone()),
            OperandAccess::READ_WRITE,
        ));

        let effects = analyze_sequence(&[insn, second]);
        assert_eq!(effects.registers_read.len(), 2);
        assert!(
            effects
                .registers_read
                .iter()
                .any(|r| r.name.as_deref() == Some("rcx"))
        );
        assert_eq!(effects.registers_written.len(), 1);
        assert_eq!(
            RegisterKey::from_register(&effects.registers_written[0]),
            RegisterKey::from_register(&rax)
        );
        assert_eq!(effects.memory_read, vec![mem]);
        assert!(effects.memory_written.is_empty());
    }
}
