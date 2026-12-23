//! Instruction classification derived from model facts only.
//!
//! Classification uses [`InstructionFlags`], [`ControlFlow`], and operand
//! kinds/access. Mnemonic text is never inspected.

use std::collections::BTreeMap;

use inst_model::{ControlFlow, Instruction, InstructionFlags, Operand, RegisterClass};

/// An instruction category derived from decoded facts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Category {
    /// Instruction reads or writes memory (`Operand::Memory`).
    Memory,
    /// Instruction uses registers (explicit or implicit `Operand::Register`).
    Register,
    /// Instruction manipulates the evaluation or stack (StackValue operands,
    /// or stack flags).
    Stack,
    /// Branch-like control flow (`ControlFlow::Branch` or branch operands).
    Branch,
    /// Call (`ControlFlow::Call` or call operands).
    Call,
    /// Return (`ControlFlow::Return`).
    Return,
    /// Trap / syscall / halt / invalid (`ControlFlow::Trap`, `ControlFlow::Syscall`).
    Trap,
    /// SIMD instruction (SIMD flag or SIMD vector registers).
    SIMD,
    /// Floating point instruction (FLOATING_POINT flag or FP registers).
    FloatingPoint,
    /// Illegal encoding.
    Illegal,
    /// Privileged instruction (PRIVILEGED flag).
    Privileged,
    /// Atomic instruction (ATOMIC flag).
    Atomic,
    /// System instruction (SYSTEM flag or system-ish mnemonic-free fact).
    System,
}

/// Classification of one instruction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstructionClassification {
    /// Unique categories, in canonical order.
    pub categories: Vec<Category>,
}

impl InstructionClassification {
    /// Whether the instruction has the given category.
    pub fn contains(&self, category: Category) -> bool {
        self.categories.contains(&category)
    }

    /// Whether this instruction touches memory (reads or writes).
    pub fn is_memory_access(&self) -> bool {
        self.contains(Category::Memory)
    }

    /// Whether this instruction uses registers.
    pub fn is_register_access(&self) -> bool {
        self.contains(Category::Register)
    }

    /// Whether this instruction manipulates the stack.
    pub fn is_stack_operation(&self) -> bool {
        self.contains(Category::Stack)
    }

    /// Whether this instruction can transfer control (branch/call/return/trap).
    pub fn is_flow_control(&self) -> bool {
        matches!(
            self.categories.iter().any(|c| matches!(
                c,
                Category::Branch | Category::Call | Category::Return | Category::Trap
            )),
            true
        )
    }
}

/// Classify one instruction from model facts.
pub fn classify_instruction(instruction: &Instruction) -> InstructionClassification {
    let mut categories = Vec::new();
    let has = |category: Category, categories: &mut Vec<Category>| {
        if !categories.contains(&category) {
            categories.push(category);
        }
    };

    if instruction.flags.contains(InstructionFlags::ILLEGAL) {
        has(Category::Illegal, &mut categories);
    }
    if instruction.flags.contains(InstructionFlags::PRIVILEGED) {
        has(Category::Privileged, &mut categories);
    }
    if instruction.flags.contains(InstructionFlags::ATOMIC) {
        has(Category::Atomic, &mut categories);
    }
    if instruction.flags.contains(InstructionFlags::SIMD) {
        has(Category::SIMD, &mut categories);
    }
    if instruction.flags.contains(InstructionFlags::FLOATING_POINT) {
        has(Category::FloatingPoint, &mut categories);
    }
    if instruction.flags.contains(InstructionFlags::SYSTEM) {
        has(Category::System, &mut categories);
    }
    match &instruction.control_flow {
        ControlFlow::Branch { .. } => has(Category::Branch, &mut categories),
        ControlFlow::Call { .. } => has(Category::Call, &mut categories),
        ControlFlow::Return => has(Category::Return, &mut categories),
        ControlFlow::Trap | ControlFlow::Syscall | ControlFlow::IndirectBranch { .. } => {
            has(Category::Trap, &mut categories);
        }
        ControlFlow::Sequential => {}
    }
    for entry in &instruction.operands {
        match &entry.operand {
            Operand::Memory(_) => has(Category::Memory, &mut categories),
            Operand::Register(register)
                if matches!(
                    register.class,
                    RegisterClass::Simd | RegisterClass::Predicate | RegisterClass::VectorMask
                ) =>
            {
                has(Category::SIMD, &mut categories);
                has(Category::Register, &mut categories);
            }
            Operand::Register(_) => has(Category::Register, &mut categories),
            Operand::StackValue(_) => has(Category::Stack, &mut categories),
            Operand::BranchTarget(_) => has(Category::Branch, &mut categories),
            _ => {}
        }
    }
    if instruction.flags.contains(InstructionFlags::MEMORY_ACCESS) {
        has(Category::Memory, &mut categories);
    }
    if instruction.flags.contains(InstructionFlags::STACK_OPERATION) {
        has(Category::Stack, &mut categories);
    }
    InstructionClassification { categories }
}

/// Classify a sequence and aggregate counts per category.
pub fn classify_sequence(instructions: &[Instruction]) -> BTreeMap<Category, usize> {
    let mut counts: BTreeMap<Category, usize> = BTreeMap::new();
    for instruction in instructions {
        let classification = classify_instruction(instruction);
        for category in classification.categories {
            *counts.entry(category).or_insert(0) += 1;
        }
    }
    counts
}

#[cfg(test)]
mod tests {
    use super::*;
    use inst_model::{
        Address, ControlFlow, InstructionFlags, InstructionSet, Operand, OperandAccess,
        OperandEntry, Register, RegisterClass, Target,
    };

    fn insn(control_flow: ControlFlow, flags: InstructionFlags) -> Instruction {
        Instruction::new(Address::Virtual(0x1000), 1, InstructionSet::X86_64, "test", 0)
            .with_control_flow(control_flow)
            .with_flags(flags)
    }

    fn iset() -> InstructionSet {
        InstructionSet::X86_64
    }

    #[test]
    fn classifies_memory_register_and_stack() {
        let mov = Instruction::new(Address::Virtual(0x1000), 1, iset(), "mov", 0)
            .with_operand(OperandEntry::explicit(
                Operand::Register(Register::new(iset(), RegisterClass::GeneralPurpose, 0, 64)),
                OperandAccess::READ,
            ));
        assert!(classify_instruction(&mov).is_register_access());

        let load = Instruction::new(Address::Virtual(0x1000), 4, iset(), "mov", 0).with_operand(
            OperandEntry::explicit(
                Operand::Memory(
                    inst_model::Memory::new(inst_model::AddressingMode::BaseDisplacement),
                ),
                OperandAccess::READ,
            ),
        );
        assert!(classify_instruction(&load).is_memory_access());

        let push = Instruction::new(Address::Virtual(0x1000), 1, iset(), "push", 0)
            .with_flags(InstructionFlags::STACK_OPERATION)
            .with_flags(InstructionFlags::STACK_PUSH);
        let classification = classify_instruction(&push);
        assert!(classification.is_stack_operation());
        assert!(classification.contains(Category::Stack));

        let simd = Instruction::new(Address::Virtual(0x1000), 4, iset(), "pxor", 0)
            .with_flags(InstructionFlags::SIMD);
        assert!(classify_instruction(&simd).contains(Category::SIMD));

        let illegal = insn(ControlFlow::Trap, InstructionFlags::ILLEGAL);
        assert!(classify_instruction(&illegal).contains(Category::Illegal));
    }

    #[test]
    fn classifies_flow_control() {
        let branch = Instruction::new(Address::Virtual(0x1000), 2, iset(), "jmp", 0)
            .with_control_flow(ControlFlow::Branch {
                target: Target::Direct(Address::Virtual(0x1010)),
                condition: inst_model::Condition::Always,
            })
            .with_flags(InstructionFlags::BRANCH);
        assert!(classify_instruction(&branch).contains(Category::Branch));

        let call = insn(ControlFlow::Call { target: Target::Direct(Address::Virtual(0x1010)) }, InstructionFlags::CALL);
        assert!(classify_instruction(&call).contains(Category::Call));

        let ret = insn(ControlFlow::Return, InstructionFlags::RETURN);
        assert!(classify_instruction(&ret).contains(Category::Return));

        let trap = insn(ControlFlow::Trap, InstructionFlags::TRAP);
        assert!(classify_instruction(&trap).contains(Category::Trap));

        let seq = insn(ControlFlow::Sequential, InstructionFlags::NONE);
        let classification = classify_instruction(&seq);
        assert!(!classification.is_flow_control());
        assert!(classification.categories.is_empty());
    }
}
