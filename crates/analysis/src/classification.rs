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


/// Whether a byte range is decoded code or undecoded data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RegionKind {
    Code,
    Data,
}

/// Code/data summary over a byte range, for hex views.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CodeDataSummary {
    /// Total bytes in the classified range.
    pub total_bytes: u64,
    /// Bytes covered by decoded instructions.
    pub code_bytes: u64,
    /// Number of decoded instructions.
    pub instruction_count: usize,
    /// Number of instructions flagged illegal.
    pub illegal_count: usize,
    /// `code_bytes / total_bytes` in [0, 1]; 0 when range is empty.
    pub code_density: f64,
    /// Category counts across the decoded instructions.
    pub categories: BTreeMap<Category, usize>,
}

/// Summarize code/data coverage for a byte range from decoded instructions.
pub fn code_data_summary(instructions: &[Instruction], total_bytes: u64) -> CodeDataSummary {
    let mut code_bytes: u64 = 0;
    let mut illegal_count = 0usize;
    for instruction in instructions {
        code_bytes = code_bytes.saturating_add(instruction.size as u64);
        if instruction.flags.contains(InstructionFlags::ILLEGAL) {
            illegal_count += 1;
        }
    }
    let categories = classify_sequence(instructions);
    let code_density = if total_bytes == 0 {
        0.0
    } else {
        (code_bytes as f64 / total_bytes as f64).clamp(0.0, 1.0)
    };
    CodeDataSummary {
        total_bytes,
        code_bytes,
        instruction_count: instructions.len(),
        illegal_count,
        code_density,
        categories,
    }
}

/// Classify each byte in `[base, base + total_bytes)` as code or data.
pub fn classify_byte_regions(instructions: &[Instruction], base: u64, total_bytes: u64) -> Vec<RegionKind> {
    let mut regions = vec![RegionKind::Data; total_bytes as usize];
    for instruction in instructions {
        let start = match instruction.address {
            inst_model::Address::Virtual(v) | inst_model::Address::FileOffset(v) => v,
            inst_model::Address::MethodOffset(v) => v as u64,
        };
        for offset in 0..instruction.size as u64 {
            let address = start.saturating_add(offset);
            if address >= base && address < base.saturating_add(total_bytes) {
                regions[(address - base) as usize] = RegionKind::Code;
            }
        }
    }
    regions
}

/// One bin of an instruction-density heatmap.
#[derive(Clone, Debug, PartialEq)]
pub struct DensityBin {
    pub start: u64,
    pub end: u64,
    pub instruction_count: usize,
    /// Instructions per byte in this bin.
    pub density: f64,
    /// Category counts within this bin.
    pub categories: BTreeMap<Category, usize>,
}

/// Partition `[start, end)` into `bins` equal byte ranges and count decoded
/// instruction density and category distribution per bin.
pub fn density_heatmap(
    instructions: &[Instruction],
    start: u64,
    end: u64,
    bins: usize,
) -> Vec<DensityBin> {
    if bins == 0 || end <= start {
        return Vec::new();
    }
    let span = end - start;
    let mut result: Vec<DensityBin> = (0..bins)
        .map(|index| {
            let bin_start = start + (span * index as u64) / bins as u64;
            let bin_end = start + (span * (index + 1) as u64) / bins as u64;
            DensityBin {
                start: bin_start,
                end: bin_end,
                instruction_count: 0,
                density: 0.0,
                categories: BTreeMap::new(),
            }
        })
        .collect();
    for instruction in instructions {
        let address = match instruction.address {
            inst_model::Address::Virtual(v) | inst_model::Address::FileOffset(v) => v,
            inst_model::Address::MethodOffset(v) => v as u64,
        };
        if address < start || address >= end {
            continue;
        }
        let index = (((address - start) as u128 * bins as u128) / span as u128) as usize;
        let index = index.min(bins - 1);
        let bin = &mut result[index];
        bin.instruction_count += 1;
        for category in classify_instruction(instruction).categories {
            *bin.categories.entry(category).or_insert(0) += 1;
        }
    }
    for bin in &mut result {
        let width = bin.end.saturating_sub(bin.start) as f64;
        bin.density = if width > 0.0 {
            bin.instruction_count as f64 / width
        } else {
            0.0
        };
    }
    result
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

    #[test]
    fn code_data_summary_and_heatmap_count_categories() {
        let insns = vec![
            Instruction::new(Address::Virtual(0x1000), 4, iset(), "mov", 0)
                .with_operand(OperandEntry::explicit(
                    Operand::Memory(inst_model::Memory::new(
                        inst_model::AddressingMode::BaseDisplacement,
                    )),
                    OperandAccess::READ,
                )),
            Instruction::new(Address::Virtual(0x1004), 2, iset(), "ret", 0)
                .with_control_flow(ControlFlow::Return),
        ];
        let summary = code_data_summary(&insns, 0x10);
        assert_eq!(summary.instruction_count, 2);
        assert_eq!(summary.code_bytes, 6);
        assert!((summary.code_density - 0.375).abs() < 1e-9);
        assert_eq!(summary.categories.get(&Category::Memory), Some(&1));

        let regions = classify_byte_regions(&insns, 0x1000, 0x10);
        assert_eq!(regions[0], RegionKind::Code);
        assert_eq!(regions[5], RegionKind::Code);
        assert_eq!(regions[6], RegionKind::Data);

        let bins = density_heatmap(&insns, 0x1000, 0x1010, 4);
        assert_eq!(bins.len(), 4);
        assert_eq!(bins[0].instruction_count, 1);
        assert_eq!(bins[1].instruction_count, 1);
        assert_eq!(bins[2].instruction_count, 0);
    }
}
