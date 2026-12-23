//! Semantic comparison of instruction sequences and control flow.
//!
//! Comparison is architecture-independent: instructions are matched by their
//! model facts (operand kinds, flags, control-flow shape) rather than mnemonic
//! text, so sequences from different architectures can be compared.

use inst_model::{
    ControlFlow, Instruction, Operand,
};

/// A structural summary of one instruction used for matching.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct InstructionShape {
    /// Operand kinds in order (e.g. "reg,imm").
    pub operand_kinds: Vec<&'static str>,
    /// Relevant semantic flags (memory, stack, simd, fp, call, branch, return,
    /// trap, conditional, etc.), excluding encoding details.
    pub flags: u32,
    /// Control-flow shape tag.
    pub flow: &'static str,
}

fn operand_kind(operand: &Operand) -> &'static str {
    match operand {
        Operand::Register(_) => "reg",
        Operand::Immediate(_) => "imm",
        Operand::Memory(_) => "mem",
        Operand::BranchTarget(_) => "target",
        Operand::LocalVariable(_) => "local",
        Operand::StackValue(_) => "stack",
        Operand::MetadataRef(_) => "meta",
        Operand::Custom(_) => "custom",
    }
}

fn flow_tag(control_flow: &ControlFlow) -> &'static str {
    match control_flow {
        ControlFlow::Sequential => "seq",
        ControlFlow::Branch { condition, .. } => {
            if *condition == inst_model::Condition::Always {
                "jmp"
            } else {
                "jcc"
            }
        }
        ControlFlow::Call { .. } => "call",
        ControlFlow::Return => "ret",
        ControlFlow::Trap => "trap",
        ControlFlow::Syscall => "syscall",
        ControlFlow::IndirectBranch { .. } => "ijmp",
    }
}

/// Semantic flags relevant to comparison (encoding-only flags are masked out).
const COMPARE_FLAG_MASK: u32 = 0
    | (1 << 0) // PRIVILEGED
    | (1 << 1) // ATOMIC
    | (1 << 2) // SIMD
    | (1 << 3) // FLOATING_POINT
    | (1 << 5) // MEMORY_ACCESS
    | (1 << 6) // STACK_OPERATION
    | (1 << 7) // CALL
    | (1 << 8) // BRANCH
    | (1 << 9) // RETURN
    | (1 << 10); // TRAP

fn flags_bits(instruction: &Instruction) -> u32 {
    // InstructionFlags exposes bit constants but not a raw accessor here;
    // reconstruct from the public flags we care about.
    use inst_model::InstructionFlags as F;
    let flags = instruction.flags;
    let mut bits = 0u32;
    for (bit, flag) in [
        (1 << 0, F::PRIVILEGED),
        (1 << 1, F::ATOMIC),
        (1 << 2, F::SIMD),
        (1 << 3, F::FLOATING_POINT),
        (1 << 5, F::MEMORY_ACCESS),
        (1 << 6, F::STACK_OPERATION),
        (1 << 7, F::CALL),
        (1 << 8, F::BRANCH),
        (1 << 9, F::RETURN),
        (1 << 10, F::TRAP),
    ] {
        if flags.contains(flag) {
            bits |= bit;
        }
    }
    bits & COMPARE_FLAG_MASK
}

/// Build the comparison shape of an instruction.
pub fn instruction_shape(instruction: &Instruction) -> InstructionShape {
    InstructionShape {
        operand_kinds: instruction
            .operands
            .iter()
            .map(|entry| operand_kind(&entry.operand))
            .collect(),
        flags: flags_bits(instruction),
        flow: flow_tag(&instruction.control_flow),
    }
}

/// A difference between the two compared sequences.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Difference {
    /// Instruction present only in the first sequence.
    Removed { index: usize, shape: InstructionShape },
    /// Instruction present only in the second sequence.
    Added { index: usize, shape: InstructionShape },
    /// Matching instruction moved relative to its neighbors.
    Reordered { first: usize, second: usize, shape: InstructionShape },
    /// Control-flow shape mismatch at the same position.
    FlowMismatch {
        index: usize,
        first: &'static str,
        second: &'static str,
    },
}

/// Result of comparing two instruction sequences.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Comparison {
    /// Number of instructions matched at identical positions.
    pub matched: usize,
    /// Structural differences between the sequences.
    pub differences: Vec<Difference>,
}

impl Comparison {
    /// Whether both sequences are semantically equivalent in shape and flow.
    pub fn is_equal(&self) -> bool {
        self.differences.is_empty()
    }
}

/// Compare two decoded instruction sequences semantically.
///
/// Uses a longest-common-subsequence over instruction shapes to classify
/// instructions as matched, added or removed, then reports flow mismatches at
/// matched positions and reordering for instructions that exist in both
/// sequences but moved.
pub fn compare_sequences(first: &[Instruction], second: &[Instruction]) -> Comparison {
    let left: Vec<InstructionShape> = first.iter().map(instruction_shape).collect();
    let right: Vec<InstructionShape> = second.iter().map(instruction_shape).collect();
    // Match on operand kinds and semantic flags; flow is compared separately so
    // branch-condition differences surface as flow mismatches.
    let key = |shape: &InstructionShape| (shape.operand_kinds.clone(), shape.flags);

    let n = left.len();
    let m = right.len();
    let mut dp = vec![vec![0usize; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if key(&left[i]) == key(&right[j]) {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }

    let mut matched_left = vec![false; n];
    let mut matched_right = vec![false; m];
    let mut pairs: Vec<(usize, usize)> = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if key(&left[i]) == key(&right[j]) {
            matched_left[i] = true;
            matched_right[j] = true;
            pairs.push((i, j));
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            i += 1;
        } else {
            j += 1;
        }
    }

    let mut differences = Vec::new();
    for (index, shape) in left.iter().enumerate() {
        if !matched_left[index] {
            differences.push(Difference::Removed {
                index,
                shape: shape.clone(),
            });
        }
    }
    for (index, shape) in right.iter().enumerate() {
        if !matched_right[index] {
            differences.push(Difference::Added {
                index,
                shape: shape.clone(),
            });
        }
    }

    // Flow mismatches among matched pairs (same operand shape but different flow).
    for &(li, ri) in &pairs {
        if left[li].flow != right[ri].flow {
            differences.push(Difference::FlowMismatch {
                index: li,
                first: left[li].flow,
                second: right[ri].flow,
            });
        }
    }

    // Reordered: items unmatched by LCS that exist elsewhere in the other side.
    for (index, shape) in left.iter().enumerate() {
        if matched_left[index] {
            continue;
        }
        if let Some(pos) = right
            .iter()
            .enumerate()
            .find(|(ri, s)| !matched_right[*ri] && key(s) == key(shape))
            .map(|(ri, _)| ri)
        {
            matched_right[pos] = true;
            differences.push(Difference::Reordered {
                first: index,
                second: pos,
                shape: shape.clone(),
            });
            // Remove the matching Added entry for `pos` if present.
            differences.retain(|d| !matches!(d, Difference::Added { index: ai, .. } if *ai == pos));
            // And drop the Removed entry for `index`.
            differences.retain(|d| !matches!(d, Difference::Removed { index: ri, .. } if *ri == index));
        }
    }

    Comparison {
        matched: pairs.len(),
        differences,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use inst_model::{
        Address, Condition, Immediate, InstructionSet, OperandAccess, OperandEntry, Register,
        RegisterClass, Target,
    };

    fn mov_reg_imm(iset: InstructionSet, address: u64, value: i64) -> Instruction {
        Instruction::new(Address::Virtual(address), 5, iset, "mov", 0).with_operand(
            OperandEntry::explicit(
                Operand::Immediate(Immediate::new(value as i128, 32, false)),
                OperandAccess::READ,
            ),
        )
    }

    fn two_regs(iset: InstructionSet, address: u64) -> Instruction {
        Instruction::new(Address::Virtual(address), 4, iset, "mov", 0)
            .with_operand(OperandEntry::explicit(
                Operand::Register(Register::new(iset, RegisterClass::GeneralPurpose, 0, 64)),
                OperandAccess::WRITE,
            ))
            .with_operand(OperandEntry::explicit(
                Operand::Register(Register::new(iset, RegisterClass::GeneralPurpose, 1, 64)),
                OperandAccess::READ,
            ))
    }

    #[test]
    fn identical_sequences_compare_equal() {
        let a = vec![mov_reg_imm(InstructionSet::X86_64, 0x1000, 1)];
        let b = vec![mov_reg_imm(InstructionSet::X86_64, 0x2000, 1)];
        let result = compare_sequences(&a, &b);
        assert!(result.is_equal());
        assert_eq!(result.matched, 1);
    }

    #[test]
    fn reports_added_removed_and_cross_arch_matches() {
        let a = vec![
            mov_reg_imm(InstructionSet::X86_64, 0x1000, 1),
            two_regs(InstructionSet::X86_64, 0x1005),
        ];
        // Different architecture but same operand shape should match.
        let b = vec![
            mov_reg_imm(InstructionSet::AArch64, 0x2000, 7),
            two_regs(InstructionSet::AArch64, 0x2004),
            two_regs(InstructionSet::AArch64, 0x2008),
        ];
        let result = compare_sequences(&a, &b);
        assert_eq!(result.matched, 2);
        assert!(result
            .differences
            .iter()
            .any(|d| matches!(d, Difference::Added { index: 2, .. })));
    }

    #[test]
    fn reports_reorder_and_flow_mismatch() {
        let a = vec![
            mov_reg_imm(InstructionSet::X86_64, 0x1000, 1),
            two_regs(InstructionSet::X86_64, 0x1005),
        ];
        let b = vec![
            two_regs(InstructionSet::X86_64, 0x2000),
            mov_reg_imm(InstructionSet::X86_64, 0x2004, 1),
        ];
        let result = compare_sequences(&a, &b);
        assert!(result
            .differences
            .iter()
            .any(|d| matches!(d, Difference::Reordered { .. })));

        let branch = |cond| {
            Instruction::new(Address::Virtual(0x1000), 2, InstructionSet::X86_64, "jmp", 0)
                .with_control_flow(ControlFlow::Branch {
                    target: Target::Direct(Address::Virtual(0x1008)),
                    condition: cond,
                })
        };
        let result = compare_sequences(&[branch(Condition::Always)], &[branch(Condition::Conditional)]);
        assert!(result
            .differences
            .iter()
            .any(|d| matches!(d, Difference::FlowMismatch { .. })));
    }
}
