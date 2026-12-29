//! Combined sequence-level analysis summary.
//!
//! Aggregates the reusable indexed results (effects, stack depth, constants,
//! categories, functions/call graph) once so dataflow, constants and UI views
//! can share one pass over the decoded instructions.

use std::collections::BTreeMap;

use inst_model::Instruction;

use crate::classification::{Category, classify_sequence};
use crate::constants::{ResolvedConstant, resolve_sequence};
use crate::effects::{SequenceEffects, analyze_sequence};
use crate::functions::{CallGraph, Function, FunctionHints};
use crate::memory::{MemoryAnalysis, analyze_memory};
use crate::stack::{StackEffect, StackState, track_stack};

/// All sequence-level analysis results for one decoded instruction slice.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProgramSummary {
    /// Register and memory read/write effects across the sequence.
    pub effects: SequenceEffects,
    /// Per-instruction stack effects.
    pub stack_effects: Vec<StackEffect>,
    /// Final cumulative stack state for the sequence.
    pub stack_state: StackState,
    /// Resolved constants per instruction address.
    pub constants: Vec<(u64, Vec<ResolvedConstant>)>,
    /// Category counts across the sequence.
    pub categories: BTreeMap<Category, usize>,
    /// Identified functions and call graph.
    pub call_graph: CallGraph,
    /// Pointer values, classified memory references and structure hints.
    pub memory: MemoryAnalysis,
}

impl ProgramSummary {
    /// Build all summaries for an instruction sequence in one pass.
    pub fn build(instructions: &[Instruction]) -> Self {
        Self::build_with_names(instructions, &BTreeMap::new())
    }

    /// Build all summaries, naming functions from a symbol address map.
    pub fn build_with_names(
        instructions: &[Instruction],
        names: &BTreeMap<u64, String>,
    ) -> Self {
        Self::build_with_hints(instructions, names, &FunctionHints::default())
    }

    /// Build all summaries with discovery hints for function boundaries.
    pub fn build_with_hints(
        instructions: &[Instruction],
        names: &BTreeMap<u64, String>,
        hints: &FunctionHints,
    ) -> Self {
        let effects = analyze_sequence(instructions);
        let (stack_effects, stack_state) = track_stack(instructions);
        let constants = resolve_sequence(instructions);
        let categories = classify_sequence(instructions);
        let call_graph = CallGraph::build_with_hints(instructions, names, hints);
        let memory = analyze_memory(instructions);
        Self {
            effects,
            stack_effects,
            stack_state,
            constants,
            categories,
            call_graph,
            memory,
        }
    }

    /// Identified functions in address order.
    pub fn functions(&self) -> &[Function] {
        &self.call_graph.functions
    }

    /// Resolved constants for the instruction at `address`.
    pub fn constants_at(&self, address: u64) -> &[ResolvedConstant] {
        self.constants
            .iter()
            .find(|(addr, _)| *addr == address)
            .map_or(&[], |(_, constants)| constants.as_slice())
    }
}

/// Build a combined summary for an instruction sequence.
pub fn analyze_program(instructions: &[Instruction]) -> ProgramSummary {
    ProgramSummary::build(instructions)
}

/// Build a combined summary, naming functions from symbol addresses.
pub fn analyze_program_with_names(
    instructions: &[Instruction],
    names: &BTreeMap<u64, String>,
) -> ProgramSummary {
    ProgramSummary::build_with_names(instructions, names)
}

/// Build a combined summary with discovery hints for function boundaries.
pub fn analyze_program_with_hints(
    instructions: &[Instruction],
    names: &BTreeMap<u64, String>,
    hints: &FunctionHints,
) -> ProgramSummary {
    ProgramSummary::build_with_hints(instructions, names, hints)
}

#[cfg(test)]
mod tests {
    use super::*;
    use inst_model::{
        Address, ControlFlow, Immediate, InstructionSet, Operand, OperandAccess, OperandEntry,
    };

    #[test]
    fn summary_combines_effects_stack_constants_and_functions() {
        let instructions = vec![
            Instruction::new(Address::Virtual(0x1000), 1, InstructionSet::X86_64, "push", 0)
                .with_flags(inst_model::InstructionFlags::STACK_OPERATION)
                .with_flags(inst_model::InstructionFlags::STACK_PUSH),
            Instruction::new(Address::Virtual(0x1001), 5, InstructionSet::X86_64, "mov", 0)
                .with_operand(OperandEntry::explicit(
                    Operand::Immediate(Immediate::new(7, 32, false)),
                    OperandAccess::READ,
                )),
            Instruction::new(Address::Virtual(0x1006), 1, InstructionSet::X86_64, "ret", 0)
                .with_control_flow(ControlFlow::Return),
        ];
        let summary = analyze_program(&instructions);
        assert_eq!(summary.stack_effects[0].delta, Some(-8));
        assert_eq!(summary.stack_state.depth, Some(0));
        assert_eq!(summary.stack_effects.len(), 3);
        assert_eq!(summary.functions().len(), 1);
        assert_eq!(summary.functions()[0].name, "sub_1000");
        assert_eq!(summary.constants_at(0x1001)[0].value, 7);
        assert_eq!(summary.categories.get(&Category::Stack), Some(&1));
    }
}
