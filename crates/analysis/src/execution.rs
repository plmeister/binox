//! Execution-state helpers for mode-switching instruction sets.
//!
//! The decoder records the ARM/Thumb state, IT-block state and control-flow
//! state transition on every instruction using common-model facts. This module
//! exposes small analysis helpers over those facts without inspecting
//! architecture-specific mnemonics.

use inst_model::{
    AnalysisLocation, ExecutionState, ExecutionStateTransition, Instruction, ItState,
};

/// Analysis location (address, execution state and IT state) for an instruction.
pub fn location(instruction: &Instruction) -> AnalysisLocation {
    instruction.location()
}

/// Analysis locations for a sequence, in input order.
pub fn locations(instructions: &[Instruction]) -> Vec<AnalysisLocation> {
    instructions.iter().map(location).collect()
}

/// Execution state at a specific instruction address, if present.
pub fn state_at(instructions: &[Instruction], address: u64) -> Option<ExecutionState> {
    instructions
        .iter()
        .find(|instruction| address_value(instruction) == address)
        .map(|instruction| instruction.execution_state)
}

/// IT state applying to a specific instruction address, if present.
pub fn it_state_at(instructions: &[Instruction], address: u64) -> Option<ItState> {
    instructions
        .iter()
        .find(|instruction| address_value(instruction) == address)
        .and_then(|instruction| instruction.it_state)
}

/// Resolve a control-flow target and its execution state from an instruction.
///
/// Interworking branches strip bit 0 from the target address and use that bit
/// to choose ARM (0) or Thumb (1). Direct state-switching calls use the
/// state recorded by the decoder.
pub fn resolve_target_state(
    instruction: &Instruction,
    current: ExecutionState,
    target: u64,
) -> (u64, ExecutionState) {
    let transition = instruction.state_transition;
    let address = transition.normalize_target(target);
    let state = transition.target_state(current, Some(target));
    (address, state)
}

/// State of the next sequential instruction after `instruction`.
pub fn next_sequential_state(
    instruction: &Instruction,
    current: ExecutionState,
) -> (ExecutionState, Option<ItState>) {
    let state = if instruction.execution_state == ExecutionState::Unknown {
        current
    } else {
        instruction.execution_state
    };
    (state, instruction.it_state_after())
}

/// Whether a state transition crosses ARM/Thumb modes.
pub fn changes_state(transition: ExecutionStateTransition, current: ExecutionState, target: u64) -> bool {
    let next = transition.target_state(current, Some(target));
    next != ExecutionState::Unknown && current != ExecutionState::Unknown && next != current
}

fn address_value(instruction: &Instruction) -> u64 {
    match instruction.address {
        inst_model::Address::Virtual(value) | inst_model::Address::FileOffset(value) => value,
        inst_model::Address::MethodOffset(value) => value as u64,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use inst_model::ArmCondition;
    use inst_model::{Address, InstructionSet};

    fn arm_insn(address: u64, state: ExecutionState) -> Instruction {
        Instruction::new(Address::Virtual(address), 4, InstructionSet::Arm, "op", 0)
            .with_execution_state(state)
    }

    #[test]
    fn it_state_advances_and_ends() {
        // ite eq: mask 0b1100; next instruction condition eq mask 0b1100;
        // following condition ne mask 0b1000; then outside.
        let mut state = ItState::from_bits(0b0000_1100).unwrap();
        assert_eq!(state.condition, ArmCondition::Eq);
        assert!(!state.is_last());
        state = state.advance().unwrap();
        assert_eq!(state.condition, ArmCondition::Ne);
        assert!(state.is_last());
        assert_eq!(state.advance(), None);
    }

    #[test]
    fn interworking_transition_uses_target_bit_zero() {
        let thumb = arm_insn(0x1000, ExecutionState::Arm)
            .with_state_transition(ExecutionStateTransition::Interworking);
        assert_eq!(
            resolve_target_state(&thumb, ExecutionState::Arm, 0x2001),
            (0x2000, ExecutionState::Thumb)
        );
        assert_eq!(
            resolve_target_state(&thumb, ExecutionState::Thumb, 0x3000),
            (0x3000, ExecutionState::Arm)
        );
        assert!(changes_state(
            ExecutionStateTransition::Interworking,
            ExecutionState::Arm,
            0x2001
        ));
    }

    #[test]
    fn switch_transition_ignores_target_bit_zero() {
        let blx = arm_insn(0x1000, ExecutionState::Arm)
            .with_state_transition(ExecutionStateTransition::SwitchTo(ExecutionState::Thumb));
        assert_eq!(
            resolve_target_state(&blx, ExecutionState::Arm, 0x2000),
            (0x2000, ExecutionState::Thumb)
        );
    }
}
