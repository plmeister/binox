//! Stack effects and cumulative stack-depth state.
//!
//! Magnitudes come from operands and the stack-pointer register width; direction
//! comes from architecture-independent model flags, control-flow facts or ARM
//! pre/post-index addressing modes. Mnemonic text is never inspected.

use inst_model::{
    AddressingMode, ControlFlow, Instruction, InstructionFlags, InstructionSet, Operand,
    OperandAccess, RegisterClass,
};

/// Direction of stack-pointer movement.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StackDirection {
    /// Stack frame grows: SP decreases.
    Grow,
    /// Stack frame shrinks: SP increases.
    Shrink,
    #[default]
    Neutral,
    /// Instruction affects SP but the magnitude/direction is not derivable.
    Unknown,
}

impl StackDirection {
    pub fn from_delta(delta: i32) -> Self {
        match delta {
            ..0 => Self::Grow,
            1.. => Self::Shrink,
            0 => Self::Neutral,
        }
    }
}

/// A memory access relative to the stack pointer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StackAccess {
    pub offset: i64,
    pub access: OperandAccess,
}

/// Derived stack-pointer effect of one instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StackEffect {
    /// Signed SP change in bytes. `Some(0)` means no stack-pointer change;
    /// `None` means SP changes by an unknown amount or in an unknown way.
    pub delta: Option<i32>,
    pub direction: StackDirection,
    /// Memory operands based on the stack pointer.
    pub accesses: Vec<StackAccess>,
}

impl Default for StackEffect {
    fn default() -> Self {
        Self {
            delta: Some(0),
            direction: StackDirection::Neutral,
            accesses: Vec::new(),
        }
    }
}

fn stack_pointer_bytes(instruction: &Instruction) -> Option<u32> {
    if let Some(width) = instruction.operands.iter().find_map(|entry| match &entry.operand {
        Operand::Register(register) if register.class == RegisterClass::StackPointer => {
            (register.width > 0).then_some(register.width as u32)
        }
        _ => None,
    }) {
        return Some(width.div_ceil(8));
    }
    match instruction.iset {
        InstructionSet::X86_64
        | InstructionSet::AArch64
        | InstructionSet::RiscV64
        | InstructionSet::Clr
        | InstructionSet::Jvm
        | InstructionSet::Wasm => Some(8),
        InstructionSet::X86
        | InstructionSet::Arm
        | InstructionSet::Thumb
        | InstructionSet::RiscV32
        | InstructionSet::Dex
        | InstructionSet::Custom(_) => Some(4),
    }
}

fn immediate_value(instruction: &Instruction) -> Option<i128> {
    instruction
        .operands
        .iter()
        .find(|entry| !entry.implicit)
        .and_then(|entry| match &entry.operand {
            Operand::Immediate(imm) if imm.bytes.is_none() => Some(imm.value),
            _ => None,
        })
        .or_else(|| {
            instruction.operands.iter().find_map(|entry| match &entry.operand {
                Operand::Immediate(imm) if imm.bytes.is_none() => Some(imm.value),
                _ => None,
            })
        })
}

fn writes_stack_pointer(instruction: &Instruction) -> bool {
    instruction.operands.iter().any(|entry| {
        entry.access.writes()
            && matches!(
                &entry.operand,
                Operand::Register(register) if register.class == RegisterClass::StackPointer
            )
    })
}

fn stack_based_memory(operand: &Operand) -> Option<&inst_model::Memory> {
    let Operand::Memory(mem) = operand else {
        return None;
    };
    let uses_sp = mem
        .base
        .as_ref()
        .is_some_and(|register| register.class == RegisterClass::StackPointer)
        || mem.mode == AddressingMode::StackRelative;
    uses_sp.then_some(mem)
}

/// Derive the stack-pointer delta, direction and SP-based memory accesses for
/// one instruction.
pub fn stack_effect(instruction: &Instruction) -> StackEffect {
    let mut accesses = Vec::new();
    for entry in &instruction.operands {
        if let Some(mem) = stack_based_memory(&entry.operand) {
            accesses.push(StackAccess {
                offset: mem.displacement,
                access: entry.access,
            });
        }
    }

    let pointer_bytes = stack_pointer_bytes(instruction);
    let delta = derive_delta(instruction, pointer_bytes);
    let direction = match delta {
        Some(delta) => StackDirection::from_delta(delta),
        None => StackDirection::Unknown,
    };
    StackEffect {
        delta,
        direction,
        accesses,
    }
}

fn derive_delta(instruction: &Instruction, pointer_bytes: Option<u32>) -> Option<i32> {
    match &instruction.control_flow {
        ControlFlow::Call { .. } => {
            if matches!(instruction.iset, InstructionSet::X86 | InstructionSet::X86_64) {
                return pointer_bytes.map(|bytes| -(bytes as i32));
            }
            // Link-register architectures do not use the stack for the return address.
            return Some(0);
        }
        ControlFlow::Return => {
            if matches!(instruction.iset, InstructionSet::X86 | InstructionSet::X86_64) {
                let bytes = pointer_bytes? as i32;
                let pop_args = immediate_value(instruction)
                    .and_then(|value| i32::try_from(value).ok())
                    .unwrap_or(0);
                return Some(bytes.saturating_add(pop_args));
            }
            return Some(0);
        }
        _ => {}
    }

    let flags = instruction.flags;
    if flags.contains(InstructionFlags::STACK_PUSH) {
        return pointer_bytes.map(|bytes| -(bytes as i32));
    }
    if flags.contains(InstructionFlags::STACK_POP) {
        return pointer_bytes.map(|bytes| bytes as i32);
    }
    if flags.contains(InstructionFlags::STACK_POINTER_DECREMENT) {
        let amount = i32::try_from(immediate_value(instruction)?).ok()?;
        return Some(amount.saturating_neg());
    }
    if flags.contains(InstructionFlags::STACK_POINTER_INCREMENT) {
        let amount = i32::try_from(immediate_value(instruction)?).ok()?;
        return Some(amount);
    }

    // ARM-style pre/post-indexed stack writeback.
    for entry in &instruction.operands {
        if let Some(mem) = stack_based_memory(&entry.operand)
            && matches!(
                mem.mode,
                AddressingMode::PreIndexed | AddressingMode::PostIndexed
            )
        {
            return i32::try_from(mem.displacement).ok();
        }
    }

    let modifies_sp = flags.contains(InstructionFlags::STACK_OPERATION)
        || writes_stack_pointer(instruction);
    if modifies_sp { None } else { Some(0) }
}

/// Running stack-depth state across a sequence of instructions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StackState {
    /// Cumulative SP delta in bytes relative to sequence entry. `None` once an
    /// unknown stack effect made the depth indeterminate.
    pub depth: Option<i32>,
    /// Number of instructions with an unknown stack effect.
    pub unresolved: usize,
}

impl Default for StackState {
    fn default() -> Self {
        Self {
            depth: Some(0),
            unresolved: 0,
        }
    }
}

impl StackState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn apply_effect(&mut self, effect: &StackEffect) {
        match effect.delta {
            Some(delta) => {
                if let Some(depth) = self.depth {
                    self.depth = Some(depth.saturating_add(delta));
                }
            }
            None => {
                self.unresolved += 1;
                self.depth = None;
            }
        }
    }

    pub fn apply_instruction(&mut self, instruction: &Instruction) -> StackEffect {
        let effect = stack_effect(instruction);
        self.apply_effect(&effect);
        effect
    }

    pub fn track(&mut self, instructions: &[Instruction]) -> Vec<StackEffect> {
        instructions
            .iter()
            .map(|instruction| self.apply_instruction(instruction))
            .collect()
    }
}

/// Track stack effects and cumulative depth over a sequence.
pub fn track_stack(instructions: &[Instruction]) -> (Vec<StackEffect>, StackState) {
    let mut state = StackState::new();
    let effects = state.track(instructions);
    (effects, state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use inst_model::{
        Address, Condition, Immediate, Memory, OperandEntry, Register, RegisterClass, Target,
    };

    fn reg(class: RegisterClass, index: u16, width: u16, iset: InstructionSet) -> Register {
        Register::new(iset, class, index, width)
    }

    fn base(iset: InstructionSet, mnemonic: &str) -> Instruction {
        Instruction::new(Address::Virtual(0x1000), 3, iset, mnemonic, 0)
    }

    #[test]
    fn x86_push_adjust_and_pop_track_depth() {
        let rsp = reg(RegisterClass::StackPointer, 4, 64, InstructionSet::X86_64);
        let rbp = reg(RegisterClass::GeneralPurpose, 5, 64, InstructionSet::X86_64);

        let push = base(InstructionSet::X86_64, "push")
            .with_flags(InstructionFlags::STACK_PUSH)
            .with_operand(OperandEntry::explicit(
                Operand::Register(rbp.clone()),
                OperandAccess::READ,
            ))
            .with_operand(OperandEntry::implicit(
                Operand::Register(rsp.clone()),
                OperandAccess::READ_WRITE,
            ));

        let sub = base(InstructionSet::X86_64, "sub")
            .with_flags(InstructionFlags::STACK_POINTER_DECREMENT)
            .with_operand(OperandEntry::explicit(
                Operand::Register(rsp.clone()),
                OperandAccess::READ_WRITE,
            ))
            .with_operand(OperandEntry::explicit(
                Operand::Immediate(Immediate::new(0x20, 32, false)),
                OperandAccess::READ,
            ));

        let add = base(InstructionSet::X86_64, "add")
            .with_flags(InstructionFlags::STACK_POINTER_INCREMENT)
            .with_operand(OperandEntry::explicit(
                Operand::Register(rsp.clone()),
                OperandAccess::READ_WRITE,
            ))
            .with_operand(OperandEntry::explicit(
                Operand::Immediate(Immediate::new(0x20, 32, false)),
                OperandAccess::READ,
            ));

        let pop = base(InstructionSet::X86_64, "pop")
            .with_flags(InstructionFlags::STACK_POP)
            .with_operand(OperandEntry::explicit(
                Operand::Register(rbp),
                OperandAccess::WRITE,
            ));

        let ret = base(InstructionSet::X86_64, "ret").with_control_flow(ControlFlow::Return);

        let (effects, state) = track_stack(&[push, sub, add, pop, ret]);
        let deltas: Vec<Option<i32>> = effects.iter().map(|effect| effect.delta).collect();
        assert_eq!(deltas, [Some(-8), Some(-32), Some(32), Some(8), Some(8)]);
        assert_eq!(state.depth, Some(8));
        assert_eq!(state.unresolved, 0);
    }

    #[test]
    fn arm64_sub_and_post_index_track_depth() {
        let sp = reg(RegisterClass::StackPointer, 31, 64, InstructionSet::AArch64);

        let sub = base(InstructionSet::AArch64, "sub")
            .with_flags(InstructionFlags::STACK_POINTER_DECREMENT)
            .with_operand(OperandEntry::explicit(
                Operand::Register(sp.clone()),
                OperandAccess::READ_WRITE,
            ))
            .with_operand(OperandEntry::explicit(
                Operand::Immediate(Immediate::new(0x10, 64, false)),
                OperandAccess::READ,
            ));

        let ldp = base(InstructionSet::AArch64, "ldp").with_operand(OperandEntry::explicit(
            Operand::Memory(
                Memory::new(AddressingMode::PostIndexed)
                    .base(sp)
                    .displacement(0x10),
            ),
            OperandAccess::READ,
        ));

        let call = base(InstructionSet::AArch64, "bl").with_control_flow(ControlFlow::Call {
            target: Target::Direct(Address::Virtual(0x2000)),
        });
        let ret = base(InstructionSet::AArch64, "ret").with_control_flow(ControlFlow::Return);

        let (effects, state) = track_stack(&[sub, ldp, call, ret]);
        let deltas: Vec<Option<i32>> = effects.iter().map(|effect| effect.delta).collect();
        assert_eq!(deltas, [Some(-16), Some(16), Some(0), Some(0)]);
        assert_eq!(state.depth, Some(0));
        assert_eq!(effects[1].accesses.len(), 1);
        assert_eq!(effects[1].accesses[0].offset, 0x10);
    }

    #[test]
    fn unknown_stack_adjust_marks_depth_indeterminate() {
        let rsp = reg(RegisterClass::StackPointer, 4, 64, InstructionSet::X86_64);
        let rax = reg(RegisterClass::GeneralPurpose, 0, 64, InstructionSet::X86_64);
        let sub = base(InstructionSet::X86_64, "sub")
            .with_flags(InstructionFlags::STACK_POINTER_DECREMENT)
            .with_operand(OperandEntry::explicit(
                Operand::Register(rsp),
                OperandAccess::READ_WRITE,
            ))
            .with_operand(OperandEntry::explicit(
                Operand::Register(rax),
                OperandAccess::READ,
            ));

        let (effects, state) = track_stack(&[sub]);
        assert_eq!(effects[0].delta, None);
        assert_eq!(effects[0].direction, StackDirection::Unknown);
        assert_eq!(state.depth, None);
        assert_eq!(state.unresolved, 1);
    }

    #[test]
    fn conditional_branch_without_stack_work_is_neutral() {
        let branch = base(InstructionSet::X86_64, "je").with_control_flow(ControlFlow::Branch {
            target: Target::Direct(Address::Virtual(0x1010)),
            condition: Condition::Conditional,
        });
        assert_eq!(stack_effect(&branch).delta, Some(0));
    }
}
