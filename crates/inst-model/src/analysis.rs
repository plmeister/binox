use super::*;

/// Register access derived from explicit and implicit register operands.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RegisterEffects {
    pub reads: Vec<Register>,
    pub writes: Vec<Register>,
    /// Registers read and written (e.g. `add eax, ebx`, `pop rbp`).
    pub read_writes: Vec<Register>,
}

impl RegisterEffects {
    pub fn is_empty(&self) -> bool {
        self.reads.is_empty() && self.writes.is_empty() && self.read_writes.is_empty()
    }
}

/// Memory effects from memory operands and stack-oriented instructions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MemoryEffects {
    pub reads: Vec<Memory>,
    pub writes: Vec<Memory>,
    pub read_writes: Vec<Memory>,
    /// Net stack pointer delta in bytes when determinable.
    pub stack_delta: Option<i32>,
}

/// Inferred control-flow relation for one instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowEffects {
    pub fallthrough: bool,
    pub branch_targets: Vec<Target>,
    pub is_call: bool,
    pub is_return: bool,
    pub is_indirect: bool,
}

/// Aggregated derived facts for an instruction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstructionAnalysis {
    pub registers: RegisterEffects,
    pub memory: MemoryEffects,
    pub flow: Option<FlowEffects>,
}

fn classify_register(
    effects: &mut RegisterEffects,
    operand: &Operand,
    access: OperandAccess,
    implicit: bool,
) {
    let _ = implicit;
    let Operand::Register(reg) = operand else {
        return;
    };
    match (access.reads(), access.writes()) {
        (true, true) => effects.read_writes.push(reg.clone()),
        (true, false) => effects.reads.push(reg.clone()),
        (false, true) => effects.writes.push(reg.clone()),
        _ => {}
    }
}

fn classify_memory(
    effects: &mut MemoryEffects,
    operand: &Operand,
    access: OperandAccess,
) {
    let Operand::Memory(mem) = operand else {
        return;
    };
    match (access.reads(), access.writes()) {
        (true, true) => effects.read_writes.push(mem.clone()),
        (true, false) => effects.reads.push(mem.clone()),
        (false, true) => effects.writes.push(mem.clone()),
        _ => {}
    }
}

/// Explicit memory operands' base/index registers are also read even when
/// the operand itself is address-only or a write (address computation
/// reads the base/index).
fn address_registers(effects: &mut RegisterEffects, operand: &Operand) {
    let Operand::Memory(mem) = operand else {
        return;
    };
    for reg in [mem.base.clone(), mem.index.clone()].into_iter().flatten() {
        if !effects.reads.contains(&reg)
            && !effects.read_writes.contains(&reg)
            && !effects.writes.contains(&reg)
        {
            effects.reads.push(reg);
        }
    }
}

/// Derive register/memory/flow effects solely from common-model facts.
/// This never inspects mnemonic strings.
pub fn analyze(instruction: &Instruction) -> InstructionAnalysis {
    let mut out = InstructionAnalysis::default();
    for entry in &instruction.operands {
        classify_register(&mut out.registers, &entry.operand, entry.access, entry.implicit);
        classify_memory(&mut out.memory, &entry.operand, entry.access);
        address_registers(&mut out.registers, &entry.operand);
    }

    // Stack delta heuristics driven by explicit stack-pointer operands and
    // stack flags, not mnemonics.
    let sp = instruction
        .operands
        .iter()
        .find(|e| {
            matches!(
                e.operand,
                Operand::Register(Register {
                    class: RegisterClass::StackPointer,
                    ..
                })
            )
        });
    if instruction.flags.contains(InstructionFlags::STACK_OPERATION) {
        if let Some(entry) = sp {
            if let Operand::Register(_) = entry.operand {
                if let Some(imm) = instruction.operands.iter().find_map(|e| {
                    if let Operand::Immediate(imm) = &e.operand {
                        Some(imm.value)
                    } else {
                        None
                    }
                }) {
                    out.memory.stack_delta = i32::try_from(imm).ok();
                }
            }
        }
    }

    // Flow effects from control-flow classification.
    let flow = match &instruction.control_flow {
        ControlFlow::Sequential => FlowEffects {
            fallthrough: true,
            branch_targets: Vec::new(),
            is_call: false,
            is_return: false,
            is_indirect: false,
        },
        ControlFlow::Branch { target, condition } => FlowEffects {
            fallthrough: *condition == Condition::Conditional
                || matches!(target, Target::Indirect | Target::Unknown),
            branch_targets: vec![*target],
            is_call: false,
            is_return: false,
            is_indirect: matches!(target, Target::Indirect | Target::Unknown),
        },
        ControlFlow::Call { target } => FlowEffects {
            fallthrough: true,
            branch_targets: vec![*target],
            is_call: true,
            is_return: false,
            is_indirect: matches!(target, Target::Indirect | Target::Unknown),
        },
        ControlFlow::Return => FlowEffects {
            fallthrough: false,
            branch_targets: Vec::new(),
            is_call: false,
            is_return: true,
            is_indirect: false,
        },
        ControlFlow::IndirectBranch { target } => FlowEffects {
            fallthrough: false,
            branch_targets: vec![*target],
            is_call: false,
            is_return: false,
            is_indirect: true,
        },
        ControlFlow::Trap | ControlFlow::Syscall => FlowEffects {
            fallthrough: false,
            branch_targets: Vec::new(),
            is_call: false,
            is_return: false,
            is_indirect: false,
        },
    };
    out.flow = Some(flow);
    out
}

/// Derive register read/write sets for a sequence without mutating
/// decoded facts.
pub fn register_effects(instruction: &Instruction) -> RegisterEffects {
    analyze(instruction).registers
}

pub fn memory_effects(instruction: &Instruction) -> MemoryEffects {
    analyze(instruction).memory
}

pub fn flow_effects(instruction: &Instruction) -> Option<FlowEffects> {
    analyze(instruction).flow
}
