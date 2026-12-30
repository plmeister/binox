//! Pointer and memory-operand resolution from abstract register state.

use inst_model::{IndexExtend, Instruction, Memory, Operand, Register, RegisterClass};
use crate::effects::RegisterKey;

use super::{
    Confidence, FunctionInfo, MemoryRegion, PointerTarget, PointerValue, ResolvedMemory, State,
    ValueState, address_value, immediate_i64, register_key,
};

pub(super) fn source_value(
    instruction: &Instruction,
    destination_index: usize,
    pre: &State,
) -> ValueState {
    for (index, entry) in instruction.operands.iter().enumerate() {
        if entry.implicit || index == destination_index || !entry.access.reads() {
            continue;
        }
        match &entry.operand {
            Operand::Immediate(immediate) => {
                let Some(value) = immediate_i64(immediate) else {
                    return ValueState::default();
                };
                let pointer = (value >= 0).then_some(PointerValue {
                    target: PointerTarget::Global {
                        address: value as u64,
                    },
                    confidence: Confidence::Heuristic,
                });
                return ValueState {
                    pointer,
                    constant: Some(value),
                };
            }
            Operand::Register(register) => {
                return pre
                    .registers
                    .get(&register_key(register))
                    .cloned()
                    .unwrap_or_default();
            }
            Operand::Memory(_) | Operand::Custom(_) => return ValueState::default(),
            Operand::BranchTarget(target) => {
                if let Some(address) = instruction.resolved_target(*target) {
                    return ValueState {
                        pointer: Some(PointerValue {
                            target: PointerTarget::Global {
                                address: address_value(address),
                            },
                            confidence: Confidence::Proven,
                        }),
                        constant: None,
                    };
                }
                return ValueState::default();
            }
            _ => {}
        }
    }
    ValueState::default()
}

pub(super) fn constant_for_register(pre: &State, register: &Register) -> Option<i64> {
    pre.registers
        .get(&register_key(register))
        .and_then(|value| value.constant)
}

fn pointer_for_register(pre: &State, register: &Register) -> Option<PointerValue> {
    pre.registers
        .get(&register_key(register))
        .and_then(|value| value.pointer)
}

fn index_offset(pre: &State, memory: &Memory) -> Result<Option<i64>, ()> {
    let Some(index) = memory.index.as_ref() else {
        return Ok(None);
    };
    let Some(constant) = constant_for_register(pre, index) else {
        return Err(());
    };
    let mut value = i128::from(constant);
    if let Some(extend) = memory.index_extend {
        match extend {
            IndexExtend::Lsl(amount) if amount < 64 => value <<= amount,
            IndexExtend::Lsr(amount) if amount < 64 && constant >= 0 => {
                value >>= amount;
            }
            IndexExtend::Asr(amount) if amount < 64 => value >>= amount,
            IndexExtend::Lsl(_) | IndexExtend::Lsr(_) | IndexExtend::Asr(_) => return Err(()),
            IndexExtend::None
            | IndexExtend::ZeroExtend(_)
            | IndexExtend::SignExtend(_)
            | IndexExtend::Ror(_)
            | IndexExtend::Custom(_) => {}
        }
    }
    let scale = i128::from(memory.scale.max(1));
    let scaled = value.checked_mul(scale).ok_or(())?;
    i64::try_from(scaled).map(Some).map_err(|_| ())
}

pub(super) fn resolve_memory(
    instruction: &Instruction,
    memory: &Memory,
    pre: &State,
    _info: &FunctionInfo,
) -> ResolvedMemory {
    let next = address_value(instruction.address).saturating_add(instruction.size as u64);
    let displacement = memory.displacement;

    // Absolute or PC-relative addressing resolves without any register state.
    if memory.mode == inst_model::AddressingMode::Absolute
        && memory.base.is_none()
        && memory.index.is_none()
    {
        let address = if displacement >= 0 {
            displacement as u64
        } else {
            displacement as u64
        };
        let value = PointerValue {
            target: PointerTarget::Global { address },
            confidence: Confidence::Proven,
        };
        return ResolvedMemory {
            region: MemoryRegion::Global { address },
            confidence: Confidence::Proven,
            target: Some(value),
            base_pointer: None,
            base_register: None,
            indexed: false,
            delta: None,
        };
    }
    if memory.mode == inst_model::AddressingMode::PcRelative
        || memory
            .base
            .as_ref()
            .is_some_and(|register| register.class == RegisterClass::InstructionPointer)
    {
        let address = next.wrapping_add(displacement as u64);
        let value = PointerValue {
            target: PointerTarget::Global { address },
            confidence: Confidence::Proven,
        };
        return ResolvedMemory {
            region: MemoryRegion::Global { address },
            confidence: Confidence::Proven,
            target: Some(value),
            base_pointer: None,
            base_register: memory.base.clone(),
            indexed: memory.index.is_some(),
            delta: None,
        };
    }

    let base_register = memory.base.clone();
    let mut base_pointer = None;
    let mut confidence = Confidence::Unresolved;
    if let Some(base) = base_register.as_ref() {
        if base.class == RegisterClass::StackPointer {
            let key = register_key(base);
            if let Some(value) = pre
                .registers
                .get(&key)
                .and_then(|state| state.pointer)
                .filter(|value| matches!(value.target, PointerTarget::Stack { .. }))
            {
                base_pointer = Some(value);
                confidence = value.confidence;
            } else if let Some(depth) = pre.stack_depth {
                base_pointer = Some(PointerValue {
                    target: PointerTarget::Stack { offset: depth },
                    confidence: Confidence::Proven,
                });
                confidence = Confidence::Proven;
            }
        } else if let Some(value) = pointer_for_register(pre, base) {
            base_pointer = Some(value);
            confidence = value.confidence;
        } else if base.class == RegisterClass::FramePointer
            && let Some(depth) = pre.stack_depth
        {
            // An untracked frame pointer is only a heuristic stack anchor; it
            // has not been proven to equal the current SP.
            base_pointer = Some(PointerValue {
                target: PointerTarget::Stack { offset: depth },
                confidence: Confidence::Heuristic,
            });
            confidence = Confidence::Heuristic;
        }
    }

    let index_result = index_offset(pre, memory);
    let indexed = memory.index.is_some();

    if let Some(base_value) = base_pointer {
        match index_result {
            Ok(index_delta) => {
                let delta = displacement.saturating_add(index_delta.unwrap_or(0));
                let target = base_value.target.adjusted(delta);
                let result = PointerValue {
                    target,
                    confidence: base_value.confidence,
                };
                let region = match target {
                    PointerTarget::Stack { offset } => MemoryRegion::Stack { offset },
                    PointerTarget::Global { address } => MemoryRegion::Global { address },
                };
                return ResolvedMemory {
                    region,
                    confidence: base_value.confidence,
                    target: Some(result),
                    base_pointer: Some(base_value),
                    base_register,
                    indexed,
                    delta: Some(delta),
                };
            }
            Err(()) => {
                return ResolvedMemory {
                    region: MemoryRegion::Indexed {
                        base: base_value.target,
                        offset: displacement,
                    },
                    confidence: base_value.confidence,
                    target: None,
                    base_pointer: Some(base_value),
                    base_register,
                    indexed,
                    delta: None,
                };
            }
        }
    }

    // No base pointer was tracked, but a constant absolute address may still
    // be formed from a displacement with an unresolved index.
    if base_register.is_none() && !indexed {
        let value = PointerValue {
            target: PointerTarget::Global {
                address: displacement as u64,
            },
            confidence: Confidence::Heuristic,
        };
        return ResolvedMemory {
            region: MemoryRegion::Global {
                address: displacement as u64,
            },
            confidence: Confidence::Heuristic,
            target: Some(value),
            base_pointer: None,
            base_register: None,
            indexed: false,
            delta: None,
        };
    }

    ResolvedMemory {
        region: MemoryRegion::Unknown,
        confidence,
        target: None,
        base_pointer: None,
        base_register,
        indexed,
        delta: None,
    }
}

pub(super) fn offset_and_base_for_arithmetic(
    instruction: &Instruction,
    destination_index: usize,
    destination_key: RegisterKey,
    pre: &State,
) -> (Option<(PointerValue, usize)>, Option<i64>) {
    let mut base: Option<(PointerValue, usize)> = None;
    let destination_entry = instruction.operands.get(destination_index);
    if destination_entry.is_some_and(|entry| entry.access.reads()) {
        if let Some(pointer) = pre
            .registers
            .get(&destination_key)
            .and_then(|value| value.pointer)
        {
            base = Some((pointer, destination_index));
        }
    }
    if base.is_none() {
        for (index, entry) in instruction.operands.iter().enumerate() {
            if entry.implicit || index == destination_index || !entry.access.reads() {
                continue;
            }
            if let Operand::Register(register) = &entry.operand
                && let Some(pointer) = pointer_for_register(pre, register)
            {
                base = Some((pointer, index));
                break;
            }
        }
    }
    let Some((_, base_index)) = base else {
        return (None, None);
    };

    let mut offset = 0i64;
    let mut saw_offset_operand = false;
    let mut unknown = false;
    for (index, entry) in instruction.operands.iter().enumerate() {
        if entry.implicit || index == base_index || !entry.access.reads() {
            continue;
        }
        if index == destination_index && base_index == destination_index {
            continue;
        }
        match &entry.operand {
            Operand::Immediate(immediate) => {
                saw_offset_operand = true;
                match immediate_i64(immediate) {
                    Some(value) => offset = offset.saturating_add(value),
                    None => unknown = true,
                }
            }
            Operand::Register(register) => {
                saw_offset_operand = true;
                if register_key(register) == destination_key && index == destination_index {
                    continue;
                }
                match constant_for_register(pre, register) {
                    Some(value) => offset = offset.saturating_add(value),
                    None => unknown = true,
                }
            }
            Operand::Memory(_) => {
                saw_offset_operand = true;
                unknown = true;
            }
            Operand::Custom(_)
            | Operand::BranchTarget(_)
            | Operand::StackValue(_)
            | Operand::LocalVariable(_)
            | Operand::MetadataRef(_) => {}
        }
    }
    if !saw_offset_operand {
        // Single-operand increment/decrement forms have an implicit delta 1.
        let read_operands = instruction
            .operands
            .iter()
            .filter(|entry| !entry.implicit && entry.access.reads())
            .count();
        if read_operands <= 1 {
            offset = 1;
        } else {
            unknown = true;
        }
    }
    (base, (!unknown).then_some(offset))
}

pub(super) fn arithmetic_confidence(input: PointerValue, offset: Option<i64>, result: Option<PointerValue>) -> Confidence {
    match result {
        Some(value) if offset.is_some() && input.confidence.is_proven() && value.confidence.is_proven() => {
            Confidence::Proven
        }
        Some(value) => value.confidence,
        None if offset.is_none() => Confidence::Unresolved,
        None => input.confidence,
    }
}
