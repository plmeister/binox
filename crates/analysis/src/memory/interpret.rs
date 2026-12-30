//! Per-function CFG interpretation and memory/pointer fact emission.

use std::collections::{BTreeMap, VecDeque};

use inst_model::{
    DataOperation, Instruction, Operand, Register, RegisterClass,
};

use crate::cfg::Cfg;
use crate::effects::RegisterKey;
use crate::stack::stack_effect;

use super::{
    Confidence, Emission, FunctionInfo, MemoryReference, PointerArithmetic, PointerFact,
    PointerTarget, PointerValue, State, StructureAccum, ValueState, address_value, register_key,
    register_name,
};
use super::resolve::{
    arithmetic_confidence, constant_for_register, offset_and_base_for_arithmetic, resolve_memory,
    source_value,
};

fn instruction_indices_for_function(cfg: &Cfg, function: &crate::cfg::FunctionCfg) -> Vec<usize> {
    let mut indices = Vec::new();
    for block_id in &function.blocks {
        if let Some(block) = cfg.blocks.get(*block_id) {
            indices.extend(block.instructions.clone());
        }
    }
    indices.sort_unstable();
    indices
}

fn find_stack_pointer(instructions: &[Instruction], indices: &[usize]) -> Option<RegisterKey> {
    for index in indices {
        let Some(instruction) = instructions.get(*index) else {
            continue;
        };
        for entry in &instruction.operands {
            if let Operand::Register(register) = &entry.operand
                && register.class == RegisterClass::StackPointer
            {
                return Some(register_key(register));
            }
        }
    }
    None
}

pub(super) fn analyze_function(
    instructions: &[Instruction],
    cfg: &Cfg,
    function: &crate::cfg::FunctionCfg,
    emission: &mut Emission,
) {
    let indices = instruction_indices_for_function(cfg, function);
    if indices.is_empty() {
        return;
    }
    let info = FunctionInfo {
        id: function.function_id,
        name: function.name.clone(),
        sp_key: find_stack_pointer(instructions, &indices),
    };
    let mut adjacency: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    let block_set: std::collections::BTreeSet<usize> = function.blocks.iter().copied().collect();
    for edge in &function.edges {
        adjacency.entry(edge.from).or_default().push(edge.to);
    }
    let mut has_predecessor = std::collections::BTreeSet::new();
    for edge in &function.edges {
        has_predecessor.insert(edge.to);
    }
    let initial = State::initial(info.sp_key);
    let mut states: BTreeMap<usize, State> = BTreeMap::new();
    let mut work: VecDeque<usize> = VecDeque::new();
    for block in &function.blocks {
        if !has_predecessor.contains(block) {
            states.insert(*block, initial.clone());
            work.push_back(*block);
        }
    }
    if work.is_empty()
        && let Some(first) = function.blocks.first()
    {
        states.insert(*first, initial.clone());
        work.push_back(*first);
    }
    while let Some(block_id) = work.pop_front() {
        let Some(entry_state) = states.get(&block_id).cloned() else {
            continue;
        };
        let Some(block) = cfg.blocks.get(block_id) else {
            continue;
        };
        let mut state = entry_state;
        for index in block.instructions.clone() {
            if let Some(instruction) = instructions.get(index) {
                let mut discard = Emission::default();
                execute_instruction(instruction, index, &mut state, &info, false, &mut discard);
            }
        }
        let mut successors = adjacency.get(&block_id).cloned().unwrap_or_default();
        if successors.is_empty() {
            successors = block
                .successors
                .iter()
                .copied()
                .filter(|successor| block_set.contains(successor))
                .collect();
        }
        for successor in successors {
            if !block_set.contains(&successor) {
                continue;
            }
            let next_state = match states.get(&successor) {
                Some(existing) => existing.join(&state),
                None => state.clone(),
            };
            if states.get(&successor) != Some(&next_state) {
                states.insert(successor, next_state);
                work.push_back(successor);
            }
        }
    }

    // Emit deterministic facts from the converged block-entry states.
    for block_id in &function.blocks {
        let Some(block) = cfg.blocks.get(*block_id) else {
            continue;
        };
        let mut state = states.get(block_id).cloned().unwrap_or_else(|| initial.clone());
        for index in block.instructions.clone() {
            if let Some(instruction) = instructions.get(index) {
                execute_instruction(instruction, index, &mut state, &info, true, emission);
            }
        }
    }
}

fn set_stack_pointer(
    state: &mut State,
    info: &FunctionInfo,
    target: Option<PointerValue>,
) {
    state.stack_depth = match target.map(|value| value.target) {
        Some(PointerTarget::Stack { offset }) => Some(offset),
        _ => None,
    };
    if let Some(key) = info.sp_key {
        match target {
            Some(value) if matches!(value.target, PointerTarget::Stack { .. }) => {
                state.registers.insert(
                    key,
                    ValueState {
                        pointer: Some(value),
                        constant: None,
                    },
                );
            }
            _ => {
                state.registers.remove(&key);
            }
        }
    }
}

fn written_register_keys(instruction: &Instruction) -> Vec<(usize, Register, RegisterKey)> {
    let mut out = Vec::new();
    for (index, entry) in instruction.operands.iter().enumerate() {
        if entry.access.writes()
            && let Operand::Register(register) = &entry.operand
        {
            out.push((index, register.clone(), register_key(register)));
        }
    }
    out
}

fn find_destination(instruction: &Instruction) -> Option<(usize, Register)> {
    instruction
        .operands
        .iter()
        .enumerate()
        .find_map(|(index, entry)| {
            if !entry.implicit
                && entry.access.writes()
                && let Operand::Register(register) = &entry.operand
            {
                return Some((index, register.clone()));
            }
            None
        })
}

fn execute_instruction(
    instruction: &Instruction,
    index: usize,
    state: &mut State,
    info: &FunctionInfo,
    emit: bool,
    emission: &mut Emission,
) {
    let pre = state.clone();

    // Classify actual memory accesses before mutating register state.
    if emit {
        for entry in &instruction.operands {
            let Operand::Memory(memory) = &entry.operand else {
                continue;
            };
            if !entry.access.reads() && !entry.access.writes() {
                continue;
            }
            let resolved = resolve_memory(instruction, memory, &pre, info);
            let address = address_value(instruction.address);
            emission.references.push(MemoryReference {
                instruction: index,
                address,
                function_id: info.id,
                function_name: info.name.clone(),
                access: entry.access,
                region: resolved.region,
                confidence: resolved.confidence,
                base_pointer: resolved.base_pointer,
                displacement: memory.displacement,
                indexed: resolved.indexed,
            });
            if let (Some(base_pointer), Some(base_register)) =
                (resolved.base_pointer, resolved.base_register.as_ref())
                && !matches!(
                    base_register.class,
                    RegisterClass::StackPointer
                        | RegisterClass::FramePointer
                        | RegisterClass::InstructionPointer
                )
            {
                let field_offset = resolved.delta.unwrap_or(memory.displacement);
                let key = (info.id, base_pointer.target);
                let accum = emission
                    .structures
                    .entry(key)
                    .or_insert_with(|| StructureAccum {
                        function_id: info.id,
                        function_name: info.name.clone(),
                        base: base_pointer.target,
                        confidence: base_pointer.confidence,
                        fields: BTreeMap::new(),
                    });
                if base_pointer.confidence == Confidence::Heuristic {
                    accum.confidence = Confidence::Heuristic;
                }
                accum
                    .fields
                    .entry(field_offset)
                    .or_default()
                    .push((index, address));
            }
        }
    }

    let mut assigned: BTreeMap<RegisterKey, ValueState> = BTreeMap::new();
    match instruction.operation {
        DataOperation::Move => {
            if let Some((destination_index, destination)) = find_destination(instruction) {
                let key = register_key(&destination);
                let value = source_value(instruction, destination_index, &pre);
                if emit
                    && let Some(pointer) = value.pointer
                {
                    emission.pointers.push(PointerFact {
                        instruction: index,
                        address: address_value(instruction.address),
                        function_id: info.id,
                        register: register_name(&destination),
                        operation: instruction.operation,
                        value: pointer,
                    });
                }
                assigned.insert(key, value);
            }
        }
        DataOperation::AddressOf => {
            if let Some((destination_index, destination)) = find_destination(instruction) {
                let key = register_key(&destination);
                let mut result = ValueState::default();
                if let Some(memory) = instruction.operands.iter().find_map(|entry| {
                    if let Operand::Memory(memory) = &entry.operand {
                        Some(memory)
                    } else {
                        None
                    }
                }) {
                    let resolved = resolve_memory(instruction, memory, &pre, info);
                    if let Some(target) = resolved.target {
                        result.pointer = Some(target);
                    }
                    if emit
                        && let (Some(input), Some(base_register)) = (
                            resolved.base_pointer,
                            resolved.base_register.as_ref(),
                        )
                    {
                        let base_register = if base_register.class == RegisterClass::InstructionPointer
                        {
                            None
                        } else {
                            Some(base_register)
                        };
                        let _ = base_register;
                        emission.arithmetic.push(PointerArithmetic {
                            instruction: index,
                            address: address_value(instruction.address),
                            function_id: info.id,
                            register: register_name(&destination),
                            operation: instruction.operation,
                            input,
                            offset: resolved.delta,
                            result: resolved.target,
                            confidence: arithmetic_confidence(
                                input,
                                resolved.delta,
                                resolved.target,
                            ),
                        });
                    }
                } else {
                    // Some decoders represent PC-relative address formation as
                    // a direct target/immediate operand rather than memory.
                    for entry in &instruction.operands {
                        if entry.access.reads()
                            && let Operand::BranchTarget(target) = &entry.operand
                            && let Some(address) = instruction.resolved_target(*target)
                        {
                            result.pointer = Some(PointerValue {
                                target: PointerTarget::Global {
                                    address: address_value(address),
                                },
                                confidence: Confidence::Proven,
                            });
                            break;
                        }
                    }
                }
                let _ = destination_index;
                if emit
                    && let Some(pointer) = result.pointer
                {
                    emission.pointers.push(PointerFact {
                        instruction: index,
                        address: address_value(instruction.address),
                        function_id: info.id,
                        register: register_name(&destination),
                        operation: instruction.operation,
                        value: pointer,
                    });
                }
                assigned.insert(key, result);
            }
        }
        DataOperation::Add | DataOperation::Subtract => {
            if let Some((destination_index, destination)) = find_destination(instruction) {
                let key = register_key(&destination);
                let (base, raw_offset) = offset_and_base_for_arithmetic(
                    instruction,
                    destination_index,
                    key,
                    &pre,
                );
                let signed_offset = raw_offset.map(|value| {
                    if instruction.operation == DataOperation::Subtract {
                        value.saturating_neg()
                    } else {
                        value
                    }
                });
                match base {
                    Some((input, _)) => {
                        let result = signed_offset.map(|delta| PointerValue {
                            target: input.target.adjusted(delta),
                            confidence: input.confidence,
                        });
                        if emit {
                            emission.arithmetic.push(PointerArithmetic {
                                instruction: index,
                                address: address_value(instruction.address),
                                function_id: info.id,
                                register: register_name(&destination),
                                operation: instruction.operation,
                                input,
                                offset: signed_offset,
                                result,
                                confidence: arithmetic_confidence(
                                    input,
                                    signed_offset,
                                    result,
                                ),
                            });
                            if let Some(pointer) = result {
                                emission.pointers.push(PointerFact {
                                    instruction: index,
                                    address: address_value(instruction.address),
                                    function_id: info.id,
                                    register: register_name(&destination),
                                    operation: instruction.operation,
                                    value: pointer,
                                });
                            }
                        }
                        assigned.insert(
                            key,
                            ValueState {
                                pointer: result,
                                constant: None,
                            },
                        );
                    }
                    None => {
                        // Scalar constant arithmetic remains useful as an index
                        // value for later scaled/pointer arithmetic.
                        let base_constant = if instruction
                            .operands
                            .get(destination_index)
                            .is_some_and(|entry| entry.access.reads())
                        {
                            pre.registers
                                .get(&key)
                                .and_then(|value| value.constant)
                        } else {
                            instruction
                                .operands
                                .iter()
                                .enumerate()
                                .find_map(|(operand_index, entry)| {
                                    if operand_index == destination_index || !entry.access.reads()
                                    {
                                        return None;
                                    }
                                    if let Operand::Register(register) = &entry.operand {
                                        constant_for_register(&pre, register)
                                    } else {
                                        None
                                    }
                                })
                        };
                        let constant = base_constant.zip(signed_offset).map(|(base, delta)| {
                            base.saturating_add(delta)
                        });
                        assigned.insert(
                            key,
                            ValueState {
                                pointer: None,
                                constant,
                            },
                        );
                    }
                }
            }
        }
        DataOperation::Multiply
        | DataOperation::Bitwise
        | DataOperation::Shift
        | DataOperation::Unknown => {}
    }

    // Invalidate every written register that the operation did not assign a
    // new tracked value to, then install assigned values (except SP, handled
    // below with stack effects).
    let sp_assigned = info
        .sp_key
        .and_then(|key| assigned.get(&key).cloned());
    let written = written_register_keys(instruction);
    for (_, _, key) in &written {
        if Some(*key) == info.sp_key {
            continue;
        }
        if !assigned.contains_key(key) {
            state.registers.remove(key);
        }
    }
    for (key, value) in assigned {
        if Some(key) == info.sp_key {
            continue;
        }
        if value.is_empty() {
            state.registers.remove(&key);
        } else {
            state.registers.insert(key, value);
        }
    }

    // Stack pointer update: exact pointer semantics win; otherwise fall back
    // to the common stack-effect facts (push/pop/call/post-index etc.).
    if let Some(sp_key) = info.sp_key {
        if let Some(value) = sp_assigned {
            if let Some(pointer) = value.pointer
                && matches!(pointer.target, PointerTarget::Stack { .. })
            {
                set_stack_pointer(state, info, Some(pointer));
            } else {
                // Try stack-effect fallback for explicit arithmetic with an
                // unknown offset; a direct unknown move makes the depth
                // indeterminate.
                let delta = stack_effect(instruction).delta.map(i64::from);
                if instruction.operation == DataOperation::Unknown {
                    apply_stack_delta(instruction, state, info, &pre);
                } else if let Some(delta) = delta
                    && delta != 0
                {
                    apply_stack_delta(instruction, state, info, &pre);
                } else {
                    set_stack_pointer(state, info, None);
                }
            }
        } else {
            apply_stack_delta(instruction, state, info, &pre);
        }
        let _ = sp_key;
    } else {
        // Keep the depth counter meaningful even when no SP register operand
        // was present to anchor it.
        apply_depth_only(instruction, state, info, &pre);
    }
}

fn apply_stack_delta(
    instruction: &Instruction,
    state: &mut State,
    info: &FunctionInfo,
    pre: &State,
) {
    let delta = if matches!(instruction.control_flow, inst_model::ControlFlow::Call { .. }) {
        Some(0)
    } else {
        stack_effect(instruction).delta.map(i64::from)
    };
    let touches_sp = stack_effect(instruction).delta != Some(0)
        || written_register_keys(instruction)
            .iter()
            .any(|(_, register, _)| register.class == RegisterClass::StackPointer)
        || instruction.flags.contains(inst_model::InstructionFlags::STACK_OPERATION);
    if !touches_sp {
        return;
    }
    let old_pointer = info
        .sp_key
        .and_then(|key| pre.registers.get(&key))
        .and_then(|value| value.pointer)
        .filter(|value| matches!(value.target, PointerTarget::Stack { .. }));
    match (old_pointer, delta) {
        (Some(pointer), Some(delta)) => {
            set_stack_pointer(
                state,
                info,
                Some(PointerValue {
                    target: pointer.target.adjusted(delta),
                    confidence: pointer.confidence,
                }),
            );
        }
        (None, Some(delta)) => {
            if let Some(depth) = pre.stack_depth {
                set_stack_pointer(
                    state,
                    info,
                    Some(PointerValue {
                        target: PointerTarget::Stack {
                            offset: depth.saturating_add(delta),
                        },
                        confidence: Confidence::Proven,
                    }),
                );
            } else {
                set_stack_pointer(state, info, None);
            }
        }
        (_, None) => set_stack_pointer(state, info, None),
    }
}

fn apply_depth_only(
    instruction: &Instruction,
    state: &mut State,
    info: &FunctionInfo,
    pre: &State,
) {
    let delta = if matches!(instruction.control_flow, inst_model::ControlFlow::Call { .. }) {
        Some(0)
    } else {
        stack_effect(instruction).delta.map(i64::from)
    };
    match (pre.stack_depth, delta) {
        (Some(depth), Some(delta)) => {
            let offset = depth.saturating_add(delta);
            state.stack_depth = Some(offset);
            let _ = info;
        }
        (_, Some(_)) => {}
        (_, None) => {
            if stack_effect(instruction).delta.is_none() {
                state.stack_depth = None;
            }
        }
    }
}
