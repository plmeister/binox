//! Indirect branch, switch-table and backward-window resolution.

use std::collections::BTreeMap;

use inst_model::{
    AddressingMode, Condition, ControlFlow, ExecutionState, Instruction, InstructionFlags, Operand,
    RegisterClass,
};
use crate::effects::RegisterKey;

use super::{
    Endian, JumpTable, MAX_BACKWARD_WINDOW, MAX_JUMP_TABLE_ENTRIES, address_value,
    condition_is_conditional,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Value {
    /// A known address or constant.
    Address(u64),
    /// A value loaded from a table at `table` using an index of `entry_size`.
    TableOffset { table: u64, entry_size: u8 },
    /// A relative offset from `table` already combined with the table base.
    JumpTable {
        table: u64,
        entry_size: u8,
        relative: bool,
    },
}

#[derive(Clone, Debug, Default)]
struct RegState {
    values: BTreeMap<RegisterKey, Value>,
    flag_immediate: Option<u64>,
    bound: Option<usize>,
}

impl RegState {
    fn entries(&self) -> Option<usize> {
        self.bound.filter(|count| *count > 0 && *count <= MAX_JUMP_TABLE_ENTRIES)
    }
}

pub(super) fn resolve_indirect<M>(
    insn: &Instruction,
    decoded: &BTreeMap<(u64, ExecutionState), Instruction>,
    execution_state: ExecutionState,
    read_memory: &mut M,
    endian: Endian,
    jump_tables: &mut Vec<JumpTable>,
) -> Option<Vec<u64>>
where
    M: FnMut(u64, usize) -> Option<Vec<u8>>,
{
    let branch_address = address_value(insn.address);
    let window = backward_window(branch_address, decoded, execution_state);
    let mut state = RegState::default();
    for previous in &window {
        simulate(previous, &mut state);
    }
    let next = branch_address.saturating_add(insn.size as u64);
    let count = state.entries();

    for entry in &insn.operands {
        if entry.implicit {
            continue;
        }
        match &entry.operand {
            Operand::Register(reg) => {
                let Some(value) = state.values.get(&RegisterKey::from_register(reg)) else {
                    continue;
                };
                match value {
                    Value::JumpTable {
                        table,
                        entry_size,
                        relative,
                    } => {
                        let count = count?;
                        let targets = read_table(
                            branch_address,
                            *table,
                            *entry_size,
                            *relative,
                            count,
                            read_memory,
                            endian,
                        )?;
                        jump_tables.push(JumpTable {
                            branch: branch_address,
                            table: *table,
                            entry_size: *entry_size,
                            relative: *relative,
                            targets: targets.clone(),
                        });
                        return Some(targets);
                    }
                    Value::TableOffset { table, entry_size } => {
                        let count = count?;
                        let targets = read_table(
                            branch_address,
                            *table,
                            *entry_size,
                            false,
                            count,
                            read_memory,
                            endian,
                        )?;
                        jump_tables.push(JumpTable {
                            branch: branch_address,
                            table: *table,
                            entry_size: *entry_size,
                            relative: false,
                            targets: targets.clone(),
                        });
                        return Some(targets);
                    }
                    Value::Address(target) => return Some(vec![*target]),
                }
            }
            Operand::Memory(mem) => {
                if !entry.access.reads() {
                    continue;
                }
                // Absolute array jump: `jmp [index * entry_size + table]`.
                let count = count?;
                let Some(index) = &mem.index else {
                    continue;
                };
                let _ = index;
                let entry_size = effective_scale(mem);
                if !matches!(entry_size, 1 | 2 | 4 | 8) {
                    continue;
                }
                let Some(base) = memory_base(mem, next, &state) else {
                    continue;
                };
                let targets =
                    read_table(branch_address, base, entry_size, false, count, read_memory, endian)?;
                jump_tables.push(JumpTable {
                    branch: branch_address,
                    table: base,
                    entry_size,
                    relative: false,
                    targets: targets.clone(),
                });
                return Some(targets);
            }
            _ => {}
        }
    }
    None
}

fn backward_window<'a>(
    branch_address: u64,
    decoded: &'a BTreeMap<(u64, ExecutionState), Instruction>,
    execution_state: ExecutionState,
) -> Vec<&'a Instruction> {
    // Only instructions decoded in the same execution state can fall through
    // into this branch. Alternative ARM/Thumb decodes at the same addresses
    // must not leak into this path's register/value simulation.
    let in_state: BTreeMap<u64, &Instruction> = decoded
        .iter()
        .filter(|((_, state), _)| *state == execution_state)
        .map(|((address, _), instruction)| (*address, instruction))
        .collect();
    let mut window = Vec::new();
    let mut cursor = branch_address;
    for _ in 0..MAX_BACKWARD_WINDOW {
        let Some((_, previous)) = in_state.range(..cursor).next_back() else {
            break;
        };
        let previous_address = address_value(previous.address);
        if previous_address.saturating_add(previous.size as u64) != cursor {
            break;
        }
        if stops_backward_scan(previous) {
            break;
        }
        window.push(*previous);
        cursor = previous_address;
    }
    window.reverse();
    window
}

fn stops_backward_scan(instruction: &Instruction) -> bool {
    match instruction.control_flow {
        ControlFlow::Return
        | ControlFlow::Trap
        | ControlFlow::Syscall
        | ControlFlow::IndirectBranch { .. }
        | ControlFlow::Call { .. } => true,
        ControlFlow::Branch {
            condition: Condition::Always,
            ..
        } => true,
        _ => false,
    }
}

fn simulate(insn: &Instruction, state: &mut RegState) {
    let next = address_value(insn.address).saturating_add(insn.size as u64);

    if insn.flags.contains(InstructionFlags::SET_FLAGS) {
        state.flag_immediate = insn.operands.iter().find_map(|entry| match &entry.operand {
            Operand::Immediate(immediate) if immediate.value >= 0 => Some(immediate.value as u64),
            _ => None,
        });
    }
    if condition_is_conditional(&insn.control_flow)
        && let Some(value) = state.flag_immediate.take()
        && let Some(count) = value
            .checked_add(1)
            .and_then(|count| usize::try_from(count).ok())
        && count > 0
        && count <= MAX_JUMP_TABLE_ENTRIES
    {
        state.bound = Some(count);
    }

    let new_value = compute_value(insn, state, next);
    let effects = inst_model::analysis::register_effects(insn);
    for register in effects.writes.iter().chain(effects.read_writes.iter()) {
        state
            .values
            .remove(&RegisterKey::from_register(register));
    }
    if let Some((key, value)) = new_value {
        state.values.insert(key, value);
    }
}

fn compute_value(
    insn: &Instruction,
    state: &RegState,
    next: u64,
) -> Option<(RegisterKey, Value)> {
    let explicit: Vec<_> = insn.operands.iter().filter(|entry| !entry.implicit).collect();
    let dest = explicit.iter().find_map(|entry| match &entry.operand {
        Operand::Register(register) if entry.access.writes() => Some(register),
        _ => None,
    })?;
    let dest_key = RegisterKey::from_register(dest);

    if let Some(entry) = explicit
        .iter()
        .find(|entry| matches!(entry.operand, Operand::Memory(_)))
    {
        let Operand::Memory(mem) = &entry.operand else {
            unreachable!();
        };
        if entry.access.is_address_only() {
            let value = evaluate_lea(mem, next, state)?;
            return Some((dest_key, value));
        }
        if entry.access.reads() && mem.index.is_some() {
            let entry_size = effective_scale(mem);
            if matches!(entry_size, 1 | 2 | 4 | 8)
                && let Some(table) = memory_base(mem, next, state)
            {
                return Some((
                    dest_key,
                    Value::TableOffset {
                        table,
                        entry_size,
                    },
                ));
            }
        }
    }

    if let Some(value) = explicit.iter().find_map(|entry| match &entry.operand {
        Operand::Immediate(immediate) if entry.access.reads() && immediate.value >= 0 => {
            Some(immediate.value as u64)
        }
        _ => None,
    }) {
        return Some((dest_key, Value::Address(value)));
    }

    let sources: Vec<_> = explicit
        .iter()
        .filter_map(|entry| match &entry.operand {
            Operand::Register(register)
                if entry.access.reads() && RegisterKey::from_register(register) != dest_key =>
            {
                Some(RegisterKey::from_register(register))
            }
            _ => None,
        })
        .collect();
    if sources.len() == 1 {
        let source = *sources.first()?;
        let source_value = state.values.get(&source)?;
        let dest_entry = explicit.iter().find(|entry| {
            matches!(&entry.operand, Operand::Register(register)
                if RegisterKey::from_register(register) == dest_key)
        })?;
        if dest_entry.access.reads() {
            let dest_value = state.values.get(&dest_key)?;
            return combine_values(dest_value, source_value).map(|value| (dest_key, value));
        }
        return Some((dest_key, *source_value));
    }
    None
}

fn combine_values(dest: &Value, source: &Value) -> Option<Value> {
    match (dest, source) {
        (
            Value::TableOffset { table, entry_size },
            Value::Address(base),
        )
        | (
            Value::Address(base),
            Value::TableOffset { table, entry_size },
        ) if base == table => Some(Value::JumpTable {
            table: *table,
            entry_size: *entry_size,
            relative: true,
        }),
        (Value::Address(left), Value::Address(right)) => {
            Some(Value::Address(left.wrapping_add(*right)))
        }
        _ => None,
    }
}

fn evaluate_lea(
    mem: &inst_model::Memory,
    next: u64,
    state: &RegState,
) -> Option<Value> {
    if let Some(index) = &mem.index {
        let scale = effective_scale(mem) as u64;
        let index_value = state.values.get(&RegisterKey::from_register(index))?;
        match index_value {
            Value::TableOffset { table, entry_size }
                if mem.scale == 1 && mem.index_extend.is_none() =>
            {
                let base = memory_base_without_index(mem, next, state)?;
                if base == *table {
                    return Some(Value::JumpTable {
                        table: *table,
                        entry_size: *entry_size,
                        relative: true,
                    });
                }
                return None;
            }
            Value::Address(value) => {
                let base = memory_base_without_index(mem, next, state)?;
                return Some(Value::Address(
                    base.wrapping_add(value.wrapping_mul(scale)),
                ));
            }
            _ => return None,
        }
    }
    memory_base_without_index(mem, next, state).map(Value::Address)
}

fn effective_scale(mem: &inst_model::Memory) -> u8 {
    let base = mem.scale.max(1);
    if let Some(inst_model::IndexExtend::Lsl(amount)) = mem.index_extend
        && amount < 4
    {
        let scaled = (base as u16) << amount;
        if scaled <= u8::MAX as u16 {
            return scaled as u8;
        }
    }
    base
}

fn memory_base(mem: &inst_model::Memory, next: u64, state: &RegState) -> Option<u64> {
    memory_base_without_index(mem, next, state)
}

fn memory_base_without_index(
    mem: &inst_model::Memory,
    next: u64,
    state: &RegState,
) -> Option<u64> {
    if mem.mode == AddressingMode::PcRelative
        || mem
            .base
            .as_ref()
            .is_some_and(|register| register.class == RegisterClass::InstructionPointer)
    {
        return Some(next.wrapping_add(mem.displacement as u64));
    }
    let base = match &mem.base {
        Some(register) => match state.values.get(&RegisterKey::from_register(register)) {
            Some(Value::Address(address)) => {
                address.wrapping_add(mem.displacement as u64)
            }
            Some(Value::JumpTable { table, .. }) => {
                table.wrapping_add(mem.displacement as u64)
            }
            Some(Value::TableOffset { table, .. }) => {
                table.wrapping_add(mem.displacement as u64)
            }
            None => return None,
        },
        None => {
            if mem.mode == AddressingMode::StackRelative || mem.displacement < 0 {
                return None;
            }
            mem.displacement as u64
        }
    };
    Some(base)
}

fn read_table<M>(
    branch: u64,
    table: u64,
    entry_size: u8,
    relative: bool,
    count: usize,
    read_memory: &mut M,
    endian: Endian,
) -> Option<Vec<u64>>
where
    M: FnMut(u64, usize) -> Option<Vec<u8>>,
{
    if count == 0 || count > MAX_JUMP_TABLE_ENTRIES || !matches!(entry_size, 1 | 2 | 4 | 8) {
        return None;
    }
    let _ = branch;
    let mut targets = Vec::with_capacity(count);
    for index in 0..count {
        let offset = index.checked_mul(entry_size as usize)? as u64;
        let address = table.checked_add(offset)?;
        let bytes = read_memory(address, entry_size as usize)?;
        if bytes.len() < entry_size as usize {
            break;
        }
        let read = |slice: &[u8]| match (entry_size, endian) {
            (1, _) => bytes[0] as u64,
            (2, Endian::Little) => u16::from_le_bytes([slice[0], slice[1]]) as u64,
            (2, Endian::Big) => u16::from_be_bytes([slice[0], slice[1]]) as u64,
            (4, Endian::Little) => u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]) as u64,
            (4, Endian::Big) => u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]) as u64,
            (8, Endian::Little) => u64::from_le_bytes([
                slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
            ]),
            (8, Endian::Big) => u64::from_be_bytes([
                slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
            ]),
            _ => unreachable!(),
        };
        let raw = read(&bytes);
        let target = if relative {
            match entry_size {
                4 => table.wrapping_add(i64::from(raw as u32 as i32) as u64),
                8 => table.wrapping_add(raw),
                _ => continue,
            }
        } else {
            raw
        };
        targets.push(target);
    }
    if targets.is_empty() {
        None
    } else {
        Some(targets)
    }
}
