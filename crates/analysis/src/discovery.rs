//! Recursive-descent function discovery over common-model instruction facts.
//!
//! Starting from known entry points, the walker decodes only reachable
//! instructions, follows direct branches/calls and resolves common switch/jump
//! table patterns using operand, register and memory facts from
//! [`inst_model`]. No mnemonic strings or architecture-specific opcodes are
//! inspected here; decoding and memory reads are supplied by the caller.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use inst_model::{
    Address, AddressingMode, Condition, ControlFlow, ExecutionState, Instruction, InstructionFlags,
    ItState, Operand, RegisterClass,
};

use crate::effects::RegisterKey;
use crate::functions::{Function, FunctionHints, FunctionOrigin, identify_functions_with_hints};

/// Largest jump table accepted from a single bounds comparison.
pub const MAX_JUMP_TABLE_ENTRIES: usize = 4096;
const MAX_BACKWARD_WINDOW: usize = 128;

/// Byte order used when reading jump-table data.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Endian {
    #[default]
    Little,
    Big,
}

/// A resolved switch/jump table at an indirect branch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JumpTable {
    /// Address of the indirect branch that consumes the table.
    pub branch: u64,
    /// Address of the first table entry.
    pub table: u64,
    /// Width of one entry in bytes.
    pub entry_size: u8,
    /// True when entries are signed offsets relative to `table`.
    pub relative: bool,
    /// Resolved target addresses in table order (deduplicated).
    pub targets: Vec<u64>,
}

/// Result of recursive-descent discovery over a code image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryResult {
    /// Decoded instructions in address order with unreachable data omitted.
    pub instructions: Vec<Instruction>,
    /// Functions derived from the discovered code and entry roots.
    pub functions: Vec<Function>,
    /// Resolved switch/jump tables.
    pub jump_tables: Vec<JumpTable>,
    /// Entry roots used to seed the walk.
    pub roots: Vec<u64>,
    /// Structure hints for downstream function/call-graph analysis.
    pub hints: FunctionHints,
}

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

fn address_value(address: Address) -> u64 {
    match address {
        Address::Virtual(value) | Address::FileOffset(value) => value,
        Address::MethodOffset(value) => value as u64,
    }
}


/// A recursive-descent root together with the evidence that established it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscoverSeed {
    pub address: u64,
    pub origin: FunctionOrigin,
    /// Initial execution state for architectures that can switch modes. Use
    /// `Unknown` for architectures whose decoder has a single fixed state.
    pub execution_state: ExecutionState,
    /// Initial IT-block state for Thumb entry points, when already inside one.
    pub it_state: Option<ItState>,
}

impl DiscoverSeed {
    pub const fn new(address: u64, origin: FunctionOrigin) -> Self {
        Self {
            address,
            origin,
            execution_state: ExecutionState::Unknown,
            it_state: None,
        }
    }

    pub const fn with_execution_state(mut self, state: ExecutionState) -> Self {
        self.execution_state = state;
        self
    }

    pub const fn with_it_state(mut self, state: Option<ItState>) -> Self {
        self.it_state = state;
        self
    }
}

type WorkLocation = (u64, ExecutionState, Option<ItState>);

/// Recursively discover reachable code and functions from `roots`.
pub fn discover_functions<D, M>(
    roots: &[u64],
    names: &BTreeMap<u64, String>,
    decode: D,
    read_memory: M,
    max_instructions: usize,
) -> DiscoveryResult
where
    D: FnMut(u64) -> Option<Instruction>,
    M: FnMut(u64, usize) -> Option<Vec<u8>>,
{
    discover_functions_with_endian(
        roots,
        names,
        decode,
        read_memory,
        Endian::Little,
        max_instructions,
    )
}

/// Recursively discover reachable code with explicit jump-table byte order.
pub fn discover_functions_with_endian<D, M>(
    roots: &[u64],
    names: &BTreeMap<u64, String>,
    decode: D,
    read_memory: M,
    endian: Endian,
    max_instructions: usize,
) -> DiscoveryResult
where
    D: FnMut(u64) -> Option<Instruction>,
    M: FnMut(u64, usize) -> Option<Vec<u8>>,
{
    let seeds: Vec<DiscoverSeed> = roots
        .iter()
        .map(|&address| DiscoverSeed::new(address, FunctionOrigin::EntryPoint))
        .collect();
    discover_functions_with_seeds(seeds.as_slice(), names, decode, read_memory, endian, max_instructions)
}

/// Recursively discover reachable code with explicit jump-table byte order and
/// per-root provenance. Roots with the same address keep the strongest origin.
pub fn discover_functions_with_seeds<D, M>(
    roots: &[DiscoverSeed],
    names: &BTreeMap<u64, String>,
    mut decode: D,
    read_memory: M,
    endian: Endian,
    max_instructions: usize,
) -> DiscoveryResult
where
    D: FnMut(u64) -> Option<Instruction>,
    M: FnMut(u64, usize) -> Option<Vec<u8>>,
{
    discover_functions_with_state(
        roots,
        names,
        |address, _state, _it_state| decode(address),
        read_memory,
        endian,
        max_instructions,
    )
}

/// Recursively discover reachable code while tracking execution and IT state.
///
/// The decoder is called with the target location's state, so a mixed
/// ARM/Thumb image can decode each reachable target in the state selected by
/// its incoming control flow. State transitions are read exclusively from
/// common-model facts (`Instruction::state_transition`, `it_state_set`).
pub fn discover_functions_with_state<D, M>(
    roots: &[DiscoverSeed],
    names: &BTreeMap<u64, String>,
    mut decode: D,
    mut read_memory: M,
    endian: Endian,
    max_instructions: usize,
) -> DiscoveryResult
where
    D: FnMut(u64, ExecutionState, Option<ItState>) -> Option<Instruction>,
    M: FnMut(u64, usize) -> Option<Vec<u8>>,
{
    let mut seed_origins: BTreeMap<u64, BTreeSet<FunctionOrigin>> = BTreeMap::new();
    let mut seed_states: BTreeMap<(u64, ExecutionState), Option<ItState>> = BTreeMap::new();
    for seed in roots {
        seed_origins
            .entry(seed.address)
            .or_default()
            .insert(seed.origin);
        seed_states
            .entry((seed.address, seed.execution_state))
            .or_insert(seed.it_state);
    }
    let initial_roots: BTreeSet<u64> = seed_origins.keys().copied().collect();
    let mut queue: VecDeque<WorkLocation> = seed_states
        .iter()
        .map(|(&(address, state), &it_state)| (address, state, it_state))
        .collect();
    let mut queued_states: BTreeSet<(u64, ExecutionState)> = seed_states.keys().copied().collect();
    let mut queued_addresses: BTreeSet<u64> = initial_roots.clone();
    let mut processed_roots: BTreeSet<(u64, ExecutionState)> = BTreeSet::new();
    // Preserve both states when alternative executions decode the same address.
    let mut decoded: BTreeMap<(u64, ExecutionState), Instruction> = BTreeMap::new();
    let mut by_address: BTreeMap<u64, Instruction> = BTreeMap::new();
    let mut jump_tables: Vec<JumpTable> = Vec::new();
    let mut internal_targets: BTreeSet<u64> = BTreeSet::new();

    'roots: while let Some((root, root_state, root_it)) = queue.pop_front() {
        if !processed_roots.insert((root, root_state)) || decoded.contains_key(&(root, root_state)) {
            continue;
        }
        let mut work: VecDeque<WorkLocation> = VecDeque::from([(root, root_state, root_it)]);
        let mut local_seen: BTreeSet<(u64, ExecutionState)> = BTreeSet::new();
        while let Some((addr, state, it_state)) = work.pop_front() {
            if decoded.len() >= max_instructions {
                break 'roots;
            }
            if !local_seen.insert((addr, state)) || decoded.contains_key(&(addr, state)) {
                continue;
            }
            let Some(insn) = decode(addr, state, it_state) else {
                continue;
            };
            if insn.size == 0 {
                continue;
            }
            let effective_state = if state == ExecutionState::Unknown {
                insn.execution_state
            } else {
                state
            };
            let next = addr.saturating_add(insn.size as u64);
            let next_it = insn.it_state_after();
            let flow = insn.control_flow.clone();
            decoded.insert((addr, effective_state), insn.clone());
            by_address.entry(addr).or_insert_with(|| insn.clone());

            match flow {
                ControlFlow::Sequential => {
                    work.push_back((next, effective_state, next_it));
                }
                ControlFlow::Branch { target, .. } => match insn.resolved_target(target) {
                    Some(address) => {
                        let raw = address_value(address);
                        let (target, target_state) =
                            resolve_state_target(&insn, effective_state, raw);
                        push_branch(
                            &mut work,
                            &mut internal_targets,
                            target,
                            target_state,
                            root,
                            &queued_addresses,
                        );
                    }
                    None => {
                        if let Some(targets) = resolve_indirect(
                            &insn,
                            &decoded,
                            effective_state,
                            &mut read_memory,
                            endian,
                            &mut jump_tables,
                        ) {
                            for raw in targets {
                                let (target, target_state) =
                                    resolve_state_target(&insn, effective_state, raw);
                                push_branch(
                                    &mut work,
                                    &mut internal_targets,
                                    target,
                                    target_state,
                                    root,
                                    &queued_addresses,
                                );
                            }
                        }
                    }
                },
                ControlFlow::Call { target } => {
                    let resolved = insn.resolved_target(target).map(address_value);
                    let raw_targets: Vec<u64> = if let Some(callee) = resolved {
                        vec![callee]
                    } else {
                        resolve_indirect(
                            &insn,
                            &decoded,
                            effective_state,
                            &mut read_memory,
                            endian,
                            &mut jump_tables,
                        )
                        .unwrap_or_default()
                    };
                    for raw in raw_targets {
                        let (callee, callee_state) =
                            resolve_state_target(&insn, effective_state, raw);
                        let key = (callee, callee_state);
                        if !decoded.contains_key(&key) && queued_states.insert(key) {
                            queue.push_back((callee, callee_state, None));
                            queued_addresses.insert(callee);
                        }
                    }
                    work.push_back((next, effective_state, next_it));
                }
                ControlFlow::IndirectBranch { .. } => {
                    if let Some(targets) = resolve_indirect(
                        &insn,
                        &decoded,
                        effective_state,
                        &mut read_memory,
                        endian,
                        &mut jump_tables,
                    ) {
                        for raw in targets {
                            let (target, target_state) =
                                resolve_state_target(&insn, effective_state, raw);
                            push_branch(
                                &mut work,
                                &mut internal_targets,
                                target,
                                target_state,
                                root,
                                &queued_addresses,
                            );
                        }
                    }
                }
                ControlFlow::Return | ControlFlow::Trap | ControlFlow::Syscall => {}
            }

            if condition_is_conditional(&flow) {
                work.push_back((next, effective_state, next_it));
            }
        }
    }

    let instructions: Vec<Instruction> = decoded.into_values().collect();
    let decoded_addresses: BTreeSet<u64> = by_address.keys().copied().collect();
    jump_tables.sort_by_key(|table| table.branch);
    jump_tables.dedup_by(|later, earlier| later.branch == earlier.branch && later.table == earlier.table);
    for table in &mut jump_tables {
        let mut seen = BTreeSet::new();
        table
            .targets
            .retain(|target| decoded_addresses.contains(target) && seen.insert(*target));
    }
    jump_tables.retain(|table| !table.targets.is_empty());

    let mut hints = FunctionHints {
        starts: initial_roots.clone(),
        origins: BTreeMap::new(),
        internal_targets,
        split_gaps: true,
    };
    for (&address, origins) in &seed_origins {
        for &origin in origins {
            hints.add_function(address, origin);
        }
    }
    let functions = identify_functions_with_hints(&instructions, names, &hints);

    DiscoveryResult {
        instructions,
        functions,
        jump_tables,
        roots: initial_roots.into_iter().collect(),
        hints,
    }
}

fn resolve_state_target(
    instruction: &Instruction,
    current: ExecutionState,
    raw_target: u64,
) -> (u64, ExecutionState) {
    let transition = instruction.state_transition;
    (
        transition.normalize_target(raw_target),
        transition.target_state(current, Some(raw_target)),
    )
}

fn condition_is_conditional(flow: &ControlFlow) -> bool {
    matches!(
        flow,
        ControlFlow::Branch {
            condition: Condition::Conditional,
            ..
        }
    )
}

fn push_branch(
    work: &mut VecDeque<WorkLocation>,
    internal_targets: &mut BTreeSet<u64>,
    target: u64,
    target_state: ExecutionState,
    root: u64,
    known_functions: &BTreeSet<u64>,
) {
    if target != root && known_functions.contains(&target) {
        // A branch into another known entry point (or a queued call target) is
        // a tail call, not part of this function body.
        return;
    }
    internal_targets.insert(target);
    work.push_back((target, target_state, None));
}

fn resolve_indirect<M>(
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

#[cfg(test)]
mod tests {
    use super::*;
    use inst_model::{
        Immediate, InstructionSet, Memory, OperandAccess, OperandEntry, Register, Target,
    };

    fn insn(
        address: u64,
        size: u8,
        set: InstructionSet,
        mnemonic: &str,
        control_flow: ControlFlow,
    ) -> Instruction {
        Instruction::new(
            Address::Virtual(address),
            size,
            set,
            mnemonic,
            0,
        )
        .with_control_flow(control_flow)
    }

    fn reg(name: &str, index: u16, width: u16) -> Register {
        Register::new(InstructionSet::X86_64, RegisterClass::GeneralPurpose, index, width)
            .named(name)
    }

    fn x86_reg_operand(reg: Register, access: OperandAccess) -> OperandEntry {
        OperandEntry::explicit(Operand::Register(reg), access)
    }

    fn x86_immediate(value: i64, width: u16) -> OperandEntry {
        OperandEntry::explicit(
            Operand::Immediate(Immediate::new(value as i128, width, value < 0)),
            OperandAccess::READ,
        )
    }

    #[test]
    fn follows_calls_and_skips_unreachable_data() {
        let mut code = BTreeMap::new();
        code.insert(
            0x1000,
            insn(
                0x1000,
                5,
                InstructionSet::X86_64,
                "call",
                ControlFlow::Call {
                    target: Target::Direct(Address::Virtual(0x2000)),
                },
            ),
        );
        code.insert(
            0x1005,
            insn(0x1005, 1, InstructionSet::X86_64, "ret", ControlFlow::Return),
        );
        // Unreachable bytes between functions must not be decoded.
        code.insert(
            0x1800,
            insn(0x1800, 1, InstructionSet::X86_64, "ret", ControlFlow::Return),
        );
        code.insert(
            0x2000,
            insn(0x2000, 1, InstructionSet::X86_64, "ret", ControlFlow::Return),
        );
        let decode = |address: u64| code.get(&address).cloned();
        let read_memory = |_: u64, _: usize| None;
        let names = BTreeMap::from([
            (0x1000, "main".to_string()),
            (0x2000, "callee".to_string()),
        ]);
        let result = discover_functions(&[0x1000, 0x2000], &names, decode, read_memory, 100);
        let addresses: Vec<u64> = result
            .instructions
            .iter()
            .map(|instruction| address_value(instruction.address))
            .collect();
        assert_eq!(addresses, vec![0x1000, 0x1005, 0x2000]);
        assert_eq!(result.functions.len(), 2);
        assert_eq!(result.functions[0].name, "main");
        assert_eq!(result.functions[0].start, 0x1000);
        assert_eq!(result.functions[1].name, "callee");
    }

    #[test]
    fn resolves_relative_jump_table_and_keeps_cases_in_function() {
        let mut code = BTreeMap::new();
        let edi = reg("edi", 7, 32);
        let mut compare = insn(
            0x1000,
            3,
            InstructionSet::X86_64,
            "cmp",
            ControlFlow::Sequential,
        )
        .with_flags(InstructionFlags::SET_FLAGS);
        compare.operands.push(x86_reg_operand(edi, OperandAccess::READ));
        compare.operands.push(x86_immediate(1, 32));
        code.insert(0x1000, compare);
        code.insert(
            0x1003,
            insn(
                0x1003,
                2,
                InstructionSet::X86_64,
                "ja",
                ControlFlow::Branch {
                    target: Target::Direct(Address::Virtual(0x1100)),
                    condition: Condition::Conditional,
                },
            ),
        );
        let rdx = reg("rdx", 2, 64);
        let rip = Register::new(
            InstructionSet::X86_64,
            RegisterClass::InstructionPointer,
            0,
            64,
        )
        .named("rip");
        let mut lea = insn(
            0x1005,
            7,
            InstructionSet::X86_64,
            "lea",
            ControlFlow::Sequential,
        );
        lea.operands.push(x86_reg_operand(rdx.clone(), OperandAccess::WRITE));
        lea.operands.push(OperandEntry::explicit(
            Operand::Memory(
                Memory::new(AddressingMode::PcRelative)
                    .base(rip)
                    .displacement((0x3000i64 - 0x100c) as i64),
            ),
            OperandAccess::ADDRESS_ONLY,
        ));
        code.insert(0x1005, lea);
        let rax = reg("rax", 0, 64);
        let rdi = reg("rdi", 7, 64);
        let mut load = insn(
            0x100c,
            4,
            InstructionSet::X86_64,
            "movsxd",
            ControlFlow::Sequential,
        );
        load.operands.push(x86_reg_operand(rax.clone(), OperandAccess::WRITE));
        load.operands.push(OperandEntry::explicit(
            Operand::Memory(
                Memory::new(AddressingMode::ScaledIndex)
                    .base(rdx.clone())
                    .index(rdi, 4),
            ),
            OperandAccess::READ,
        ));
        code.insert(0x100c, load);
        let mut add = insn(
            0x1010,
            3,
            InstructionSet::X86_64,
            "add",
            ControlFlow::Sequential,
        );
        add.operands
            .push(x86_reg_operand(rax.clone(), OperandAccess::READ_WRITE));
        add.operands.push(x86_reg_operand(rdx, OperandAccess::READ));
        code.insert(0x1010, add);
        let mut jump = insn(
            0x1013,
            2,
            InstructionSet::X86_64,
            "jmp",
            ControlFlow::IndirectBranch {
                target: Target::Indirect,
            },
        );
        jump.operands
            .push(x86_reg_operand(rax, OperandAccess::READ));
        code.insert(0x1013, jump);
        code.insert(
            0x1100,
            insn(0x1100, 1, InstructionSet::X86_64, "ret", ControlFlow::Return),
        );
        code.insert(
            0x3000,
            insn(0x3000, 1, InstructionSet::X86_64, "ret", ControlFlow::Return),
        );
        code.insert(
            0x3010,
            insn(0x3010, 1, InstructionSet::X86_64, "ret", ControlFlow::Return),
        );

        let decode = |address: u64| code.get(&address).cloned();
        let read_memory = |address: u64, len: usize| {
            if address == 0x3000 && len == 4 {
                Some(0x10u32.to_le_bytes().to_vec())
            } else if address == 0x3004 && len == 4 {
                Some(0x10u32.to_le_bytes().to_vec())
            } else {
                None
            }
        };
        let names = BTreeMap::from([(0x1000, "dispatch".to_string())]);
        let result = discover_functions(&[0x1000], &names, decode, read_memory, 100);
        assert_eq!(result.jump_tables.len(), 1);
        let table = &result.jump_tables[0];
        assert_eq!(table.branch, 0x1013);
        assert_eq!(table.table, 0x3000);
        assert!(table.relative);
        assert_eq!(table.entry_size, 4);
        assert_eq!(table.targets, vec![0x3010]);
        let discovered: BTreeSet<u64> = result
            .instructions
            .iter()
            .map(|instruction| address_value(instruction.address))
            .collect();
        assert!(discovered.contains(&0x1100));
        assert!(discovered.contains(&0x3010));
        assert_eq!(result.functions.len(), 1);
        assert_eq!(result.functions[0].name, "dispatch");
        assert_eq!(result.functions[0].start, 0x1000);
    }

    #[test]
    fn unresolved_indirect_branch_stops_without_reading_memory() {
        let mut code = BTreeMap::new();
        code.insert(
            0x1000,
            insn(
                0x1000,
                1,
                InstructionSet::X86_64,
                "ret",
                ControlFlow::Return,
            ),
        );
        let decode = |address: u64| code.get(&address).cloned();
        let mut reads = 0usize;
        let read_memory = |_: u64, _: usize| {
            reads += 1;
            None
        };
        let result = discover_functions(&[0x1000], &BTreeMap::new(), decode, read_memory, 10);
        assert_eq!(reads, 0);
        assert_eq!(result.instructions.len(), 1);
        assert!(result.jump_tables.is_empty());
    }
    fn simple_ret(address: u64) -> Instruction {
        insn(
            address,
            1,
            InstructionSet::X86_64,
            "ret",
            ControlFlow::Return,
        )
    }

    #[test]
    fn conflicting_seed_origins_are_preserved_and_user_boundary_wins() {
        let mut code = BTreeMap::new();
        code.insert(0x1000, simple_ret(0x1000));
        code.insert(0x2000, simple_ret(0x2000));
        let decode = |address: u64| code.get(&address).cloned();
        let read_memory = |_: u64, _: usize| None;
        let names = BTreeMap::from([(0x1000, "main".to_string())]);
        let seeds = [
            DiscoverSeed::new(0x1000, FunctionOrigin::EntryPoint),
            DiscoverSeed::new(0x1000, FunctionOrigin::Symbol),
            DiscoverSeed::new(0x1000, FunctionOrigin::Heuristic),
            DiscoverSeed::new(0x2000, FunctionOrigin::EntryPoint),
            DiscoverSeed::new(0x2000, FunctionOrigin::UserDefined),
        ];
        let result = discover_functions_with_seeds(
            &seeds,
            &names,
            decode,
            read_memory,
            Endian::Little,
            100,
        );
        assert_eq!(result.functions.len(), 2);
        let main = &result.functions[0];
        assert_eq!(main.origin, FunctionOrigin::Symbol);
        assert_eq!(
            main.candidate_origins,
            vec![
                FunctionOrigin::Symbol,
                FunctionOrigin::EntryPoint,
                FunctionOrigin::Heuristic,
            ]
        );
        let user = &result.functions[1];
        assert_eq!(user.origin, FunctionOrigin::UserDefined);
        assert_eq!(
            user.candidate_origins,
            vec![FunctionOrigin::UserDefined, FunctionOrigin::EntryPoint]
        );
    }

    #[test]
    fn user_defined_boundary_splits_a_contiguous_region() {
        let mut code = BTreeMap::new();
        code.insert(
            0x1000,
            insn(
                0x1000,
                4,
                InstructionSet::X86_64,
                "nop",
                ControlFlow::Sequential,
            ),
        );
        code.insert(
            0x1004,
            insn(
                0x1004,
                4,
                InstructionSet::X86_64,
                "nop",
                ControlFlow::Sequential,
            ),
        );
        code.insert(0x1008, simple_ret(0x1008));
        let decode = |address: u64| code.get(&address).cloned();
        let read_memory = |_: u64, _: usize| None;
        let seeds = [
            DiscoverSeed::new(0x1000, FunctionOrigin::EntryPoint),
            DiscoverSeed::new(0x1004, FunctionOrigin::UserDefined),
        ];
        // Only the first seed is rooted; the user boundary arrives as a hint.
        let result = discover_functions_with_seeds(
            &seeds[..1],
            &BTreeMap::new(),
            decode,
            read_memory,
            Endian::Little,
            100,
        );
        assert_eq!(result.functions.len(), 1);
        let mut hints = result.hints.clone();
        hints.add_user_function(0x1004);
        let funcs = identify_functions_with_hints(&result.instructions, &BTreeMap::new(), &hints);
        assert_eq!(funcs.len(), 2);
        assert_eq!(funcs[0].start, 0x1000);
        assert_eq!(funcs[0].end, 0x1000);
        assert_eq!(funcs[1].start, 0x1004);
        assert_eq!(funcs[1].origin, FunctionOrigin::UserDefined);
    }

    #[test]
    fn tail_calls_and_shared_code_do_not_create_misleading_boundaries() {
        let mut code = BTreeMap::new();
        // 0x1000: conditional branch to 0x1010; fallthrough ret at 0x1004.
        code.insert(
            0x1000,
            insn(
                0x1000,
                4,
                InstructionSet::X86_64,
                "jcc",
                ControlFlow::Branch {
                    target: Target::Direct(Address::Virtual(0x1010)),
                    condition: Condition::Conditional,
                },
            ),
        );
        code.insert(0x1004, simple_ret(0x1004));
        // Shared tail target reached from both functions.
        code.insert(0x1010, simple_ret(0x1010));
        // 0x1020: unconditional tail call to 0x2000.
        code.insert(
            0x1020,
            insn(
                0x1020,
                4,
                InstructionSet::X86_64,
                "jmp",
                ControlFlow::Branch {
                    target: Target::Direct(Address::Virtual(0x2000)),
                    condition: Condition::Always,
                },
            ),
        );
        // 0x1030: jumps into shared 0x1010.
        code.insert(
            0x1030,
            insn(
                0x1030,
                4,
                InstructionSet::X86_64,
                "jmp",
                ControlFlow::Branch {
                    target: Target::Direct(Address::Virtual(0x1010)),
                    condition: Condition::Always,
                },
            ),
        );
        code.insert(0x2000, simple_ret(0x2000));
        let decode = |address: u64| code.get(&address).cloned();
        let read_memory = |_: u64, _: usize| None;
        let names = BTreeMap::from([
            (0x1000, "caller".to_string()),
            (0x1020, "tail_caller".to_string()),
            (0x1030, "shared_caller".to_string()),
            (0x2000, "callee".to_string()),
        ]);
        let seeds = [
            DiscoverSeed::new(0x1000, FunctionOrigin::Symbol),
            DiscoverSeed::new(0x1020, FunctionOrigin::Symbol),
            DiscoverSeed::new(0x1030, FunctionOrigin::Symbol),
            DiscoverSeed::new(0x2000, FunctionOrigin::EntryPoint),
        ];
        let result = discover_functions_with_seeds(
            &seeds,
            &names,
            decode,
            read_memory,
            Endian::Little,
            100,
        );
        let starts: Vec<u64> = result.functions.iter().map(|f| f.start).collect();
        assert_eq!(starts, vec![0x1000, 0x1020, 0x1030, 0x2000]);
        // Shared block 0x1010 is code, but not a function boundary.
        assert!(!starts.contains(&0x1010));
        assert!(result.hints.internal_targets.contains(&0x1010));
        // Tail call into an established root does not become an internal target.
        assert!(!result.hints.internal_targets.contains(&0x2000));
    }

    fn arm_reg(index: u16) -> Register {
        Register::new(InstructionSet::Arm, RegisterClass::GeneralPurpose, index, 32)
            .named(format!("r{index}"))
    }

    fn arm_mov_immediate(address: u64, dest: Register, value: i64) -> Instruction {
        insn(address, 4, InstructionSet::Arm, "mov", ControlFlow::Sequential)
            .with_execution_state(ExecutionState::Arm)
            .with_operand(OperandEntry::explicit(
                Operand::Register(dest),
                OperandAccess::WRITE,
            ))
            .with_operand(OperandEntry::explicit(
                Operand::Immediate(Immediate::new(value as i128, 32, false)),
                OperandAccess::READ,
            ))
    }

    fn arm_mov_register(address: u64, dest: Register, source: Register) -> Instruction {
        insn(address, 4, InstructionSet::Arm, "mov", ControlFlow::Sequential)
            .with_execution_state(ExecutionState::Arm)
            .with_operand(OperandEntry::explicit(
                Operand::Register(dest),
                OperandAccess::WRITE,
            ))
            .with_operand(OperandEntry::explicit(
                Operand::Register(source),
                OperandAccess::READ,
            ))
    }

    fn arm_bx(address: u64, target: Register) -> Instruction {
        insn(
            address,
            4,
            InstructionSet::Arm,
            "bx",
            ControlFlow::IndirectBranch {
                target: Target::Indirect,
            },
        )
        .with_execution_state(ExecutionState::Arm)
        .with_state_transition(inst_model::ExecutionStateTransition::Interworking)
        .with_operand(OperandEntry::explicit(
            Operand::Register(target),
            OperandAccess::READ,
        ))
    }

    fn arm_target(address: u64, state: ExecutionState) -> Instruction {
        insn(address, 4, InstructionSet::Arm, "bx", ControlFlow::Return)
            .with_execution_state(state)
    }

    #[test]
    fn indirect_branch_resolves_immediate_target_and_switches_to_thumb() {
        let r0 = arm_reg(0);
        let mut code = BTreeMap::new();
        code.insert(
            (0x1000, ExecutionState::Arm),
            arm_mov_immediate(0x1000, r0.clone(), 0x2001),
        );
        code.insert(
            (0x1004, ExecutionState::Arm),
            arm_bx(0x1004, r0),
        );
        let thumb_target = arm_target(0x2000, ExecutionState::Thumb);
        code.insert((0x2000, ExecutionState::Thumb), thumb_target);
        let mut requested = BTreeSet::new();
        let mut decode = |address: u64, state: ExecutionState, _it: Option<ItState>| {
            requested.insert((address, state));
            code.get(&(address, state)).cloned()
        };
        let read_memory = |_: u64, _: usize| None;
        let seeds = [
            DiscoverSeed::new(0x1000, FunctionOrigin::EntryPoint)
                .with_execution_state(ExecutionState::Arm),
        ];
        let result = discover_functions_with_state(
            &seeds,
            &BTreeMap::new(),
            &mut decode,
            read_memory,
            Endian::Little,
            100,
        );
        let target = result
            .instructions
            .iter()
            .find(|instruction| address_value(instruction.address) == 0x2000)
            .expect("thumb target decoded");
        assert_eq!(target.execution_state, ExecutionState::Thumb);
        assert!(requested.contains(&(0x2000, ExecutionState::Thumb)));
        assert!(!requested.contains(&(0x2000, ExecutionState::Arm)));
    }

    #[test]
    fn indirect_branch_resolves_target_through_register_copy() {
        let r0 = arm_reg(0);
        let r1 = arm_reg(1);
        let mut code = BTreeMap::new();
        code.insert(
            (0x1000, ExecutionState::Arm),
            arm_mov_immediate(0x1000, r1.clone(), 0x2000),
        );
        code.insert(
            (0x1004, ExecutionState::Arm),
            arm_mov_register(0x1004, r0.clone(), r1),
        );
        code.insert(
            (0x1008, ExecutionState::Arm),
            arm_bx(0x1008, r0),
        );
        code.insert(
            (0x2000, ExecutionState::Arm),
            arm_target(0x2000, ExecutionState::Arm),
        );
        let decode = |address: u64, state: ExecutionState, _it: Option<ItState>| {
            code.get(&(address, state)).cloned()
        };
        let read_memory = |_: u64, _: usize| None;
        let seeds = [
            DiscoverSeed::new(0x1000, FunctionOrigin::EntryPoint)
                .with_execution_state(ExecutionState::Arm),
        ];
        let result = discover_functions_with_state(
            &seeds,
            &BTreeMap::new(),
            decode,
            read_memory,
            Endian::Little,
            100,
        );
        let target = result
            .instructions
            .iter()
            .find(|instruction| address_value(instruction.address) == 0x2000)
            .expect("arm target decoded");
        assert_eq!(target.execution_state, ExecutionState::Arm);
    }

}
