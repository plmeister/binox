//! Recursive-descent function discovery over common-model instruction facts.
//!
//! Starting from known entry points, the walker decodes only reachable
//! instructions, follows direct branches/calls and resolves common switch/jump
//! table patterns using operand, register and memory facts from
//! [`inst_model`]. No mnemonic strings or architecture-specific opcodes are
//! inspected here; decoding and memory reads are supplied by the caller.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::functions::{Function, FunctionHints, FunctionOrigin, identify_functions_with_hints};
use inst_model::{Address, Condition, ControlFlow, ExecutionState, Instruction, ItState};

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
    /// True when traversal stopped at the instruction budget with reachable
    /// code still undecoded.
    pub truncated: bool,
}

mod indirect;
#[cfg(test)]
mod tests;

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
    discover_functions_with_seeds(
        seeds.as_slice(),
        names,
        decode,
        read_memory,
        endian,
        max_instructions,
    )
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
    let mut truncated = false;

    'roots: while let Some((root, root_state, root_it)) = queue.pop_front() {
        if !processed_roots.insert((root, root_state)) || decoded.contains_key(&(root, root_state))
        {
            continue;
        }
        let mut work: VecDeque<WorkLocation> = VecDeque::from([(root, root_state, root_it)]);
        let mut local_seen: BTreeSet<(u64, ExecutionState)> = BTreeSet::new();
        while let Some((addr, state, it_state)) = work.pop_front() {
            if decoded.len() >= max_instructions {
                truncated = true;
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
                        if let Some(targets) = indirect::resolve_indirect(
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
                        indirect::resolve_indirect(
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
                    if let Some(targets) = indirect::resolve_indirect(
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
    jump_tables
        .dedup_by(|later, earlier| later.branch == earlier.branch && later.table == earlier.table);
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
        truncated,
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
