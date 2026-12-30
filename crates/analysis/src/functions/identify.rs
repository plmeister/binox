//! Function boundary identification, naming and provenance.

use std::collections::{BTreeMap, BTreeSet};

use inst_model::{Address, ControlFlow, Instruction, Operand};

use super::model::{Function, FunctionHints, FunctionOrigin};

fn is_terminal(instruction: &Instruction) -> bool {
    match &instruction.control_flow {
        ControlFlow::Return | ControlFlow::Trap | ControlFlow::Syscall => true,
        ControlFlow::Branch { condition, .. } => *condition == inst_model::Condition::Always,
        _ => false,
    }
}

/// Direct call target: only calls (and method metadata) introduce function
/// entries. Branch targets are usually internal basic blocks of the same
/// function and must not split it.
fn direct_call_target(instruction: &Instruction) -> Option<u64> {
    if let ControlFlow::Call { target } = &instruction.control_flow {
        return instruction.resolved_target(*target).map(address_of_value);
    }
    None
}

pub(super) fn address_of_value(address: Address) -> u64 {
    match address {
        Address::Virtual(v) | Address::FileOffset(v) => v,
        Address::MethodOffset(v) => v as u64,
    }
}

pub(super) fn address_of(instruction: &Instruction) -> u64 {
    address_of_value(instruction.address)
}

fn target_addresses(instructions: &[Instruction]) -> BTreeSet<u64> {
    let mut out = BTreeSet::new();
    for instruction in instructions {
        if let Some(address) = direct_call_target(instruction) {
            out.insert(address);
        }
    }
    out
}

/// Addresses targeted by conditional branches. These remain part of the
/// current function even when they land after an early `ret` (cold blocks).
fn conditional_branch_targets(instructions: &[Instruction]) -> BTreeSet<u64> {
    let mut out = BTreeSet::new();
    for instruction in instructions {
        if let ControlFlow::Branch { target, condition } = &instruction.control_flow
            && *condition != inst_model::Condition::Always
            && let Some(address) = instruction.resolved_target(*target)
        {
            out.insert(address_of_value(address));
        }
    }
    out
}

/// Method name carried by a metadata reference at or near a function start,
/// then a symbol-table name at the start address, else `sub_<addr>`.
fn function_name(
    slice: &[Instruction],
    start: u64,
    names: &BTreeMap<u64, String>,
) -> String {
    if let Some(name) = names.get(&start) {
        return name.clone();
    }
    for instruction in slice {
        for entry in &instruction.operands {
            if let Operand::MetadataRef(meta) = &entry.operand
                && let Some(name) = &meta.name
            {
                return name.to_string();
            }
        }
    }
    format!("sub_{start:x}")
}

pub(super) fn function_id_at(functions: &[Function], address: u64) -> Option<u64> {
    functions
        .iter()
        .find(|f| address >= f.start && address <= f.end)
        .map(|f| f.id)
}

/// Identify functions in a decoded instruction sequence.
pub fn identify_functions(instructions: &[Instruction]) -> Vec<Function> {
    identify_functions_with_names(instructions, &BTreeMap::new())
}

/// Identify functions, applying symbol names at function start addresses.
pub fn identify_functions_with_names(
    instructions: &[Instruction],
    names: &BTreeMap<u64, String>,
) -> Vec<Function> {
    identify_functions_with_hints(instructions, names, &FunctionHints::default())
}

fn function_provenance(
    start: u64,
    names: &BTreeMap<u64, String>,
    hints: &FunctionHints,
    call_targets: &BTreeSet<u64>,
) -> (FunctionOrigin, u8, Vec<FunctionOrigin>) {
    let mut candidates = BTreeSet::new();
    if names.contains_key(&start) {
        candidates.insert(FunctionOrigin::Symbol);
    }
    if let Some(origins) = hints.origins.get(&start) {
        candidates.extend(origins.iter().copied());
    }
    if hints.starts.contains(&start) && hints.origins.get(&start).is_none() {
        candidates.insert(FunctionOrigin::EntryPoint);
    }
    if call_targets.contains(&start) {
        candidates.insert(FunctionOrigin::CallTarget);
    }
    if candidates.is_empty() {
        candidates.insert(FunctionOrigin::Heuristic);
    }
    let chosen = candidates
        .iter()
        .copied()
        .max_by_key(|origin| (origin.confidence(), std::cmp::Reverse(*origin)))
        .unwrap_or(FunctionOrigin::Heuristic);
    (
        chosen,
        chosen.confidence(),
        candidates.into_iter().collect(),
    )
}

/// Identify functions with explicit discovery hints for entry points and
/// intra-function branch targets.
pub fn identify_functions_with_hints(
    instructions: &[Instruction],
    names: &BTreeMap<u64, String>,
    hints: &FunctionHints,
) -> Vec<Function> {
    if instructions.is_empty() {
        return Vec::new();
    }
    let call_targets = target_addresses(instructions);
    let mut branch_targets = conditional_branch_targets(instructions);
    branch_targets.extend(hints.internal_targets.iter().copied());
    let mut starts: Vec<usize> = vec![0];
    for index in 1..instructions.len() {
        let current = &instructions[index];
        let address = address_of(current);
        let previous = &instructions[index - 1];
        // A hole between decoded instructions (data or unreachable padding)
        // always separates functions.
        let previous_end = address_of(previous).saturating_add(previous.size as u64);
        let gap = hints.split_gaps && address > previous_end && !branch_targets.contains(&address);
        // Runs of traps are padding between functions (e.g. Go's `int3`),
        // not separate one-instruction functions.
        let padding_run = matches!(previous.control_flow, ControlFlow::Trap)
            && matches!(current.control_flow, ControlFlow::Trap);
        let after_terminal = is_terminal(previous)
            && !branch_targets.contains(&address)
            && !padding_run;
        // Imported function symbols and discovered roots delimit functions
        // even without calls.
        let symbol_boundary = names.contains_key(&address) || hints.starts.contains(&address);
        if call_targets.contains(&address) || after_terminal || symbol_boundary || gap {
            starts.push(index);
        }
    }
    let mut out = Vec::new();
    for i in 0..starts.len() {
        let start_idx = starts[i];
        let end_idx = if i + 1 < starts.len() {
            starts[i + 1]
        } else {
            instructions.len()
        };
        let slice = &instructions[start_idx..end_idx];
        if slice.is_empty() {
            continue;
        }
        let start = address_of(slice.first().unwrap());
        let (origin, confidence, candidate_origins) =
            function_provenance(start, names, hints, &call_targets);
        out.push(Function {
            id: i as u64,
            name: function_name(slice, start, names),
            start,
            end: address_of(slice.last().unwrap()),
            instruction_count: slice.len(),
            origin,
            confidence,
            candidate_origins,
        });
    }
    out
}
