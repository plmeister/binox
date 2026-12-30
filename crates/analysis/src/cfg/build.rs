//! Basic-block discovery, edge/call-site construction and target normalization.

use std::collections::{BTreeMap, BTreeSet};

use inst_model::analysis::flow_effects;
use inst_model::{Address, ControlFlow, ExecutionState, Instruction, Target};

use super::{BasicBlock, BlockId, CallSite, Cfg, Edge, EdgeKind};

fn is_block_terminator(control_flow: &ControlFlow) -> bool {
    matches!(
        control_flow,
        ControlFlow::Branch { .. }
            | ControlFlow::IndirectBranch { .. }
            | ControlFlow::Return
            | ControlFlow::Trap
            | ControlFlow::Syscall
    )
}

fn resolve_target(instruction: &Instruction, target: Target) -> Option<Address> {
    instruction.resolved_target(target)
}

fn address_with_value(address: Address, value: u64) -> Option<Address> {
    match address {
        Address::Virtual(_) => Some(Address::Virtual(value)),
        Address::FileOffset(_) => Some(Address::FileOffset(value)),
        Address::MethodOffset(_) => u32::try_from(value).ok().map(Address::MethodOffset),
    }
}

fn resolve_state_target(
    instruction: &Instruction,
    target: Target,
) -> Option<(Address, ExecutionState)> {
    let address = resolve_target(instruction, target)?;
    let raw = address_value(address);
    let transition = instruction.state_transition;
    let state = transition.target_state(instruction.execution_state, Some(raw));
    let normalized = transition.normalize_target(raw);
    let address = address_with_value(address, normalized)?;
    Some((address, state))
}

fn offset_address(address: Address, delta: i64) -> Option<Address> {
    match address {
        Address::Virtual(value) => {
            let result = (value as i128).checked_add(delta as i128)?;
            u64::try_from(result).ok().map(Address::Virtual)
        }
        Address::FileOffset(value) => {
            let result = (value as i128).checked_add(delta as i128)?;
            u64::try_from(result).ok().map(Address::FileOffset)
        }
        Address::MethodOffset(value) => {
            let result = (value as i128).checked_add(delta as i128)?;
            let result = u32::try_from(result).ok()?;
            Some(Address::MethodOffset(result))
        }
    }
}

fn push_unique(list: &mut Vec<BlockId>, value: BlockId) {
    if !list.contains(&value) {
        list.push(value);
    }
}

/// Build a control-flow graph from decoded instructions.
///
/// Leaders are the first instruction, fallthrough instructions after block
/// terminators, and in-range direct branch targets. Calls record call sites
/// and keep fallthrough inside the caller's block; they are not treated as
/// intra-procedural successor edges.
pub fn build_cfg(instructions: &[Instruction]) -> Cfg {
    if instructions.is_empty() {
        return Cfg::default();
    }

    let mut address_to_index: BTreeMap<(Address, ExecutionState), usize> = BTreeMap::new();
    let mut address_fallback: BTreeMap<Address, usize> = BTreeMap::new();
    for (index, instruction) in instructions.iter().enumerate() {
        address_to_index
            .entry((instruction.address, instruction.execution_state))
            .or_insert(index);
        address_fallback.entry(instruction.address).or_insert(index);
    }
    let target_index = |address: Address, state: ExecutionState| -> Option<usize> {
        address_to_index
            .get(&(address, state))
            .copied()
            .or_else(|| address_fallback.get(&address).copied())
    };

    let mut leaders = BTreeSet::new();
    leaders.insert(0);
    for index in 1..instructions.len() {
        let previous = &instructions[index - 1];
        let current = &instructions[index];
        // A state or IT-block boundary always starts a new basic block.
        if current.execution_state != previous.execution_state
            || current.it_state != previous.it_state
        {
            leaders.insert(index);
        }
    }
    for (index, instruction) in instructions.iter().enumerate() {
        let flow = flow_effects(instruction);
        if is_block_terminator(&instruction.control_flow) && index + 1 < instructions.len() {
            leaders.insert(index + 1);
        }
        if let Some(flow) = flow
            && !flow.is_call
        {
            for target in flow.branch_targets {
                if let Some((address, state)) = resolve_state_target(instruction, target)
                    && let Some(target_index) = target_index(address, state)
                {
                    leaders.insert(target_index);
                }
            }
        }
    }

    let leader_list: Vec<usize> = leaders.into_iter().collect();
    let mut blocks = Vec::with_capacity(leader_list.len());
    let mut instruction_to_block = vec![0usize; instructions.len()];
    let mut address_to_block = BTreeMap::new();

    for (block_id, &start_index) in leader_list.iter().enumerate() {
        let end_index = leader_list
            .get(block_id + 1)
            .copied()
            .unwrap_or(instructions.len());
        let range = start_index..end_index;
        let first = &instructions[start_index];
        let last = &instructions[end_index - 1];
        let end = offset_address(last.address, last.size as i64).unwrap_or(last.address);

        for (index, slot) in instruction_to_block
            .iter_mut()
            .enumerate()
            .take(range.end)
            .skip(range.start)
        {
            let _ = index;
            *slot = block_id;
        }
        for instruction in &instructions[range.clone()] {
            address_to_block
                .entry((instruction.address, instruction.execution_state))
                .or_insert(block_id);
        }

        blocks.push(BasicBlock {
            id: block_id,
            start: first.address,
            end,
            instructions: range,
            successors: Vec::new(),
            predecessors: Vec::new(),
            has_indirect_successor: false,
            execution_state: first.execution_state,
            it_state: first.it_state,
        });
    }

    let mut calls = Vec::new();
    for (instruction_index, instruction) in instructions.iter().enumerate() {
        let Some(flow) = flow_effects(instruction) else {
            continue;
        };
        if !flow.is_call {
            continue;
        }
        let block_id = instruction_to_block[instruction_index];
        for target in flow.branch_targets {
            let target_block = resolve_state_target(instruction, target).and_then(
                |(address, state)| {
                    address_to_block
                        .get(&(address, state))
                        .copied()
                        .or_else(|| {
                            address_to_block
                                .iter()
                                .find(|((candidate, _), _)| *candidate == address)
                                .map(|(_, block)| *block)
                        })
                },
            );
            calls.push(CallSite {
                block: block_id,
                address: instruction.address,
                target,
                target_block,
            });
        }
    }

    let mut edges = Vec::new();
    let block_states: Vec<ExecutionState> =
        blocks.iter().map(|block| block.execution_state).collect();
    let mut record_edge = |from: BlockId, to: BlockId, kind: EdgeKind| {
        if !edges
            .iter()
            .any(|edge: &Edge| edge.from == from && edge.to == to && edge.kind == kind)
        {
            edges.push(Edge {
                from,
                to,
                kind,
                target_state: block_states.get(to).copied().unwrap_or_default(),
            });
        }
    };

    for block_id in 0..blocks.len() {
        let range = blocks[block_id].instructions.clone();
        let last_index = range.end - 1;
        let instruction = &instructions[last_index];
        let Some(flow) = flow_effects(instruction) else {
            continue;
        };

        if flow.fallthrough && last_index + 1 < instructions.len() {
            record_edge(
                block_id,
                instruction_to_block[last_index + 1],
                EdgeKind::Fallthrough,
            );
        }

        if flow.is_call {
            continue;
        }

        if flow.is_indirect {
            blocks[block_id].has_indirect_successor = true;
        }
        for target in flow.branch_targets {
            if let Some((address, state)) = resolve_state_target(instruction, target)
                && let Some(to) = address_to_block
                    .get(&(address, state))
                    .copied()
                    .or_else(|| {
                        address_to_block
                            .iter()
                            .find(|((candidate, _), _)| *candidate == address)
                            .map(|(_, block)| *block)
                    })
            {
                record_edge(block_id, to, EdgeKind::Branch);
            }
        }
    }

    for edge in &edges {
        push_unique(&mut blocks[edge.from].successors, edge.to);
        push_unique(&mut blocks[edge.to].predecessors, edge.from);
    }

    Cfg {
        blocks,
        edges,
        calls,
        address_to_block,
    }
}

pub(super) fn address_value(address: Address) -> u64 {
    match address {
        Address::Virtual(value) | Address::FileOffset(value) => value,
        Address::MethodOffset(value) => value as u64,
    }
}
