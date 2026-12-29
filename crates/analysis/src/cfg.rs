//! Control-flow graph construction over decoded instruction facts.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use inst_model::analysis::flow_effects;
use inst_model::{
    Address, ControlFlow, ExecutionState, Instruction, ItState, Target,
};

pub type BlockId = usize;

/// One maximal basic block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BasicBlock {
    pub id: BlockId,
    pub start: Address,
    pub end: Address,
    /// Instruction indices in the source slice.
    pub instructions: Range<usize>,
    /// Intra-procedural successor blocks (fallthrough/branch).
    pub successors: Vec<BlockId>,
    pub predecessors: Vec<BlockId>,
    /// True when the block ends in an indirect branch whose targets are not
    /// statically enumerable.
    pub has_indirect_successor: bool,
    /// Execution state (ARM/Thumb) of the block's first instruction.
    pub execution_state: ExecutionState,
    /// IT-block state applying to the block's first instruction, if any.
    pub it_state: Option<ItState>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EdgeKind {
    Fallthrough,
    Branch,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Edge {
    pub from: BlockId,
    pub to: BlockId,
    pub kind: EdgeKind,
    /// Execution state of the target block (supports mixed ARM/Thumb CFGs).
    pub target_state: ExecutionState,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallSite {
    pub block: BlockId,
    pub address: Address,
    pub target: Target,
    /// Block for a direct call target when it falls inside the analyzed range.
    pub target_block: Option<BlockId>,
}

/// Control-flow graph over a sequence of instructions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cfg {
    pub blocks: Vec<BasicBlock>,
    pub edges: Vec<Edge>,
    pub calls: Vec<CallSite>,
    address_to_block: BTreeMap<(Address, ExecutionState), BlockId>,
}

impl Cfg {
    /// Block containing the instruction at `address` (the first state, when
    /// overlapping alternatives share an address).
    pub fn block_for_address(&self, address: Address) -> Option<BlockId> {
        self.address_to_block
            .iter()
            .find(|((candidate, _), _)| *candidate == address)
            .map(|(_, block)| *block)
    }

    /// Block containing the instruction at an exact address and state.
    pub fn block_for_location(&self, address: Address, state: ExecutionState) -> Option<BlockId> {
        self.address_to_block.get(&(address, state)).copied()
    }

    pub fn successors(&self, block: BlockId) -> &[BlockId] {
        self.blocks
            .get(block)
            .map_or(&[], |block| block.successors.as_slice())
    }

    pub fn predecessors(&self, block: BlockId) -> &[BlockId] {
        self.blocks
            .get(block)
            .map_or(&[], |block| block.predecessors.as_slice())
    }

    pub fn edges_of(&self, block: BlockId) -> impl Iterator<Item = &Edge> {
        self.edges.iter().filter(move |edge| edge.from == block)
    }

    /// Execution state of the block containing `address`.
    pub fn state_at(&self, address: Address) -> Option<ExecutionState> {
        self.block_for_address(address)
            .and_then(|block| self.blocks.get(block))
            .map(|block| block.execution_state)
    }
}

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


/// A function-level slice of a [`Cfg`]: blocks and intra-procedural edges that
/// belong to one identified function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionCfg {
    /// Function id from [`crate::functions::identify_functions`].
    pub function_id: u64,
    /// Function display name.
    pub name: String,
    /// Blocks belonging to this function, in address order.
    pub blocks: Vec<BlockId>,
    /// Intra-function edges (both endpoints in `blocks`).
    pub edges: Vec<Edge>,
    /// Call sites originating in this function.
    pub calls: Vec<CallSite>,
}

/// Group a CFG's blocks into function-granularity CFGs.
///
/// Blocks are assigned to identified functions by their start address. Edges
/// crossing function boundaries are dropped from the per-function edge lists
/// so each function's successors/predecessors stay intra-procedural.
pub fn group_by_function(instructions: &[Instruction], cfg: &Cfg) -> Vec<FunctionCfg> {
    use crate::functions::identify_functions;

    let functions = identify_functions(instructions);
    let mut out: Vec<FunctionCfg> = functions
        .iter()
        .map(|function| FunctionCfg {
            function_id: function.id,
            name: function.name.clone(),
            blocks: Vec::new(),
            edges: Vec::new(),
            calls: Vec::new(),
        })
        .collect();

    let mut block_to_function: BTreeMap<BlockId, usize> = BTreeMap::new();
    for block in &cfg.blocks {
        let address = address_value(block.start);
        let function_index = functions
            .iter()
            .position(|f| address >= f.start && address <= f.end)
            .unwrap_or(usize::MAX);
        if function_index < out.len() {
            out[function_index].blocks.push(block.id);
            block_to_function.insert(block.id, function_index);
        }
    }

    for edge in &cfg.edges {
        if let (Some(&from), Some(&to)) = (
            block_to_function.get(&edge.from),
            block_to_function.get(&edge.to),
        ) && from == to
        {
            out[from].edges.push(edge.clone());
        }
    }

    for call in &cfg.calls {
        if let Some(&function_index) = block_to_function.get(&call.block) {
            out[function_index].calls.push(call.clone());
        }
    }

    out
}

/// Build function-granularity CFGs directly from decoded instructions.
pub fn build_function_cfgs(instructions: &[Instruction]) -> Vec<FunctionCfg> {
    let cfg = build_cfg(instructions);
    group_by_function(instructions, &cfg)
}

fn address_value(address: Address) -> u64 {
    match address {
        Address::Virtual(value) | Address::FileOffset(value) => value,
        Address::MethodOffset(value) => value as u64,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use inst_model::{Condition, InstructionSet};

    fn insn(address: u64, size: u8, control_flow: ControlFlow) -> Instruction {
        Instruction::new(Address::Virtual(address), size, InstructionSet::X86_64, "op", 0)
            .with_control_flow(control_flow)
    }

    #[test]
    fn builds_blocks_edges_and_predecessors_for_conditional_branch() {
        let instructions = vec![
            insn(0x1000, 4, ControlFlow::Sequential),
            insn(
                0x1004,
                2,
                ControlFlow::Branch {
                    target: Target::Direct(Address::Virtual(0x100C)),
                    condition: Condition::Conditional,
                },
            ),
            insn(0x1006, 2, ControlFlow::Sequential),
            insn(0x100C, 1, ControlFlow::Return),
        ];
        let cfg = build_cfg(&instructions);

        assert_eq!(cfg.blocks.len(), 3);
        assert_eq!(cfg.blocks[0].instructions, 0..2);
        assert_eq!(cfg.blocks[1].instructions, 2..3);
        assert_eq!(cfg.blocks[2].instructions, 3..4);
        assert_eq!(cfg.blocks[0].successors, vec![1, 2]);
        assert_eq!(cfg.blocks[1].successors, vec![2]);
        assert_eq!(cfg.blocks[2].predecessors, vec![0, 1]);
        assert!(cfg.blocks[2].successors.is_empty());

        let kinds: Vec<EdgeKind> = cfg.edges_of(0).map(|edge| edge.kind).collect();
        assert_eq!(kinds, vec![EdgeKind::Fallthrough, EdgeKind::Branch]);
        assert_eq!(cfg.block_for_address(Address::Virtual(0x1006)), Some(1));
    }

    #[test]
    fn unconditional_branch_has_no_fallthrough_edge_or_successor() {
        let instructions = vec![
            insn(
                0x1000,
                2,
                ControlFlow::Branch {
                    target: Target::Direct(Address::Virtual(0x1008)),
                    condition: Condition::Always,
                },
            ),
            insn(0x1002, 1, ControlFlow::Return),
            insn(0x1008, 1, ControlFlow::Return),
        ];
        let cfg = build_cfg(&instructions);
        assert_eq!(cfg.blocks.len(), 3);
        assert_eq!(cfg.blocks[0].successors, vec![2]);
        assert!(cfg.blocks[0].predecessors.is_empty());
        assert_eq!(cfg.blocks[1].predecessors, Vec::<BlockId>::new());
        assert_eq!(cfg.blocks[2].predecessors, vec![0]);
    }

    #[test]
    fn call_sites_keep_fallthrough_and_resolve_in_range_target() {
        let instructions = vec![
            insn(
                0x1000,
                5,
                ControlFlow::Call {
                    target: Target::Direct(Address::Virtual(0x1008)),
                },
            ),
            insn(0x1005, 1, ControlFlow::Return),
            insn(0x1008, 1, ControlFlow::Return),
        ];
        let cfg = build_cfg(&instructions);
        assert_eq!(cfg.calls.len(), 1);
        assert_eq!(cfg.calls[0].block, 0);
        assert_eq!(cfg.calls[0].target_block, Some(1));
        assert_eq!(cfg.blocks[0].instructions, 0..2);
        assert_eq!(cfg.blocks[1].instructions, 2..3);
        assert!(cfg.blocks[0].successors.is_empty());
    }

    #[test]
    fn indirect_branch_is_marked_without_static_successor() {
        let instructions = vec![
            insn(0x1000, 2, ControlFlow::IndirectBranch { target: Target::Indirect }),
            insn(0x1002, 0, ControlFlow::Sequential),
        ];
        let cfg = build_cfg(&instructions);
        assert!(cfg.blocks[0].has_indirect_successor);
        assert!(cfg.blocks[0].successors.is_empty());
    }

    #[test]
    fn groups_blocks_into_function_cfgs() {
        // call at 0x1000, ret at 0x1002; second function at 0x2000.
        let instructions = vec![
            insn(
                0x1000,
                2,
                ControlFlow::Call {
                    target: Target::Direct(Address::Virtual(0x2000)),
                },
            ),
            insn(0x1002, 1, ControlFlow::Return),
            insn(0x2000, 1, ControlFlow::Return),
        ];
        let cfgs = build_function_cfgs(&instructions);
        assert_eq!(cfgs.len(), 2);
        assert_eq!(cfgs[0].name, "sub_1000");
        assert_eq!(cfgs[0].calls.len(), 1);
        assert!(!cfgs[0].blocks.is_empty());
        assert!(!cfgs[1].blocks.is_empty());
        // No intra-function edges cross call boundaries.
        assert_eq!(cfgs[0].edges.len(), 0);
        assert_eq!(cfgs[1].edges.len(), 0);
    }
    #[test]
    fn relative_targets_resolve_from_instruction_end_and_match_direct() {
        use inst_model::{Address, InstructionSet, Target};
        let relative = Instruction::new(Address::Virtual(0x1000), 2, InstructionSet::X86_64, "jmp", 0)
            .with_control_flow(ControlFlow::Branch {
                target: Target::Relative(3),
                condition: Condition::Always,
            });
        let direct = Instruction::new(Address::Virtual(0x1002), 2, InstructionSet::X86_64, "jmp", 0)
            .with_control_flow(ControlFlow::Branch {
                target: Target::Direct(Address::Virtual(0x1005)),
                condition: Condition::Always,
            });
        let target = insn(0x1005, 1, ControlFlow::Return);
        let cfg_rel = build_cfg(&[relative, target.clone()]);
        let cfg_direct = build_cfg(&[direct, target]);
        assert_eq!(cfg_rel.blocks.len(), 2);
        assert_eq!(cfg_rel.blocks[0].successors, vec![1]);
        assert_eq!(cfg_rel.edges, cfg_direct.edges);
        assert_eq!(cfg_rel.blocks[0].successors, cfg_direct.blocks[0].successors);

        // Backward branch relative to the end of a longer instruction.
        let back = Instruction::new(Address::Virtual(0x1005), 5, InstructionSet::X86_64, "jmp", 0)
            .with_control_flow(ControlFlow::Branch {
                target: Target::Relative(-0x0A),
                condition: Condition::Always,
            });
        let head = insn(0x1000, 1, ControlFlow::Sequential);
        let cfg = build_cfg(&[head, back]);
        assert_eq!(cfg.blocks.len(), 1);
        assert_eq!(cfg.blocks[0].successors, vec![0]);

        let call = Instruction::new(Address::Virtual(0x2000), 3, InstructionSet::X86_64, "call", 0)
            .with_control_flow(ControlFlow::Call {
                target: Target::Relative(0x0D),
            });
        let callee = insn(0x2010, 1, ControlFlow::Return);
        let cfg = build_cfg(&[call, callee]);
        assert_eq!(cfg.calls.len(), 1);
        assert_eq!(cfg.calls[0].target_block, Some(0));
    }

    #[test]
    fn splits_blocks_on_execution_state_and_records_edge_target_state() {
        use inst_model::{ExecutionState, ExecutionStateTransition};
        let arm_branch = Instruction::new(
            Address::Virtual(0x1000),
            4,
            InstructionSet::Arm,
            "blx",
            0,
        )
        .with_execution_state(ExecutionState::Arm)
        .with_state_transition(ExecutionStateTransition::SwitchTo(ExecutionState::Thumb))
        .with_control_flow(ControlFlow::Branch {
            target: Target::Direct(Address::Virtual(0x2000)),
            condition: Condition::Always,
        });
        let thumb_target = Instruction::new(
            Address::Virtual(0x2000),
            2,
            InstructionSet::Thumb,
            "bx",
            0,
        )
        .with_execution_state(ExecutionState::Thumb)
        .with_control_flow(ControlFlow::Return);
        let cfg = build_cfg(&[arm_branch.clone(), thumb_target.clone()]);
        assert_eq!(cfg.blocks.len(), 2);
        assert_eq!(cfg.blocks[0].execution_state, ExecutionState::Arm);
        assert_eq!(cfg.blocks[1].execution_state, ExecutionState::Thumb);
        assert_eq!(cfg.blocks[0].successors, vec![1]);
        assert_eq!(cfg.edges.len(), 1);
        assert_eq!(cfg.edges[0].target_state, ExecutionState::Thumb);

        // Adjacent instructions with different states always split blocks.
        let mut next_thumb = thumb_target;
        next_thumb.address = Address::Virtual(0x1004);
        let cfg = build_cfg(&[arm_branch, next_thumb]);
        assert_eq!(cfg.blocks.len(), 2);
        assert_eq!(cfg.blocks[0].execution_state, ExecutionState::Arm);
        assert_eq!(cfg.blocks[1].execution_state, ExecutionState::Thumb);
    }

    #[test]
    fn splits_blocks_across_thumb_it_state_changes() {
        use inst_model::{ArmCondition, ExecutionState, ItState};
        let it = ItState::new(ArmCondition::Eq, 0b1000);
        let it_insn = Instruction::new(
            Address::Virtual(0x1000),
            2,
            InstructionSet::Thumb,
            "it",
            0,
        )
        .with_execution_state(ExecutionState::Thumb)
        .with_it_state_set(Some(it));
        let conditional = Instruction::new(
            Address::Virtual(0x1002),
            2,
            InstructionSet::Thumb,
            "movs",
            2,
        )
        .with_execution_state(ExecutionState::Thumb)
        .with_it_state(Some(it));
        let outside = Instruction::new(
            Address::Virtual(0x1004),
            2,
            InstructionSet::Thumb,
            "bx",
            4,
        )
        .with_execution_state(ExecutionState::Thumb)
        .with_control_flow(ControlFlow::Return);
        let cfg = build_cfg(&[it_insn, conditional, outside]);
        assert_eq!(cfg.blocks.len(), 3);
        assert_eq!(cfg.blocks[0].it_state, None);
        assert_eq!(cfg.blocks[1].it_state, Some(it));
        assert_eq!(cfg.blocks[2].it_state, None);
        assert_eq!(cfg.blocks[0].successors, vec![1]);
        assert_eq!(cfg.blocks[1].successors, vec![2]);
    }
}
