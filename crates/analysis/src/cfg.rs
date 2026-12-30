//! Control-flow graph construction over decoded instruction facts.

use std::collections::BTreeMap;
use std::ops::Range;

use inst_model::{Address, ExecutionState, ItState, Target};

mod build;
mod group;
#[cfg(test)]
mod tests;

pub use build::build_cfg;
pub use group::{FunctionCfg, build_function_cfgs, group_by_function};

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
