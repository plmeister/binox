//! Function-granularity grouping of CFG blocks, edges and call sites.

use std::collections::BTreeMap;

use inst_model::Instruction;

use super::build::{address_value, build_cfg};
use super::{BlockId, CallSite, Cfg, Edge};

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
