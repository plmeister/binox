//! Function identification, naming and call graph.
//!
//! Functions are contiguous runs of instructions split at direct call targets
//! and after terminal instructions (returns, traps, syscalls, unconditional
//! branches) unless the next instruction is an internal conditional-branch
//! target such as a cold block placed after the first return. Names come from
//! method metadata references when present, otherwise from the first
//! instruction address.

mod calls;
mod identify;
mod model;
#[cfg(test)]
mod tests;

pub use calls::{call_edges, function_call_edges, function_containing};
pub use identify::{
    identify_functions, identify_functions_with_hints, identify_functions_with_names,
};
pub use model::{
    CallEdge, CallGraph, CallKind, Function, FunctionCallEdge, FunctionHints, FunctionOrigin,
};
