//! Analysis layer over [`inst_model`] instruction facts.
//!
//! Decoded instructions describe *what was decoded*; this crate derives *what
//! it means* for registers, memory, the stack, control flow and data
//! dependencies. Nothing here mutates decoded facts or inspects mnemonic text.
//!
//! Modules:
//! - [`effects`]: per-instruction and sequence register/memory access tracking.
//! - [`stack`]: stack pointer effects and cumulative depth state.
//! - [`cfg`]: basic blocks, control-flow edges and call sites.
//! - [`references`]: address references and cross-reference indexing.
//! - [`dataflow`]: register def-use chains and reaching definitions over the CFG.

pub mod classification;
pub mod functions;
pub mod cfg;
pub mod dataflow;
pub mod effects;
pub mod references;
pub mod stack;

pub use classification::{Category, InstructionClassification, classify_instruction, classify_sequence};
pub use functions::{Function, CallEdge, CallKind, FunctionCallEdge, identify_functions, call_edges, function_call_edges, function_containing};
pub use cfg::{BasicBlock, BlockId, CallSite, Cfg, Edge, EdgeKind, build_cfg};
pub use dataflow::{
    DataFlow, DefSite, Dependency, UseSite, analyze_dataflow,
    analyze_dataflow_with_cfg,
};
pub use effects::{
    FlowEffects, InstructionAnalysis, MemoryEffects, RegisterEffects, RegisterKey,
    SequenceEffects, analyze_instruction, analyze_sequence, flow_effects, memory_effects,
    register_effects,
};
pub use references::{
    Reference, ReferenceKind, Xref, XrefIndex, build_xrefs, referenced_addresses, references,
};
pub use stack::{
    StackAccess, StackDirection, StackEffect, StackState, stack_effect, track_stack,
};
