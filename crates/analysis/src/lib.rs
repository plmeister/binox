//! Analysis layer over [`inst_model`] instruction facts.
//!
//! Decoded instructions describe *what was decoded*; this crate derives *what
//! it means* for registers, memory, the stack, control flow and data
//! dependencies. Nothing here mutates decoded facts or inspects mnemonic text.
//!
//! Modules:
//! - [`effects`]: per-instruction and sequence register/memory access tracking.
//! - [`stack`]: stack pointer effects and cumulative depth state.
//! - [`mod@cfg`]: basic blocks, control-flow edges and call sites.
//! - [`mod@references`]: address references and cross-reference indexing.
//! - [`dataflow`]: register def-use chains and reaching definitions over the CFG.
//! - [`classification`]: instruction categories and density summaries.
//! - [`functions`]: function identification and call graphs.
//! - [`constants`]: resolved immediates, addresses and branch targets.
//! - [`memory`]: pointer values, stack/global references and structure hints.
//! - [`compare`]: architecture-independent sequence comparison.
//! - [`discovery`]: recursive-descent function discovery and jump tables.
//! - [`diff`]: byte-range comparison and offset translation.
//! - [`execution`]: ARM/Thumb execution-state and IT-state helpers.
//! - [`trace`]: execution-trace coverage over instruction and basic-block counts.
//! - [`summary`]: combined sequence-level analysis results.

pub mod classification;
pub mod compare;
pub mod constants;
pub mod diff;
pub mod discovery;
pub mod functions;
pub mod cfg;
pub mod dataflow;
pub mod effects;
pub mod execution;
pub mod memory;
pub mod references;
pub mod stack;
pub mod summary;
pub mod trace;

pub use classification::{
    Category, CodeDataSummary, DensityBin, InstructionClassification, RegionKind,
    classify_byte_regions, classify_instruction, classify_sequence, code_data_summary,
    density_heatmap,
};
pub use compare::{Comparison, Difference, InstructionShape, compare_sequences, instruction_shape};
pub use constants::{ConstantSource, ResolvedConstant, resolve_constants, resolve_sequence};
pub use memory::{
    Confidence, MemoryAnalysis, MemoryReference, MemoryRegion, PointerArithmetic, PointerFact,
    PointerTarget, PointerValue, StructureAssociation, StructureField, analyze_memory,
};
pub use diff::{ByteChange, ByteChangeKind, diff_bytes, translate_offset};
pub use functions::{Function, FunctionOrigin, CallEdge, CallKind, CallGraph, FunctionCallEdge, FunctionHints, identify_functions, identify_functions_with_names, identify_functions_with_hints, call_edges, function_call_edges, function_containing};
pub use cfg::{
    BasicBlock, BlockId, CallSite, Cfg, Edge, EdgeKind, FunctionCfg, build_cfg,
    build_function_cfgs, group_by_function,
};
pub use dataflow::{
    DataFlow, DefSite, Dependency, UseSite, analyze_dataflow,
    analyze_dataflow_with_cfg,
};
pub use effects::{
    FlowEffects, InstructionAnalysis, MemoryEffects, RegisterEffects, RegisterKey,
    SequenceEffects, analyze_instruction, analyze_sequence, flow_effects, memory_effects,
    register_effects,
};
pub use execution::{
    changes_state, it_state_at, location, locations, next_sequential_state,
    resolve_target_state, state_at,
};
pub use references::{
    Reference, ReferenceKind, Xref, XrefIndex, build_xrefs, referenced_addresses, references,
};
pub use stack::{
    StackAccess, StackDirection, StackEffect, StackState, stack_effect, track_stack,
};
pub use discovery::{
    DiscoverSeed, DiscoveryResult, Endian, JumpTable, discover_functions,
    discover_functions_with_endian, discover_functions_with_seeds,
    discover_functions_with_state,
};
pub use summary::{ProgramSummary, analyze_program, analyze_program_with_hints, analyze_program_with_names};
pub use trace::{
    TraceBlockCoverage, TraceBlockRange, TraceCoverage, TraceData, build_trace_coverage,
};
