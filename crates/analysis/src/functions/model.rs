//! Public function/call-graph data model and graph query helpers.

use std::collections::{BTreeMap, BTreeSet};

use inst_model::Instruction;

use super::identify::{function_id_at, identify_functions_with_hints};
use super::calls::call_edges;

/// How a function boundary was established.
///
/// Ordered roughly from strongest evidence to weakest; when several sources
/// propose the same start, the highest-confidence origin is reported and all
/// candidates are preserved in [`Function::candidate_origins`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FunctionOrigin {
    UserDefined,
    Symbol,
    Import,
    DebugInfo,
    EntryPoint,
    CallTarget,
    Heuristic,
}

impl FunctionOrigin {
    /// Base confidence (0..=100) for a boundary from this source.
    pub const fn confidence(self) -> u8 {
        match self {
            Self::UserDefined => 100,
            Self::Symbol => 100,
            Self::Import => 95,
            Self::DebugInfo => 90,
            Self::EntryPoint => 85,
            Self::CallTarget => 75,
            Self::Heuristic => 40,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UserDefined => "user-defined",
            Self::Symbol => "symbol",
            Self::Import => "import",
            Self::DebugInfo => "debug-info",
            Self::EntryPoint => "entry-point",
            Self::CallTarget => "call-target",
            Self::Heuristic => "heuristic",
        }
    }
}

/// One function: a contiguous run of instructions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Function {
    /// Sequential id (0, 1, 2, ...), ordered by first instruction address.
    pub id: u64,
    /// Display name: method metadata name when known, otherwise `sub_<addr>`.
    pub name: String,
    /// Address of the first instruction.
    pub start: u64,
    /// Address of the last instruction.
    pub end: u64,
    /// Number of instructions in the function.
    pub instruction_count: usize,
    /// Strongest evidence for this function's start boundary.
    pub origin: FunctionOrigin,
    /// Confidence (0..=100) of the reported boundary.
    pub confidence: u8,
    /// Every distinct origin that proposed this start address, in origin
    /// kind order, so conflicting evidence is not lost.
    pub candidate_origins: Vec<FunctionOrigin>,
}

/// The kind of a call edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallKind {
    /// Target is a direct address.
    Direct,
    /// Target is register/memory indirect.
    Indirect,
    /// Target is a metadata token (managed method reference), not a code address.
    Metadata,
}

/// One call edge from an instruction to its target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallEdge {
    /// Address of the calling instruction.
    pub from: u64,
    /// Resolved direct target, when the edge is direct.
    pub to: Option<u64>,
    pub kind: CallKind,
}

/// A call edge mapped onto function ids.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionCallEdge {
    pub from: u64,
    pub to: Option<u64>,
}

/// Call graph built from an instruction sequence.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CallGraph {
    /// Functions ordered by first instruction address.
    pub functions: Vec<Function>,
    /// Callee function id -> calling function ids (deduplicated, sorted).
    pub callers: BTreeMap<u64, Vec<u64>>,
    /// Caller function id -> callee function ids (deduplicated, sorted).
    pub callees: BTreeMap<u64, Vec<u64>>,
    /// Calls whose target lies outside the analyzed instruction set.
    pub external_calls: Vec<CallEdge>,
}

/// Extra structure discovered before function identification: known entry
/// points and branch targets that belong to an existing function (for example
/// switch/jump-table case labels).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FunctionHints {
    pub starts: BTreeSet<u64>,
    /// Known provenance for start addresses. Addresses present in `starts` but
    /// absent here are treated as entry-point hints for backwards
    /// compatibility.
    pub origins: BTreeMap<u64, BTreeSet<FunctionOrigin>>,
    pub internal_targets: BTreeSet<u64>,
    /// Split functions at address holes in the instruction list (recursive
    /// discovery omits unreachable data between functions).
    pub split_gaps: bool,
}

impl FunctionHints {
    /// Register a function start with its provenance. Multiple origins for the
    /// same address are preserved in the resulting function's candidates.
    pub fn add_function(&mut self, address: u64, origin: FunctionOrigin) {
        self.starts.insert(address);
        self.origins.entry(address).or_default().insert(origin);
    }

    /// Record a user-defined function boundary. User boundaries outrank every
    /// heuristic source when the same start also has inferred evidence.
    pub fn add_user_function(&mut self, address: u64) {
        self.add_function(address, FunctionOrigin::UserDefined);
    }
}

impl CallGraph {
    /// Build the function list and call graph from decoded instructions.
    pub fn build(instructions: &[Instruction]) -> Self {
        Self::build_with_names(instructions, &BTreeMap::new())
    }

    /// Build the function list and call graph, naming functions from an
    /// address -> symbol map where metadata does not supply a name.
    pub fn build_with_names(
        instructions: &[Instruction],
        names: &BTreeMap<u64, String>,
    ) -> Self {
        Self::build_with_hints(instructions, names, &FunctionHints::default())
    }

    /// Build the function list and call graph using discovery hints.
    pub fn build_with_hints(
        instructions: &[Instruction],
        names: &BTreeMap<u64, String>,
        hints: &FunctionHints,
    ) -> Self {
        let functions = identify_functions_with_hints(instructions, names, hints);
        let mut callers: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
        let mut callees: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
        let mut external_calls = Vec::new();
        for edge in call_edges(instructions) {
            let Some(from) = function_id_at(&functions, edge.from) else {
                continue;
            };
            if edge.kind == CallKind::Metadata {
                external_calls.push(edge);
                continue;
            }
            match edge.to.and_then(|to| function_id_at(&functions, to)) {
                Some(to) => {
                    callees.entry(from).or_default().insert(to);
                    callers.entry(to).or_default().insert(from);
                }
                None => {
                    if edge.to.is_some() || edge.kind == CallKind::Indirect {
                        external_calls.push(edge);
                    }
                }
            }
        }
        Self {
            functions,
            callers: callers
                .into_iter()
                .map(|(k, v)| (k, v.into_iter().collect()))
                .collect(),
            callees: callees
                .into_iter()
                .map(|(k, v)| (k, v.into_iter().collect()))
                .collect(),
            external_calls,
        }
    }

    /// Function ids called by `function_id`.
    pub fn callees_of(&self, function_id: u64) -> &[u64] {
        self.callees.get(&function_id).map_or(&[], Vec::as_slice)
    }

    /// Function ids that call `function_id`.
    pub fn callers_of(&self, function_id: u64) -> &[u64] {
        self.callers.get(&function_id).map_or(&[], Vec::as_slice)
    }

    /// Look up a function by its start address.
    pub fn function_by_address(&self, address: u64) -> Option<&Function> {
        self.functions
            .iter()
            .find(|f| address >= f.start && address <= f.end)
    }
}
