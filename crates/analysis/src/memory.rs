//! Memory and pointer analysis (BIN-016).
//!
//! Tracks pointer values through registers over the CFG, classifies memory
//! references as stack-frame slots or global/static addresses, records pointer
//! arithmetic and groups repeated base-relative accesses into probable
//! structure field layouts.
//!
//! Everything here is derived from common-model facts: operand kinds, access
//! flags, addressing modes, `DataOperation` and control-flow/CFG edges. No
//! mnemonic strings or architecture-specific pattern tables are inspected.
//!
//! Every result carries [`Confidence`] so proven facts (for example an address
//! formed by PC-relative `AddressOf`, a stack pointer plus a known displacement)
//! are kept distinct from heuristic guesses (for example a raw immediate used
//! as a base pointer).

use std::collections::BTreeMap;

use inst_model::{Address, DataOperation, Immediate, Instruction, OperandAccess, Register};

use crate::cfg::{build_cfg, group_by_function};
use crate::effects::RegisterKey;

mod interpret;
mod resolve;
#[cfg(test)]
mod tests;

/// How strongly a memory/pointer fact is established.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Confidence {
    /// Derived directly from common-model address/stack facts.
    Proven,
    /// A plausible interpretation of an otherwise untyped value (for example a
    /// raw immediate used as a pointer).
    Heuristic,
    /// The value could not be resolved.
    Unresolved,
}

impl Confidence {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Proven => "proven",
            Self::Heuristic => "heuristic",
            Self::Unresolved => "unresolved",
        }
    }

    pub const fn is_proven(self) -> bool {
        matches!(self, Self::Proven)
    }
}

/// Symbolic location a register pointer refers to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PointerTarget {
    /// Stack address at a byte offset from the function-entry stack pointer.
    Stack { offset: i64 },
    /// Absolute/virtual global or static address.
    Global { address: u64 },
}

impl PointerTarget {
    pub const fn stack(offset: i64) -> Self {
        Self::Stack { offset }
    }

    pub const fn global(address: u64) -> Self {
        Self::Global { address }
    }

    pub fn adjusted(self, delta: i64) -> Self {
        match self {
            Self::Stack { offset } => Self::Stack {
                offset: offset.saturating_add(delta),
            },
            Self::Global { address } => {
                let result = if delta >= 0 {
                    address.wrapping_add(delta as u64)
                } else {
                    address.wrapping_sub(delta.unsigned_abs())
                };
                Self::Global { address: result }
            }
        }
    }
}

/// Pointer value held in a register.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PointerValue {
    pub target: PointerTarget,
    pub confidence: Confidence,
}

/// Classification of a memory operand's effective address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MemoryRegion {
    /// Stack slot at an offset from the function-entry stack pointer.
    Stack { offset: i64 },
    /// Exact global/static address.
    Global { address: u64 },
    /// Base pointer plus fixed offset plus an unresolved variable index.
    Indexed { base: PointerTarget, offset: i64 },
    /// Address could not be resolved from model facts.
    Unknown,
}

/// One classified memory operand access.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoryReference {
    /// Index into the analyzed instruction slice.
    pub instruction: usize,
    /// Instruction address.
    pub address: u64,
    pub function_id: u64,
    pub function_name: String,
    pub access: OperandAccess,
    pub region: MemoryRegion,
    pub confidence: Confidence,
    /// Tracked pointer in the base register before displacement/indexing.
    pub base_pointer: Option<PointerValue>,
    /// Constant displacement encoded by the operand.
    pub displacement: i64,
    /// True when the memory operand has an index register.
    pub indexed: bool,
}

/// A known pointer value assigned to a register by an instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PointerFact {
    pub instruction: usize,
    pub address: u64,
    pub function_id: u64,
    pub register: String,
    pub operation: DataOperation,
    pub value: PointerValue,
}

/// A pointer offset/address-formation pattern.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PointerArithmetic {
    pub instruction: usize,
    pub address: u64,
    pub function_id: u64,
    pub register: String,
    pub operation: DataOperation,
    /// Input pointer value.
    pub input: PointerValue,
    /// Signed byte adjustment applied to the input, when exact.
    pub offset: Option<i64>,
    /// Resulting pointer value when the adjustment was exact.
    pub result: Option<PointerValue>,
    pub confidence: Confidence,
}

/// One field-like offset associated with a base pointer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StructureField {
    /// Offset from the base pointer value.
    pub offset: i64,
    pub instruction_indices: Vec<usize>,
    pub addresses: Vec<u64>,
}

/// Grouped accesses through a common base pointer, suggesting a structure
/// layout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StructureAssociation {
    pub function_id: u64,
    pub function_name: String,
    /// Base pointer the offsets are relative to.
    pub base: PointerTarget,
    pub confidence: Confidence,
    pub fields: Vec<StructureField>,
}

/// Complete memory/pointer analysis result for an instruction sequence.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MemoryAnalysis {
    pub references: Vec<MemoryReference>,
    pub pointers: Vec<PointerFact>,
    pub arithmetic: Vec<PointerArithmetic>,
    pub structures: Vec<StructureAssociation>,
}

impl MemoryAnalysis {
    /// Memory references for one instruction index.
    pub fn references_for(&self, instruction: usize) -> Vec<&MemoryReference> {
        self.references
            .iter()
            .filter(|reference| reference.instruction == instruction)
            .collect()
    }

    /// Pointer facts produced by one instruction index.
    pub fn pointers_for(&self, instruction: usize) -> Vec<&PointerFact> {
        self.pointers
            .iter()
            .filter(|fact| fact.instruction == instruction)
            .collect()
    }

    /// Pointer arithmetic patterns for one instruction index.
    pub fn arithmetic_for(&self, instruction: usize) -> Vec<&PointerArithmetic> {
        self.arithmetic
            .iter()
            .filter(|pattern| pattern.instruction == instruction)
            .collect()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ValueState {
    pointer: Option<PointerValue>,
    constant: Option<i64>,
}

impl ValueState {
    fn is_empty(&self) -> bool {
        self.pointer.is_none() && self.constant.is_none()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct State {
    registers: BTreeMap<RegisterKey, ValueState>,
    stack_depth: Option<i64>,
}

impl State {
    fn initial(sp_key: Option<RegisterKey>) -> Self {
        let mut registers = BTreeMap::new();
        if let Some(key) = sp_key {
            registers.insert(
                key,
                ValueState {
                    pointer: Some(PointerValue {
                        target: PointerTarget::Stack { offset: 0 },
                        confidence: Confidence::Proven,
                    }),
                    constant: None,
                },
            );
        }
        Self {
            registers,
            stack_depth: Some(0),
        }
    }

    fn join(&self, other: &Self) -> Self {
        let mut registers = BTreeMap::new();
        for (key, value) in &self.registers {
            if other.registers.get(key) == Some(value) {
                registers.insert(*key, value.clone());
            }
        }
        let stack_depth = (self.stack_depth == other.stack_depth)
            .then_some(self.stack_depth)
            .flatten();
        Self {
            registers,
            stack_depth,
        }
    }
}

#[derive(Clone, Debug)]
struct FunctionInfo {
    id: u64,
    name: String,
    sp_key: Option<RegisterKey>,
}

#[derive(Clone, Debug)]
struct ResolvedMemory {
    region: MemoryRegion,
    confidence: Confidence,
    target: Option<PointerValue>,
    base_pointer: Option<PointerValue>,
    base_register: Option<Register>,
    indexed: bool,
    /// Exact signed delta from `base_pointer.target` to the final address.
    delta: Option<i64>,
}

#[derive(Default)]
struct Emission {
    references: Vec<MemoryReference>,
    pointers: Vec<PointerFact>,
    arithmetic: Vec<PointerArithmetic>,
    structures: BTreeMap<(u64, PointerTarget), StructureAccum>,
}

struct StructureAccum {
    function_id: u64,
    function_name: String,
    base: PointerTarget,
    confidence: Confidence,
    fields: BTreeMap<i64, Vec<(usize, u64)>>,
}

impl Emission {
    fn into_analysis(self) -> MemoryAnalysis {
        let structures = self
            .structures
            .into_values()
            .map(|accum| StructureAssociation {
                function_id: accum.function_id,
                function_name: accum.function_name,
                base: accum.base,
                confidence: accum.confidence,
                fields: accum
                    .fields
                    .into_iter()
                    .map(|(offset, sites)| StructureField {
                        offset,
                        instruction_indices: sites.iter().map(|(index, _)| *index).collect(),
                        addresses: sites.iter().map(|(_, address)| *address).collect(),
                    })
                    .collect(),
            })
            .collect();
        MemoryAnalysis {
            references: self.references,
            pointers: self.pointers,
            arithmetic: self.arithmetic,
            structures,
        }
    }
}

fn address_value(address: Address) -> u64 {
    match address {
        Address::Virtual(value) | Address::FileOffset(value) => value,
        Address::MethodOffset(value) => value as u64,
    }
}

fn register_name(register: &Register) -> String {
    register
        .name
        .as_ref()
        .map(|name| name.to_string())
        .unwrap_or_else(|| format!("{:?}_{}", register.class, register.index))
}

fn register_key(register: &Register) -> RegisterKey {
    RegisterKey::from_register(register)
}

fn immediate_i64(immediate: &Immediate) -> Option<i64> {
    if immediate.bytes.is_some() {
        return None;
    }
    i64::try_from(immediate.value).ok()
}

/// Analyze pointer values, memory references, pointer arithmetic and probable
/// structure layouts across an instruction sequence.
pub fn analyze_memory(instructions: &[Instruction]) -> MemoryAnalysis {
    if instructions.is_empty() {
        return MemoryAnalysis::default();
    }
    let cfg = build_cfg(instructions);
    let function_cfgs = group_by_function(instructions, &cfg);
    let mut emission = Emission::default();
    for function in &function_cfgs {
        interpret::analyze_function(instructions, &cfg, function, &mut emission);
    }
    emission.into_analysis()
}
