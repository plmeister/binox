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

use std::collections::{BTreeMap, VecDeque};

use inst_model::{
    Address, DataOperation, Immediate, IndexExtend, Instruction, Memory, Operand, OperandAccess,
    Register, RegisterClass,
};

use crate::cfg::{Cfg, build_cfg, group_by_function};
use crate::effects::RegisterKey;
use crate::stack::stack_effect;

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
        analyze_function(instructions, &cfg, function, &mut emission);
    }
    emission.into_analysis()
}

fn instruction_indices_for_function(cfg: &Cfg, function: &crate::cfg::FunctionCfg) -> Vec<usize> {
    let mut indices = Vec::new();
    for block_id in &function.blocks {
        if let Some(block) = cfg.blocks.get(*block_id) {
            indices.extend(block.instructions.clone());
        }
    }
    indices.sort_unstable();
    indices
}

fn find_stack_pointer(instructions: &[Instruction], indices: &[usize]) -> Option<RegisterKey> {
    for index in indices {
        let Some(instruction) = instructions.get(*index) else {
            continue;
        };
        for entry in &instruction.operands {
            if let Operand::Register(register) = &entry.operand
                && register.class == RegisterClass::StackPointer
            {
                return Some(register_key(register));
            }
        }
    }
    None
}

fn analyze_function(
    instructions: &[Instruction],
    cfg: &Cfg,
    function: &crate::cfg::FunctionCfg,
    emission: &mut Emission,
) {
    let indices = instruction_indices_for_function(cfg, function);
    if indices.is_empty() {
        return;
    }
    let info = FunctionInfo {
        id: function.function_id,
        name: function.name.clone(),
        sp_key: find_stack_pointer(instructions, &indices),
    };
    let mut adjacency: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    let block_set: std::collections::BTreeSet<usize> = function.blocks.iter().copied().collect();
    for edge in &function.edges {
        adjacency.entry(edge.from).or_default().push(edge.to);
    }
    let mut has_predecessor = std::collections::BTreeSet::new();
    for edge in &function.edges {
        has_predecessor.insert(edge.to);
    }
    let initial = State::initial(info.sp_key);
    let mut states: BTreeMap<usize, State> = BTreeMap::new();
    let mut work: VecDeque<usize> = VecDeque::new();
    for block in &function.blocks {
        if !has_predecessor.contains(block) {
            states.insert(*block, initial.clone());
            work.push_back(*block);
        }
    }
    if work.is_empty()
        && let Some(first) = function.blocks.first()
    {
        states.insert(*first, initial.clone());
        work.push_back(*first);
    }
    while let Some(block_id) = work.pop_front() {
        let Some(entry_state) = states.get(&block_id).cloned() else {
            continue;
        };
        let Some(block) = cfg.blocks.get(block_id) else {
            continue;
        };
        let mut state = entry_state;
        for index in block.instructions.clone() {
            if let Some(instruction) = instructions.get(index) {
                let mut discard = Emission::default();
                execute_instruction(instruction, index, &mut state, &info, false, &mut discard);
            }
        }
        let mut successors = adjacency.get(&block_id).cloned().unwrap_or_default();
        if successors.is_empty() {
            successors = block
                .successors
                .iter()
                .copied()
                .filter(|successor| block_set.contains(successor))
                .collect();
        }
        for successor in successors {
            if !block_set.contains(&successor) {
                continue;
            }
            let next_state = match states.get(&successor) {
                Some(existing) => existing.join(&state),
                None => state.clone(),
            };
            if states.get(&successor) != Some(&next_state) {
                states.insert(successor, next_state);
                work.push_back(successor);
            }
        }
    }

    // Emit deterministic facts from the converged block-entry states.
    for block_id in &function.blocks {
        let Some(block) = cfg.blocks.get(*block_id) else {
            continue;
        };
        let mut state = states.get(block_id).cloned().unwrap_or_else(|| initial.clone());
        for index in block.instructions.clone() {
            if let Some(instruction) = instructions.get(index) {
                execute_instruction(instruction, index, &mut state, &info, true, emission);
            }
        }
    }
}

fn set_stack_pointer(
    state: &mut State,
    info: &FunctionInfo,
    target: Option<PointerValue>,
) {
    state.stack_depth = match target.map(|value| value.target) {
        Some(PointerTarget::Stack { offset }) => Some(offset),
        _ => None,
    };
    if let Some(key) = info.sp_key {
        match target {
            Some(value) if matches!(value.target, PointerTarget::Stack { .. }) => {
                state.registers.insert(
                    key,
                    ValueState {
                        pointer: Some(value),
                        constant: None,
                    },
                );
            }
            _ => {
                state.registers.remove(&key);
            }
        }
    }
}

fn written_register_keys(instruction: &Instruction) -> Vec<(usize, Register, RegisterKey)> {
    let mut out = Vec::new();
    for (index, entry) in instruction.operands.iter().enumerate() {
        if entry.access.writes()
            && let Operand::Register(register) = &entry.operand
        {
            out.push((index, register.clone(), register_key(register)));
        }
    }
    out
}

fn find_destination(instruction: &Instruction) -> Option<(usize, Register)> {
    instruction
        .operands
        .iter()
        .enumerate()
        .find_map(|(index, entry)| {
            if !entry.implicit
                && entry.access.writes()
                && let Operand::Register(register) = &entry.operand
            {
                return Some((index, register.clone()));
            }
            None
        })
}

fn source_value(
    instruction: &Instruction,
    destination_index: usize,
    pre: &State,
) -> ValueState {
    for (index, entry) in instruction.operands.iter().enumerate() {
        if entry.implicit || index == destination_index || !entry.access.reads() {
            continue;
        }
        match &entry.operand {
            Operand::Immediate(immediate) => {
                let Some(value) = immediate_i64(immediate) else {
                    return ValueState::default();
                };
                let pointer = (value >= 0).then_some(PointerValue {
                    target: PointerTarget::Global {
                        address: value as u64,
                    },
                    confidence: Confidence::Heuristic,
                });
                return ValueState {
                    pointer,
                    constant: Some(value),
                };
            }
            Operand::Register(register) => {
                return pre
                    .registers
                    .get(&register_key(register))
                    .cloned()
                    .unwrap_or_default();
            }
            Operand::Memory(_) | Operand::Custom(_) => return ValueState::default(),
            Operand::BranchTarget(target) => {
                if let Some(address) = instruction.resolved_target(*target) {
                    return ValueState {
                        pointer: Some(PointerValue {
                            target: PointerTarget::Global {
                                address: address_value(address),
                            },
                            confidence: Confidence::Proven,
                        }),
                        constant: None,
                    };
                }
                return ValueState::default();
            }
            _ => {}
        }
    }
    ValueState::default()
}

fn constant_for_register(pre: &State, register: &Register) -> Option<i64> {
    pre.registers
        .get(&register_key(register))
        .and_then(|value| value.constant)
}

fn pointer_for_register(pre: &State, register: &Register) -> Option<PointerValue> {
    pre.registers
        .get(&register_key(register))
        .and_then(|value| value.pointer)
}

fn index_offset(pre: &State, memory: &Memory) -> Result<Option<i64>, ()> {
    let Some(index) = memory.index.as_ref() else {
        return Ok(None);
    };
    let Some(constant) = constant_for_register(pre, index) else {
        return Err(());
    };
    let mut value = i128::from(constant);
    if let Some(extend) = memory.index_extend {
        match extend {
            IndexExtend::Lsl(amount) if amount < 64 => value <<= amount,
            IndexExtend::Lsr(amount) if amount < 64 && constant >= 0 => {
                value >>= amount;
            }
            IndexExtend::Asr(amount) if amount < 64 => value >>= amount,
            IndexExtend::Lsl(_) | IndexExtend::Lsr(_) | IndexExtend::Asr(_) => return Err(()),
            IndexExtend::None
            | IndexExtend::ZeroExtend(_)
            | IndexExtend::SignExtend(_)
            | IndexExtend::Ror(_)
            | IndexExtend::Custom(_) => {}
        }
    }
    let scale = i128::from(memory.scale.max(1));
    let scaled = value.checked_mul(scale).ok_or(())?;
    i64::try_from(scaled).map(Some).map_err(|_| ())
}

fn resolve_memory(
    instruction: &Instruction,
    memory: &Memory,
    pre: &State,
    _info: &FunctionInfo,
) -> ResolvedMemory {
    let next = address_value(instruction.address).saturating_add(instruction.size as u64);
    let displacement = memory.displacement;

    // Absolute or PC-relative addressing resolves without any register state.
    if memory.mode == inst_model::AddressingMode::Absolute
        && memory.base.is_none()
        && memory.index.is_none()
    {
        let address = if displacement >= 0 {
            displacement as u64
        } else {
            displacement as u64
        };
        let value = PointerValue {
            target: PointerTarget::Global { address },
            confidence: Confidence::Proven,
        };
        return ResolvedMemory {
            region: MemoryRegion::Global { address },
            confidence: Confidence::Proven,
            target: Some(value),
            base_pointer: None,
            base_register: None,
            indexed: false,
            delta: None,
        };
    }
    if memory.mode == inst_model::AddressingMode::PcRelative
        || memory
            .base
            .as_ref()
            .is_some_and(|register| register.class == RegisterClass::InstructionPointer)
    {
        let address = next.wrapping_add(displacement as u64);
        let value = PointerValue {
            target: PointerTarget::Global { address },
            confidence: Confidence::Proven,
        };
        return ResolvedMemory {
            region: MemoryRegion::Global { address },
            confidence: Confidence::Proven,
            target: Some(value),
            base_pointer: None,
            base_register: memory.base.clone(),
            indexed: memory.index.is_some(),
            delta: None,
        };
    }

    let base_register = memory.base.clone();
    let mut base_pointer = None;
    let mut confidence = Confidence::Unresolved;
    if let Some(base) = base_register.as_ref() {
        if base.class == RegisterClass::StackPointer {
            let key = register_key(base);
            if let Some(value) = pre
                .registers
                .get(&key)
                .and_then(|state| state.pointer)
                .filter(|value| matches!(value.target, PointerTarget::Stack { .. }))
            {
                base_pointer = Some(value);
                confidence = value.confidence;
            } else if let Some(depth) = pre.stack_depth {
                base_pointer = Some(PointerValue {
                    target: PointerTarget::Stack { offset: depth },
                    confidence: Confidence::Proven,
                });
                confidence = Confidence::Proven;
            }
        } else if let Some(value) = pointer_for_register(pre, base) {
            base_pointer = Some(value);
            confidence = value.confidence;
        } else if base.class == RegisterClass::FramePointer
            && let Some(depth) = pre.stack_depth
        {
            // An untracked frame pointer is only a heuristic stack anchor; it
            // has not been proven to equal the current SP.
            base_pointer = Some(PointerValue {
                target: PointerTarget::Stack { offset: depth },
                confidence: Confidence::Heuristic,
            });
            confidence = Confidence::Heuristic;
        }
    }

    let index_result = index_offset(pre, memory);
    let indexed = memory.index.is_some();

    if let Some(base_value) = base_pointer {
        match index_result {
            Ok(index_delta) => {
                let delta = displacement.saturating_add(index_delta.unwrap_or(0));
                let target = base_value.target.adjusted(delta);
                let result = PointerValue {
                    target,
                    confidence: base_value.confidence,
                };
                let region = match target {
                    PointerTarget::Stack { offset } => MemoryRegion::Stack { offset },
                    PointerTarget::Global { address } => MemoryRegion::Global { address },
                };
                return ResolvedMemory {
                    region,
                    confidence: base_value.confidence,
                    target: Some(result),
                    base_pointer: Some(base_value),
                    base_register,
                    indexed,
                    delta: Some(delta),
                };
            }
            Err(()) => {
                return ResolvedMemory {
                    region: MemoryRegion::Indexed {
                        base: base_value.target,
                        offset: displacement,
                    },
                    confidence: base_value.confidence,
                    target: None,
                    base_pointer: Some(base_value),
                    base_register,
                    indexed,
                    delta: None,
                };
            }
        }
    }

    // No base pointer was tracked, but a constant absolute address may still
    // be formed from a displacement with an unresolved index.
    if base_register.is_none() && !indexed {
        let value = PointerValue {
            target: PointerTarget::Global {
                address: displacement as u64,
            },
            confidence: Confidence::Heuristic,
        };
        return ResolvedMemory {
            region: MemoryRegion::Global {
                address: displacement as u64,
            },
            confidence: Confidence::Heuristic,
            target: Some(value),
            base_pointer: None,
            base_register: None,
            indexed: false,
            delta: None,
        };
    }

    ResolvedMemory {
        region: MemoryRegion::Unknown,
        confidence,
        target: None,
        base_pointer: None,
        base_register,
        indexed,
        delta: None,
    }
}

fn offset_and_base_for_arithmetic(
    instruction: &Instruction,
    destination_index: usize,
    destination_key: RegisterKey,
    pre: &State,
) -> (Option<(PointerValue, usize)>, Option<i64>) {
    let mut base: Option<(PointerValue, usize)> = None;
    let destination_entry = instruction.operands.get(destination_index);
    if destination_entry.is_some_and(|entry| entry.access.reads()) {
        if let Some(pointer) = pre
            .registers
            .get(&destination_key)
            .and_then(|value| value.pointer)
        {
            base = Some((pointer, destination_index));
        }
    }
    if base.is_none() {
        for (index, entry) in instruction.operands.iter().enumerate() {
            if entry.implicit || index == destination_index || !entry.access.reads() {
                continue;
            }
            if let Operand::Register(register) = &entry.operand
                && let Some(pointer) = pointer_for_register(pre, register)
            {
                base = Some((pointer, index));
                break;
            }
        }
    }
    let Some((_, base_index)) = base else {
        return (None, None);
    };

    let mut offset = 0i64;
    let mut saw_offset_operand = false;
    let mut unknown = false;
    for (index, entry) in instruction.operands.iter().enumerate() {
        if entry.implicit || index == base_index || !entry.access.reads() {
            continue;
        }
        if index == destination_index && base_index == destination_index {
            continue;
        }
        match &entry.operand {
            Operand::Immediate(immediate) => {
                saw_offset_operand = true;
                match immediate_i64(immediate) {
                    Some(value) => offset = offset.saturating_add(value),
                    None => unknown = true,
                }
            }
            Operand::Register(register) => {
                saw_offset_operand = true;
                if register_key(register) == destination_key && index == destination_index {
                    continue;
                }
                match constant_for_register(pre, register) {
                    Some(value) => offset = offset.saturating_add(value),
                    None => unknown = true,
                }
            }
            Operand::Memory(_) => {
                saw_offset_operand = true;
                unknown = true;
            }
            Operand::Custom(_)
            | Operand::BranchTarget(_)
            | Operand::StackValue(_)
            | Operand::LocalVariable(_)
            | Operand::MetadataRef(_) => {}
        }
    }
    if !saw_offset_operand {
        // Single-operand increment/decrement forms have an implicit delta 1.
        let read_operands = instruction
            .operands
            .iter()
            .filter(|entry| !entry.implicit && entry.access.reads())
            .count();
        if read_operands <= 1 {
            offset = 1;
        } else {
            unknown = true;
        }
    }
    (base, (!unknown).then_some(offset))
}

fn arithmetic_confidence(input: PointerValue, offset: Option<i64>, result: Option<PointerValue>) -> Confidence {
    match result {
        Some(value) if offset.is_some() && input.confidence.is_proven() && value.confidence.is_proven() => {
            Confidence::Proven
        }
        Some(value) => value.confidence,
        None if offset.is_none() => Confidence::Unresolved,
        None => input.confidence,
    }
}

fn execute_instruction(
    instruction: &Instruction,
    index: usize,
    state: &mut State,
    info: &FunctionInfo,
    emit: bool,
    emission: &mut Emission,
) {
    let pre = state.clone();

    // Classify actual memory accesses before mutating register state.
    if emit {
        for entry in &instruction.operands {
            let Operand::Memory(memory) = &entry.operand else {
                continue;
            };
            if !entry.access.reads() && !entry.access.writes() {
                continue;
            }
            let resolved = resolve_memory(instruction, memory, &pre, info);
            let address = address_value(instruction.address);
            emission.references.push(MemoryReference {
                instruction: index,
                address,
                function_id: info.id,
                function_name: info.name.clone(),
                access: entry.access,
                region: resolved.region,
                confidence: resolved.confidence,
                base_pointer: resolved.base_pointer,
                displacement: memory.displacement,
                indexed: resolved.indexed,
            });
            if let (Some(base_pointer), Some(base_register)) =
                (resolved.base_pointer, resolved.base_register.as_ref())
                && !matches!(
                    base_register.class,
                    RegisterClass::StackPointer
                        | RegisterClass::FramePointer
                        | RegisterClass::InstructionPointer
                )
            {
                let field_offset = resolved.delta.unwrap_or(memory.displacement);
                let key = (info.id, base_pointer.target);
                let accum = emission
                    .structures
                    .entry(key)
                    .or_insert_with(|| StructureAccum {
                        function_id: info.id,
                        function_name: info.name.clone(),
                        base: base_pointer.target,
                        confidence: base_pointer.confidence,
                        fields: BTreeMap::new(),
                    });
                if base_pointer.confidence == Confidence::Heuristic {
                    accum.confidence = Confidence::Heuristic;
                }
                accum
                    .fields
                    .entry(field_offset)
                    .or_default()
                    .push((index, address));
            }
        }
    }

    let mut assigned: BTreeMap<RegisterKey, ValueState> = BTreeMap::new();
    match instruction.operation {
        DataOperation::Move => {
            if let Some((destination_index, destination)) = find_destination(instruction) {
                let key = register_key(&destination);
                let value = source_value(instruction, destination_index, &pre);
                if emit
                    && let Some(pointer) = value.pointer
                {
                    emission.pointers.push(PointerFact {
                        instruction: index,
                        address: address_value(instruction.address),
                        function_id: info.id,
                        register: register_name(&destination),
                        operation: instruction.operation,
                        value: pointer,
                    });
                }
                assigned.insert(key, value);
            }
        }
        DataOperation::AddressOf => {
            if let Some((destination_index, destination)) = find_destination(instruction) {
                let key = register_key(&destination);
                let mut result = ValueState::default();
                if let Some(memory) = instruction.operands.iter().find_map(|entry| {
                    if let Operand::Memory(memory) = &entry.operand {
                        Some(memory)
                    } else {
                        None
                    }
                }) {
                    let resolved = resolve_memory(instruction, memory, &pre, info);
                    if let Some(target) = resolved.target {
                        result.pointer = Some(target);
                    }
                    if emit
                        && let (Some(input), Some(base_register)) = (
                            resolved.base_pointer,
                            resolved.base_register.as_ref(),
                        )
                    {
                        let base_register = if base_register.class == RegisterClass::InstructionPointer
                        {
                            None
                        } else {
                            Some(base_register)
                        };
                        let _ = base_register;
                        emission.arithmetic.push(PointerArithmetic {
                            instruction: index,
                            address: address_value(instruction.address),
                            function_id: info.id,
                            register: register_name(&destination),
                            operation: instruction.operation,
                            input,
                            offset: resolved.delta,
                            result: resolved.target,
                            confidence: arithmetic_confidence(
                                input,
                                resolved.delta,
                                resolved.target,
                            ),
                        });
                    }
                } else {
                    // Some decoders represent PC-relative address formation as
                    // a direct target/immediate operand rather than memory.
                    for entry in &instruction.operands {
                        if entry.access.reads()
                            && let Operand::BranchTarget(target) = &entry.operand
                            && let Some(address) = instruction.resolved_target(*target)
                        {
                            result.pointer = Some(PointerValue {
                                target: PointerTarget::Global {
                                    address: address_value(address),
                                },
                                confidence: Confidence::Proven,
                            });
                            break;
                        }
                    }
                }
                let _ = destination_index;
                if emit
                    && let Some(pointer) = result.pointer
                {
                    emission.pointers.push(PointerFact {
                        instruction: index,
                        address: address_value(instruction.address),
                        function_id: info.id,
                        register: register_name(&destination),
                        operation: instruction.operation,
                        value: pointer,
                    });
                }
                assigned.insert(key, result);
            }
        }
        DataOperation::Add | DataOperation::Subtract => {
            if let Some((destination_index, destination)) = find_destination(instruction) {
                let key = register_key(&destination);
                let (base, raw_offset) = offset_and_base_for_arithmetic(
                    instruction,
                    destination_index,
                    key,
                    &pre,
                );
                let signed_offset = raw_offset.map(|value| {
                    if instruction.operation == DataOperation::Subtract {
                        value.saturating_neg()
                    } else {
                        value
                    }
                });
                match base {
                    Some((input, _)) => {
                        let result = signed_offset.map(|delta| PointerValue {
                            target: input.target.adjusted(delta),
                            confidence: input.confidence,
                        });
                        if emit {
                            emission.arithmetic.push(PointerArithmetic {
                                instruction: index,
                                address: address_value(instruction.address),
                                function_id: info.id,
                                register: register_name(&destination),
                                operation: instruction.operation,
                                input,
                                offset: signed_offset,
                                result,
                                confidence: arithmetic_confidence(
                                    input,
                                    signed_offset,
                                    result,
                                ),
                            });
                            if let Some(pointer) = result {
                                emission.pointers.push(PointerFact {
                                    instruction: index,
                                    address: address_value(instruction.address),
                                    function_id: info.id,
                                    register: register_name(&destination),
                                    operation: instruction.operation,
                                    value: pointer,
                                });
                            }
                        }
                        assigned.insert(
                            key,
                            ValueState {
                                pointer: result,
                                constant: None,
                            },
                        );
                    }
                    None => {
                        // Scalar constant arithmetic remains useful as an index
                        // value for later scaled/pointer arithmetic.
                        let base_constant = if instruction
                            .operands
                            .get(destination_index)
                            .is_some_and(|entry| entry.access.reads())
                        {
                            pre.registers
                                .get(&key)
                                .and_then(|value| value.constant)
                        } else {
                            instruction
                                .operands
                                .iter()
                                .enumerate()
                                .find_map(|(operand_index, entry)| {
                                    if operand_index == destination_index || !entry.access.reads()
                                    {
                                        return None;
                                    }
                                    if let Operand::Register(register) = &entry.operand {
                                        constant_for_register(&pre, register)
                                    } else {
                                        None
                                    }
                                })
                        };
                        let constant = base_constant.zip(signed_offset).map(|(base, delta)| {
                            base.saturating_add(delta)
                        });
                        assigned.insert(
                            key,
                            ValueState {
                                pointer: None,
                                constant,
                            },
                        );
                    }
                }
            }
        }
        DataOperation::Multiply
        | DataOperation::Bitwise
        | DataOperation::Shift
        | DataOperation::Unknown => {}
    }

    // Invalidate every written register that the operation did not assign a
    // new tracked value to, then install assigned values (except SP, handled
    // below with stack effects).
    let sp_assigned = info
        .sp_key
        .and_then(|key| assigned.get(&key).cloned());
    let written = written_register_keys(instruction);
    for (_, _, key) in &written {
        if Some(*key) == info.sp_key {
            continue;
        }
        if !assigned.contains_key(key) {
            state.registers.remove(key);
        }
    }
    for (key, value) in assigned {
        if Some(key) == info.sp_key {
            continue;
        }
        if value.is_empty() {
            state.registers.remove(&key);
        } else {
            state.registers.insert(key, value);
        }
    }

    // Stack pointer update: exact pointer semantics win; otherwise fall back
    // to the common stack-effect facts (push/pop/call/post-index etc.).
    if let Some(sp_key) = info.sp_key {
        if let Some(value) = sp_assigned {
            if let Some(pointer) = value.pointer
                && matches!(pointer.target, PointerTarget::Stack { .. })
            {
                set_stack_pointer(state, info, Some(pointer));
            } else {
                // Try stack-effect fallback for explicit arithmetic with an
                // unknown offset; a direct unknown move makes the depth
                // indeterminate.
                let delta = stack_effect(instruction).delta.map(i64::from);
                if instruction.operation == DataOperation::Unknown {
                    apply_stack_delta(instruction, state, info, &pre);
                } else if let Some(delta) = delta
                    && delta != 0
                {
                    apply_stack_delta(instruction, state, info, &pre);
                } else {
                    set_stack_pointer(state, info, None);
                }
            }
        } else {
            apply_stack_delta(instruction, state, info, &pre);
        }
        let _ = sp_key;
    } else {
        // Keep the depth counter meaningful even when no SP register operand
        // was present to anchor it.
        apply_depth_only(instruction, state, info, &pre);
    }
}

fn apply_stack_delta(
    instruction: &Instruction,
    state: &mut State,
    info: &FunctionInfo,
    pre: &State,
) {
    let delta = if matches!(instruction.control_flow, inst_model::ControlFlow::Call { .. }) {
        Some(0)
    } else {
        stack_effect(instruction).delta.map(i64::from)
    };
    let touches_sp = stack_effect(instruction).delta != Some(0)
        || written_register_keys(instruction)
            .iter()
            .any(|(_, register, _)| register.class == RegisterClass::StackPointer)
        || instruction.flags.contains(inst_model::InstructionFlags::STACK_OPERATION);
    if !touches_sp {
        return;
    }
    let old_pointer = info
        .sp_key
        .and_then(|key| pre.registers.get(&key))
        .and_then(|value| value.pointer)
        .filter(|value| matches!(value.target, PointerTarget::Stack { .. }));
    match (old_pointer, delta) {
        (Some(pointer), Some(delta)) => {
            set_stack_pointer(
                state,
                info,
                Some(PointerValue {
                    target: pointer.target.adjusted(delta),
                    confidence: pointer.confidence,
                }),
            );
        }
        (None, Some(delta)) => {
            if let Some(depth) = pre.stack_depth {
                set_stack_pointer(
                    state,
                    info,
                    Some(PointerValue {
                        target: PointerTarget::Stack {
                            offset: depth.saturating_add(delta),
                        },
                        confidence: Confidence::Proven,
                    }),
                );
            } else {
                set_stack_pointer(state, info, None);
            }
        }
        (_, None) => set_stack_pointer(state, info, None),
    }
}

fn apply_depth_only(
    instruction: &Instruction,
    state: &mut State,
    info: &FunctionInfo,
    pre: &State,
) {
    let delta = if matches!(instruction.control_flow, inst_model::ControlFlow::Call { .. }) {
        Some(0)
    } else {
        stack_effect(instruction).delta.map(i64::from)
    };
    match (pre.stack_depth, delta) {
        (Some(depth), Some(delta)) => {
            let offset = depth.saturating_add(delta);
            state.stack_depth = Some(offset);
            let _ = info;
        }
        (_, Some(_)) => {}
        (_, None) => {
            if stack_effect(instruction).delta.is_none() {
                state.stack_depth = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use inst_model::{
        AddressingMode, Condition, ControlFlow, InstructionFlags, InstructionSet, Target,
    };

    fn reg(
        name: &str,
        class: RegisterClass,
        index: u16,
        width: u16,
        iset: InstructionSet,
    ) -> Register {
        Register::new(iset, class, index, width).named(name)
    }

    fn insn(
        address: u64,
        size: u8,
        iset: InstructionSet,
        operation: DataOperation,
    ) -> Instruction {
        Instruction::new(Address::Virtual(address), size, iset, "op", 0)
            .with_operation(operation)
    }

    fn entry(operand: Operand, access: OperandAccess) -> inst_model::OperandEntry {
        inst_model::OperandEntry::explicit(operand, access)
    }

    #[test]
    fn resolves_simple_global_references_from_pc_relative_address() {
        let rip = reg(
            "rip",
            RegisterClass::InstructionPointer,
            0,
            64,
            InstructionSet::X86_64,
        );
        let rax = reg("rax", RegisterClass::GeneralPurpose, 0, 64, InstructionSet::X86_64);
        let rbx = reg("rbx", RegisterClass::GeneralPurpose, 3, 64, InstructionSet::X86_64);

        let lea = insn(0x1000, 7, InstructionSet::X86_64, DataOperation::AddressOf)
            .with_operand(entry(Operand::Register(rax.clone()), OperandAccess::WRITE))
            .with_operand(entry(
                Operand::Memory(
                    Memory::new(AddressingMode::PcRelative)
                        .base(rip)
                        .displacement(0x100),
                ),
                OperandAccess::ADDRESS_ONLY,
            ));
        let load = insn(0x1007, 4, InstructionSet::X86_64, DataOperation::Move)
            .with_operand(entry(Operand::Register(rbx), OperandAccess::WRITE))
            .with_operand(entry(
                Operand::Memory(
                    Memory::new(AddressingMode::BaseDisplacement)
                        .base(rax)
                        .displacement(8),
                ),
                OperandAccess::READ,
            ));
        let ret = insn(0x100B, 1, InstructionSet::X86_64, DataOperation::Unknown)
            .with_control_flow(ControlFlow::Return);

        let analysis = analyze_memory(&[lea, load, ret]);
        let fact = analysis
            .pointers
            .iter()
            .find(|fact| fact.instruction == 0)
            .expect("lea pointer fact");
        assert_eq!(
            fact.value,
            PointerValue {
                target: PointerTarget::Global { address: 0x1107 },
                confidence: Confidence::Proven,
            }
        );
        let reference = analysis
            .references
            .iter()
            .find(|reference| reference.instruction == 1)
            .expect("load reference");
        assert_eq!(
            reference.region,
            MemoryRegion::Global { address: 0x110F }
        );
        assert_eq!(reference.confidence, Confidence::Proven);
    }

    #[test]
    fn tracks_stack_variables_across_frame_pointer_and_rsp() {
        let iset = InstructionSet::X86_64;
        let rsp = reg("rsp", RegisterClass::StackPointer, 4, 64, iset);
        let rbp = reg("rbp", RegisterClass::FramePointer, 5, 64, iset);
        let rax = reg("rax", RegisterClass::GeneralPurpose, 0, 64, iset);
        let rcx = reg("rcx", RegisterClass::GeneralPurpose, 1, 64, iset);

        let push = insn(0x1000, 1, iset, DataOperation::Unknown)
            .with_flags(InstructionFlags::STACK_PUSH)
            .with_flags(InstructionFlags::STACK_OPERATION)
            .with_operand(entry(Operand::Register(rbp.clone()), OperandAccess::READ))
            .with_operand(inst_model::OperandEntry::implicit(
                Operand::Register(rsp.clone()),
                OperandAccess::READ_WRITE,
            ));
        let mov_rbp_rsp = insn(0x1001, 3, iset, DataOperation::Move)
            .with_operand(entry(Operand::Register(rbp.clone()), OperandAccess::WRITE))
            .with_operand(entry(Operand::Register(rsp.clone()), OperandAccess::READ));
        let sub_rsp = insn(0x1004, 4, iset, DataOperation::Subtract)
            .with_flags(InstructionFlags::STACK_POINTER_DECREMENT)
            .with_flags(InstructionFlags::STACK_OPERATION)
            .with_operand(entry(
                Operand::Register(rsp.clone()),
                OperandAccess::READ_WRITE,
            ))
            .with_operand(entry(
                Operand::Immediate(Immediate::new(0x20, 32, false)),
                OperandAccess::READ,
            ));
        let store_local = insn(0x1008, 4, iset, DataOperation::Move)
            .with_flags(InstructionFlags::MEMORY_ACCESS)
            .with_operand(entry(
                Operand::Memory(
                    Memory::new(AddressingMode::BaseDisplacement)
                        .base(rbp.clone())
                        .displacement(-8),
                ),
                OperandAccess::WRITE,
            ))
            .with_operand(entry(Operand::Register(rax), OperandAccess::READ));
        let load_local = insn(0x100C, 4, iset, DataOperation::Move)
            .with_flags(InstructionFlags::MEMORY_ACCESS)
            .with_operand(entry(Operand::Register(rcx), OperandAccess::WRITE))
            .with_operand(entry(
                Operand::Memory(
                    Memory::new(AddressingMode::BaseDisplacement)
                        .base(rbp)
                        .displacement(-0x10),
                ),
                OperandAccess::READ,
            ));
        let rsp_local = insn(0x1010, 4, iset, DataOperation::Move)
            .with_flags(InstructionFlags::MEMORY_ACCESS)
            .with_operand(entry(
                Operand::Memory(
                    Memory::new(AddressingMode::StackRelative)
                        .base(rsp)
                        .displacement(8),
                ),
                OperandAccess::WRITE,
            ))
            .with_operand(entry(
                Operand::Register(reg(
                    "rdx",
                    RegisterClass::GeneralPurpose,
                    2,
                    64,
                    iset,
                )),
                OperandAccess::READ,
            ));
        let ret = insn(0x1014, 1, iset, DataOperation::Unknown)
            .with_control_flow(ControlFlow::Return);

        let analysis = analyze_memory(&[
            push,
            mov_rbp_rsp,
            sub_rsp,
            store_local,
            load_local,
            rsp_local,
            ret,
        ]);
        assert_eq!(analysis.references.len(), 3);
        assert_eq!(
            analysis.references[0].region,
            MemoryRegion::Stack { offset: -16 }
        );
        assert_eq!(
            analysis.references[1].region,
            MemoryRegion::Stack { offset: -24 }
        );
        assert_eq!(
            analysis.references[2].region,
            MemoryRegion::Stack { offset: -32 }
        );
        assert!(
            analysis
                .references
                .iter()
                .all(|reference| reference.confidence == Confidence::Proven)
        );
    }

    #[test]
    fn identifies_pointer_arithmetic_and_scaled_address_formation() {
        let iset = InstructionSet::X86_64;
        let rip = reg(
            "rip",
            RegisterClass::InstructionPointer,
            0,
            64,
            iset,
        );
        let rax = reg("rax", RegisterClass::GeneralPurpose, 0, 64, iset);
        let rcx = reg("rcx", RegisterClass::GeneralPurpose, 1, 64, iset);
        let rdx = reg("rdx", RegisterClass::GeneralPurpose, 2, 64, iset);

        let lea = insn(0x1000, 7, iset, DataOperation::AddressOf)
            .with_operand(entry(Operand::Register(rax.clone()), OperandAccess::WRITE))
            .with_operand(entry(
                Operand::Memory(
                    Memory::new(AddressingMode::PcRelative)
                        .base(rip)
                        .displacement(0x20),
                ),
                OperandAccess::ADDRESS_ONLY,
            ));
        let add = insn(0x1007, 4, iset, DataOperation::Add)
            .with_operand(entry(
                Operand::Register(rax.clone()),
                OperandAccess::READ_WRITE,
            ))
            .with_operand(entry(
                Operand::Immediate(Immediate::new(0x10, 32, false)),
                OperandAccess::READ,
            ));
        let mov_index = insn(0x100B, 5, iset, DataOperation::Move)
            .with_operand(entry(Operand::Register(rcx.clone()), OperandAccess::WRITE))
            .with_operand(entry(
                Operand::Immediate(Immediate::new(2, 32, false)),
                OperandAccess::READ,
            ));
        let lea_indexed = insn(0x1010, 7, iset, DataOperation::AddressOf)
            .with_operand(entry(Operand::Register(rdx.clone()), OperandAccess::WRITE))
            .with_operand(entry(
                Operand::Memory(
                    Memory::new(AddressingMode::ScaledIndex)
                        .base(rax)
                        .index(rcx, 4)
                        .displacement(3),
                ),
                OperandAccess::ADDRESS_ONLY,
            ));
        let ret = insn(0x1017, 1, iset, DataOperation::Unknown)
            .with_control_flow(ControlFlow::Return);

        let analysis = analyze_memory(&[lea, add, mov_index, lea_indexed, ret]);
        let add_pattern = analysis
            .arithmetic
            .iter()
            .find(|pattern| pattern.instruction == 1)
            .expect("add pointer arithmetic");
        assert_eq!(add_pattern.operation, DataOperation::Add);
        assert_eq!(add_pattern.offset, Some(0x10));
        assert_eq!(
            add_pattern.result.unwrap().target,
            PointerTarget::Global { address: 0x1037 }
        );
        assert_eq!(add_pattern.confidence, Confidence::Proven);

        let lea_pattern = analysis
            .arithmetic
            .iter()
            .find(|pattern| pattern.instruction == 3)
            .expect("indexed lea pointer arithmetic");
        assert_eq!(lea_pattern.operation, DataOperation::AddressOf);
        // base 0x1037 + displacement 3 + index 2*4.
        assert_eq!(lea_pattern.offset, Some(11));
        assert_eq!(
            lea_pattern.result.unwrap().target,
            PointerTarget::Global { address: 0x1042 }
        );
        let fact = analysis
            .pointers
            .iter()
            .find(|fact| fact.instruction == 3)
            .expect("lea indexed pointer fact");
        assert_eq!(fact.register, "rdx");
    }

    #[test]
    fn distinguishes_proven_facts_from_heuristic_immediate_pointers() {
        let iset = InstructionSet::X86_64;
        let rax = reg("rax", RegisterClass::GeneralPurpose, 0, 64, iset);
        let rcx = reg("rcx", RegisterClass::GeneralPurpose, 1, 64, iset);

        let mov = insn(0x1000, 7, iset, DataOperation::Move)
            .with_operand(entry(Operand::Register(rax.clone()), OperandAccess::WRITE))
            .with_operand(entry(
                Operand::Immediate(Immediate::new(0x402000, 32, false)),
                OperandAccess::READ,
            ));
        let load = insn(0x1007, 4, iset, DataOperation::Move)
            .with_flags(InstructionFlags::MEMORY_ACCESS)
            .with_operand(entry(Operand::Register(rcx), OperandAccess::WRITE))
            .with_operand(entry(
                Operand::Memory(
                    Memory::new(AddressingMode::BaseDisplacement)
                        .base(rax)
                        .displacement(8),
                ),
                OperandAccess::READ,
            ));
        let ret = insn(0x100B, 1, iset, DataOperation::Unknown)
            .with_control_flow(ControlFlow::Return);

        let analysis = analyze_memory(&[mov, load, ret]);
        let fact = analysis
            .pointers
            .iter()
            .find(|fact| fact.instruction == 0)
            .expect("immediate pointer fact");
        assert_eq!(fact.value.confidence, Confidence::Heuristic);
        assert_eq!(
            fact.value.target,
            PointerTarget::Global { address: 0x402000 }
        );
        let reference = analysis
            .references
            .iter()
            .find(|reference| reference.instruction == 1)
            .expect("memory reference");
        assert_eq!(reference.confidence, Confidence::Heuristic);
        assert_eq!(
            reference.region,
            MemoryRegion::Global { address: 0x402008 }
        );
    }

    #[test]
    fn groups_base_relative_accesses_into_probable_structure_fields() {
        let iset = InstructionSet::X86_64;
        let rip = reg("rip", RegisterClass::InstructionPointer, 0, 64, iset);
        let rdi = reg("rdi", RegisterClass::GeneralPurpose, 7, 64, iset);
        let rax = reg("rax", RegisterClass::GeneralPurpose, 0, 64, iset);

        let lea = insn(0x1000, 7, iset, DataOperation::AddressOf)
            .with_operand(entry(Operand::Register(rdi.clone()), OperandAccess::WRITE))
            .with_operand(entry(
                Operand::Memory(
                    Memory::new(AddressingMode::PcRelative)
                        .base(rip)
                        .displacement(0x200),
                ),
                OperandAccess::ADDRESS_ONLY,
            ));
        let store = |address: u64, displacement: i64| {
            insn(address, 4, iset, DataOperation::Move)
                .with_flags(InstructionFlags::MEMORY_ACCESS)
                .with_operand(entry(
                    Operand::Memory(
                        Memory::new(AddressingMode::BaseDisplacement)
                            .base(rdi.clone())
                            .displacement(displacement),
                    ),
                    OperandAccess::WRITE,
                ))
                .with_operand(entry(Operand::Register(rax.clone()), OperandAccess::READ))
        };
        let ret = insn(0x100C, 1, iset, DataOperation::Unknown)
            .with_control_flow(ControlFlow::Return);
        let analysis = analyze_memory(&[
            lea,
            store(0x1007, 0),
            store(0x100B, 8),
            store(0x100F, 16),
            ret,
        ]);
        assert_eq!(analysis.structures.len(), 1);
        let structure = &analysis.structures[0];
        assert_eq!(structure.confidence, Confidence::Proven);
        assert_eq!(
            structure.base,
            PointerTarget::Global { address: 0x1207 }
        );
        let offsets: Vec<i64> = structure.fields.iter().map(|field| field.offset).collect();
        assert_eq!(offsets, vec![0, 8, 16]);
    }

    #[test]
    fn unresolved_base_pointer_stays_unknown() {
        let iset = InstructionSet::X86_64;
        let rbx = reg("rbx", RegisterClass::GeneralPurpose, 3, 64, iset);
        let rax = reg("rax", RegisterClass::GeneralPurpose, 0, 64, iset);
        let load = insn(0x1000, 4, iset, DataOperation::Move)
            .with_flags(InstructionFlags::MEMORY_ACCESS)
            .with_operand(entry(Operand::Register(rax), OperandAccess::WRITE))
            .with_operand(entry(
                Operand::Memory(
                    Memory::new(AddressingMode::BaseDisplacement)
                        .base(rbx)
                        .displacement(8),
                ),
                OperandAccess::READ,
            ));
        let ret = insn(0x1004, 1, iset, DataOperation::Unknown)
            .with_control_flow(ControlFlow::Return);
        let analysis = analyze_memory(&[load, ret]);
        let reference = analysis
            .references
            .iter()
            .find(|reference| reference.instruction == 0)
            .expect("memory reference");
        assert_eq!(reference.region, MemoryRegion::Unknown);
        assert_eq!(reference.confidence, Confidence::Unresolved);
    }

    #[test]
    fn branch_merge_drops_register_pointer_when_paths_disagree() {
        let iset = InstructionSet::X86_64;
        let rax = reg("rax", RegisterClass::GeneralPurpose, 0, 64, iset);
        let rcx = reg("rcx", RegisterClass::GeneralPurpose, 1, 64, iset);
        let set_one = insn(0x1000, 5, iset, DataOperation::Move)
            .with_operand(entry(Operand::Register(rax.clone()), OperandAccess::WRITE))
            .with_operand(entry(
                Operand::Immediate(Immediate::new(0x1000, 32, false)),
                OperandAccess::READ,
            ));
        let branch = insn(0x1005, 2, iset, DataOperation::Unknown)
            .with_control_flow(ControlFlow::Branch {
                target: Target::Direct(Address::Virtual(0x100B)),
                condition: Condition::Conditional,
            });
        let set_other = insn(0x1007, 5, iset, DataOperation::Move)
            .with_operand(entry(Operand::Register(rax.clone()), OperandAccess::WRITE))
            .with_operand(entry(
                Operand::Immediate(Immediate::new(0x2000, 32, false)),
                OperandAccess::READ,
            ));
        let load = insn(0x100B, 4, iset, DataOperation::Move)
            .with_flags(InstructionFlags::MEMORY_ACCESS)
            .with_operand(entry(Operand::Register(rcx), OperandAccess::WRITE))
            .with_operand(entry(
                Operand::Memory(
                    Memory::new(AddressingMode::BaseDisplacement)
                        .base(rax)
                        .displacement(0),
                ),
                OperandAccess::READ,
            ));
        let ret = insn(0x100F, 1, iset, DataOperation::Unknown)
            .with_control_flow(ControlFlow::Return);
        let analysis = analyze_memory(&[set_one, branch, set_other, load, ret]);
        let reference = analysis
            .references
            .iter()
            .find(|reference| reference.instruction == 3)
            .expect("memory reference");
        assert_eq!(reference.region, MemoryRegion::Unknown);
    }
}
