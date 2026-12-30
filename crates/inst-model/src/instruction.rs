use std::sync::Arc;
use super::*;

/// Decoded instruction in the common model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instruction {
    /// Address of this instruction, in the decoder's chosen address space.
    pub address: Address,
    /// Encoded length in bytes (bytecode length for CLR/JVM).
    pub size: u8,
    /// Instruction-set identity.
    pub iset: InstructionSet,
    /// Mnemonic / opcode text identity (not used for classification).
    pub mnemonic: Mnemonic,
    /// Ordered operands (explicit and, when supplied, implicit).
    pub operands: Vec<OperandEntry>,
    /// Classification flags independent of mnemonic.
    pub flags: InstructionFlags,
    /// Control-flow classification.
    pub control_flow: ControlFlow,
    /// Original bytes reference and common encoding metadata.
    pub encoding: Encoding,
    /// Optional decoder-specific extension data. Empty for most instructions.
    pub extensions: Vec<ArchExtension>,
    /// Execution state (ARM/Thumb) in which this instruction was decoded.
    pub execution_state: ExecutionState,
    /// IT-block state applying to this instruction, when inside an IT block.
    pub it_state: Option<ItState>,
    /// IT-block state established by this instruction for its successors.
    pub it_state_set: Option<ItState>,
    /// Effect of this instruction's control flow on the target execution state.
    pub state_transition: ExecutionStateTransition,
    /// Decoder-derived data-flow operation (move, address formation,
    /// arithmetic). Analysis uses this instead of inspecting mnemonics.
    pub operation: DataOperation,
}

impl Instruction {
    /// Convenience constructor; decoders can also build the struct directly.
    pub fn new(
        address: Address,
        size: u8,
        iset: InstructionSet,
        mnemonic: impl Into<Arc<str>>,
        encoding_offset: u64,
    ) -> Self {
        Self {
            address,
            size,
            iset,
            mnemonic: Mnemonic::new(mnemonic),
            operands: Vec::new(),
            flags: InstructionFlags::NONE,
            control_flow: ControlFlow::Sequential,
            encoding: Encoding::new(encoding_offset, size),
            extensions: Vec::new(),
            execution_state: ExecutionState::Unknown,
            it_state: None,
            it_state_set: None,
            state_transition: ExecutionStateTransition::None,
            operation: DataOperation::Unknown,
        }
    }

    pub fn with_operand(mut self, operand: OperandEntry) -> Self {
        self.operands.push(operand);
        self
    }

    pub fn with_flags(mut self, flags: InstructionFlags) -> Self {
        self.flags = self.flags.union(flags);
        self
    }

    pub fn with_control_flow(mut self, control_flow: ControlFlow) -> Self {
        self.control_flow = control_flow;
        self
    }

    pub fn with_extension(mut self, extension: ArchExtension) -> Self {
        self.extensions.push(extension);
        self
    }

    pub fn with_execution_state(mut self, state: ExecutionState) -> Self {
        self.execution_state = state;
        self
    }

    pub fn with_it_state(mut self, state: Option<ItState>) -> Self {
        self.it_state = state;
        self
    }

    pub fn with_it_state_set(mut self, state: Option<ItState>) -> Self {
        self.it_state_set = state;
        self
    }

    pub fn with_state_transition(mut self, transition: ExecutionStateTransition) -> Self {
        self.state_transition = transition;
        self
    }

    pub fn with_operation(mut self, operation: DataOperation) -> Self {
        self.operation = operation;
        self
    }

    /// Execution state of the next sequential instruction, including IT
    /// accumulator advance.
    pub fn it_state_after(&self) -> Option<ItState> {
        if let Some(set) = self.it_state_set {
            return Some(set);
        }
        self.it_state.and_then(ItState::advance)
    }

    /// Analysis location describing this instruction's address and state.
    pub fn location(&self) -> AnalysisLocation {
        AnalysisLocation {
            address: self.address,
            execution_state: self.execution_state,
            it_state: self.it_state,
        }
    }

    /// Borrow the original instruction bytes from the decoder's source buffer.
    pub fn raw_bytes<'a>(&self, source: &'a [u8]) -> Option<&'a [u8]> {
        self.encoding.bytes.bytes(source)
    }

    pub fn is_branch(&self) -> bool {
        self.control_flow.is_branch()
    }

    pub fn is_conditional(&self) -> bool {
        self.control_flow.is_conditional()
    }

    /// Resolve a control-flow or operand target against this instruction's
    /// address and encoded length. The single canonical target-resolution
    /// entry point used by analysis, listings and cross-references.
    pub fn resolved_target(&self, target: Target) -> Option<Address> {
        target.resolve(self.address, self.size)
    }

    pub fn reads_memory(&self) -> bool {
        self.operands.iter().any(|entry| {
            matches!(entry.operand, Operand::Memory(_)) && entry.access.reads()
        })
    }

    pub fn writes_memory(&self) -> bool {
        self.operands.iter().any(|entry| {
            matches!(entry.operand, Operand::Memory(_)) && entry.access.writes()
        })
    }
}
