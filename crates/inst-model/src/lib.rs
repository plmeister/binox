//! Binox common instruction model (`inst-model`).
//!
//! A compact, architecture-independent description of decoded instructions for
//! register-based native code and stack-based managed bytecode. Decoders
//! produce this model; UI and analysis code consume it without depending on a
//! particular disassembly library. Anything that does not fit the common model
//! is preserved in [`ArchExtension`] rather than dropped.

use std::fmt;
use std::sync::Arc;

/// A position in a binary. These units are never interchangeable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Address {
    /// Address from the start of a file or section image.
    FileOffset(u64),
    /// Virtual address in the process address space.
    Virtual(u64),
    /// Byte offset inside a managed method body (CLR / JVM).
    MethodOffset(u32),
}

impl Address {
    pub const fn file(offset: u64) -> Self {
        Self::FileOffset(offset)
    }
    pub const fn virtual_(address: u64) -> Self {
        Self::Virtual(address)
    }
    pub const fn method(offset: u32) -> Self {
        Self::MethodOffset(offset)
    }

    pub fn as_u64(self) -> Option<u64> {
        match self {
            Self::FileOffset(v) | Self::Virtual(v) => Some(v),
            Self::MethodOffset(_) => None,
        }
    }
}

/// Instruction-set identity. Extended with explicit ids so new decoders do not
/// require changing a closed set of variants in shared code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InstructionSet {
    X86,
    X86_64,
    Arm,
    Thumb,
    AArch64,
    RiscV32,
    RiscV64,
    Clr,
    Jvm,
    Wasm,
    /// Decoder-defined instruction set identity.
    Custom(u16),
}

impl InstructionSet {
    /// Native code is generally register based; managed bytecode is stack
    /// based (or hybrid where a VM has registers as well).
    pub const fn execution_model(self) -> ExecutionModel {
        match self {
            Self::Clr | Self::Jvm | Self::Wasm => ExecutionModel::StackBased,
            Self::X86
            | Self::X86_64
            | Self::Arm
            | Self::Thumb
            | Self::AArch64
            | Self::RiscV32
            | Self::RiscV64
            | Self::Custom(_) => ExecutionModel::RegisterBased,
        }
    }
}

/// Execution model for an instruction-set family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExecutionModel {
    RegisterBased,
    StackBased,
    Hybrid,
}

/// Mnemonic / opcode identity. Uses shared storage so copying instructions in
/// listings stays cheap. Classification must use [`InstructionFlags`],
/// [`ControlFlow`] and operand facts, not this string.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Mnemonic(Arc<str>);

impl Mnemonic {
    pub fn new(text: impl Into<Arc<str>>) -> Self {
        Self(text.into())
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Mnemonic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Register class. `Other` keeps room for architecture-specific register files
/// (predicate registers, vector masks, VM evaluation stack, etc.).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RegisterClass {
    GeneralPurpose,
    StackPointer,
    FramePointer,
    InstructionPointer,
    Flags,
    Segment,
    FloatingPoint,
    Simd,
    VectorMask,
    Predicate,
    Control,
    Debug,
    Other(u8),
}

/// A register, including aliases and partial-register views.
///
/// `index` identifies the register within its class for this architecture.
/// `alias_of` optionally names the full-width register index this register is
/// a view of (e.g. AL/AH are aliases of EAX/RAX, W1 is a view of X1).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Register {
    pub arch: InstructionSet,
    pub class: RegisterClass,
    /// Register index within the class (0-based).
    pub index: u16,
    /// Bit offset into the aliased full register.
    pub bit_offset: u16,
    /// Width of this register view in bits.
    pub width: u16,
    /// Canonical full-register index when this is a partial alias.
    pub alias_of: Option<u16>,
    /// Optional architecture-specific register extension id (e.g. mask).
    pub extension: Option<u16>,
    /// Decoder-supplied display name (e.g. `rax`, `v0`). Keeps UI formatting
    /// independent of architecture tables.
    pub name: Option<Arc<str>>,
}

impl Register {
    pub const fn new(
        arch: InstructionSet,
        class: RegisterClass,
        index: u16,
        width: u16,
    ) -> Self {
        Self {
            arch,
            class,
            index,
            bit_offset: 0,
            width,
            alias_of: None,
            extension: None,
            name: None,
        }
    }

    pub fn named(mut self, name: impl Into<Arc<str>>) -> Self {
        self.name = Some(name.into());
        self
    }

    pub fn partial(mut self, bit_offset: u16, width: u16, canonical: u16) -> Self {
        self.bit_offset = bit_offset;
        self.width = width;
        self.alias_of = Some(canonical);
        self
    }
}

/// Scalar immediate value. Width is in bits; values wider than 64 bits (e.g.
/// SIMD constants) can use `wide` bytes via [`Immediate::bytes`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Immediate {
    pub value: i128,
    pub width: u16,
    /// Optional raw immediate bytes for multi-lane SIMD/vector constants.
    pub bytes: Option<Arc<[u8]>>,
    pub signed: bool,
}

impl Immediate {
    pub const fn new(value: i128, width: u16, signed: bool) -> Self {
        Self {
            value,
            width,
            bytes: None,
            signed,
        }
    }

    pub fn bytes(bytes: impl Into<Arc<[u8]>>) -> Self {
        let bytes: Arc<[u8]> = bytes.into();
        let width = (bytes.len() * 8) as u16;
        Self {
            value: 0,
            width,
            bytes: Some(bytes),
            signed: false,
        }
    }

    pub fn with_bytes(mut self, bytes: impl Into<Arc<[u8]>>) -> Self {
        let bytes: Arc<[u8]> = bytes.into();
        self.bytes = Some(bytes);
        self
    }
}

/// Index-register scaling/extend controls (ARM UXTW/SXTW, shifts, etc.).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexExtend {
    None,
    ZeroExtend(u8),
    SignExtend(u8),
    Lsl(u8),
    Lsr(u8),
    Asr(u8),
    Ror(u8),
    Custom(u16),
}

/// Memory addressing mode summary. Detailed architecture behaviour is kept in
/// [`Memory::extension`] or [`ArchExtension`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AddressingMode {
    Absolute,
    BaseDisplacement,
    RegisterOffset,
    ScaledIndex,
    PcRelative,
    PreIndexed,
    PostIndexed,
    StackRelative,
    String,
    IoPort,
    Custom(u16),
}

/// Memory operand: base/index/scale/displacement plus extensions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Memory {
    pub segment: Option<Register>,
    pub base: Option<Register>,
    pub index: Option<Register>,
    pub scale: u8,
    pub displacement: i64,
    pub mode: AddressingMode,
    pub index_extend: Option<IndexExtend>,
    /// Optional extra architecture-specific addressing detail (e.g. ARM
    /// writeback, x86 address-size override, RISC-V rounding).
    pub extension: Option<u16>,
}

impl Memory {
    pub const fn new(mode: AddressingMode) -> Self {
        Self {
            segment: None,
            base: None,
            index: None,
            scale: 1,
            displacement: 0,
            mode,
            index_extend: None,
            extension: None,
        }
    }

    pub fn base(mut self, register: Register) -> Self {
        self.base = Some(register);
        self
    }
    pub fn index(mut self, register: Register, scale: u8) -> Self {
        self.index = Some(register);
        self.scale = scale;
        self
    }
    pub const fn displacement(mut self, displacement: i64) -> Self {
        self.displacement = displacement;
        self
    }
    pub fn segment(mut self, segment: Register) -> Self {
        self.segment = Some(segment);
        self
    }
}

/// Local variable / slot reference for managed bytecode and stack frames.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalVariable {
    /// Local/argument index. Negative can represent `this`/argument slots.
    pub index: i32,
    pub width: Option<u16>,
    pub name: Option<Arc<str>>,
}

/// VM stack value reference (e.g. JVM stack operand or CLR evaluation stack).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StackValue {
    /// Relative stack slot (0 = top of stack).
    pub slot: i16,
    /// Width in bits when the instruction specifies it.
    pub width: Option<u16>,
}

/// Kind of metadata reference used by managed bytecode (constant pool, token,
/// method/type/field descriptor, etc.).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MetadataKind {
    Type,
    Method,
    Field,
    String,
    CallSite,
    Constant,
    LocalSignature,
    Other(u16),
}

/// Reference to VM metadata (CLR token or JVM constant-pool index).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetadataRef {
    pub kind: MetadataKind,
    /// CLR token or JVM constant-pool index.
    pub token: u32,
    /// Optional resolved/display name.
    pub name: Option<Arc<str>>,
    /// Optional module / assembly / class qualification.
    pub owner: Option<Arc<str>>,
}

/// A branch or call target.
///
/// `Relative` is a signed displacement from the **end** of the instruction
/// (the next instruction address). Architectures whose branch base is the
/// instruction address or an architecturally biased PC (for example ARM's
/// `PC+8`, Thumb's `PC+4` and AArch64's current PC) have their decoders emit
/// an absolute [`Target::Direct`] address instead. Analysis code resolves
/// every target through [`Target::resolve`] or
/// [`Instruction::resolved_target`] so direct and relative forms behave
/// identically and no consumer re-implements the offset rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Target {
    Direct(Address),
    /// Signed displacement from the end of the instruction (bytes/bytecode).
    Relative(i64),
    /// Register/stack/media indirect target; the full expression lives in an
    /// operand if present.
    Indirect,
    Unknown,
}

fn offset_address(address: Address, delta: i64) -> Option<Address> {
    match address {
        Address::Virtual(value) | Address::FileOffset(value) => {
            let result = (value as i128).checked_add(delta as i128)?;
            u64::try_from(result).ok().map(|value| match address {
                Address::Virtual(_) => Address::Virtual(value),
                _ => Address::FileOffset(value),
            })
        }
        Address::MethodOffset(value) => {
            let result = (value as i128).checked_add(delta as i128)?;
            u32::try_from(result).ok().map(Address::MethodOffset)
        }
    }
}

impl Target {
    /// Resolve this target to an absolute address in the instruction's address
    /// space. `Relative` is applied to the end of the instruction
    /// (`instruction_address + instruction_size`).
    pub fn resolve(self, instruction_address: Address, instruction_size: u8) -> Option<Address> {
        match self {
            Self::Direct(address) => Some(address),
            Self::Relative(displacement) => offset_address(
                instruction_address,
                i64::from(instruction_size).checked_add(displacement)?,
            ),
            Self::Indirect | Self::Unknown => None,
        }
    }

    pub fn is_direct(self) -> bool {
        matches!(self, Self::Direct(_) | Self::Relative(_))
    }
}

/// Operand variants shared by native and managed instruction sets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Operand {
    Register(Register),
    Immediate(Immediate),
    Memory(Memory),
    BranchTarget(Target),
    LocalVariable(LocalVariable),
    StackValue(StackValue),
    MetadataRef(MetadataRef),
    /// Decoder-defined operand form that does not fit the common model.
    Custom(CustomOperand),
}

/// Extensible operand escape hatch. Keeps detail rather than discarding it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomOperand {
    pub tag: Arc<str>,
    pub payload: Arc<[u8]>,
}

/// Operand access is independent of operand identity/kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct OperandAccess(u8);

impl OperandAccess {
    pub const READ: Self = Self(0b0001);
    pub const WRITE: Self = Self(0b0010);
    pub const READ_WRITE: Self = Self(Self::READ.0 | Self::WRITE.0);
    pub const ADDRESS_ONLY: Self = Self(0b0100);
    pub const NONE: Self = Self(0);

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
    pub const fn reads(self) -> bool {
        self.0 & Self::READ.0 != 0
    }
    pub const fn writes(self) -> bool {
        self.0 & Self::WRITE.0 != 0
    }
    pub const fn is_address_only(self) -> bool {
        self.0 & Self::ADDRESS_ONLY.0 != 0
    }
}

/// Operand plus access metadata. `implicit` distinguishes operands not written
/// in the assembly text (e.g. x86 `CL` count, RAX/EDX in `mul`, flags, JVM
/// implicit stack/local accesses).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperandEntry {
    pub operand: Operand,
    pub access: OperandAccess,
    pub implicit: bool,
    /// Optional role hint for UI/analysis (e.g. destination, source, mask).
    pub role: Option<u16>,
}

impl OperandEntry {
    pub fn explicit(operand: Operand, access: OperandAccess) -> Self {
        Self {
            operand,
            access,
            implicit: false,
            role: None,
        }
    }

    pub fn implicit(operand: Operand, access: OperandAccess) -> Self {
        Self {
            operand,
            access,
            implicit: true,
            role: None,
        }
    }

    pub const fn with_role(mut self, role: u16) -> Self {
        self.role = Some(role);
        self
    }
}

/// Classification flags. Kept independent of mnemonic strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct InstructionFlags(u32);

impl InstructionFlags {
    pub const NONE: Self = Self(0);
    pub const PRIVILEGED: Self = Self(1 << 0);
    pub const ATOMIC: Self = Self(1 << 1);
    pub const SIMD: Self = Self(1 << 2);
    pub const FLOATING_POINT: Self = Self(1 << 3);
    pub const CRYPTO: Self = Self(1 << 4);
    pub const MEMORY_ACCESS: Self = Self(1 << 5);
    pub const STACK_OPERATION: Self = Self(1 << 6);
    pub const CALL: Self = Self(1 << 7);
    pub const BRANCH: Self = Self(1 << 8);
    pub const RETURN: Self = Self(1 << 9);
    pub const TRAP: Self = Self(1 << 10);
    pub const SYSTEM: Self = Self(1 << 11);
    pub const ILLEGAL: Self = Self(1 << 12);
    pub const PREFIX: Self = Self(1 << 13);
    pub const WIDE_ENCODING: Self = Self(1 << 14);
    pub const CONDITIONAL: Self = Self(1 << 15);
    pub const SET_FLAGS: Self = Self(1 << 16);
    pub const NO_OPERANDS: Self = Self(1 << 17);
    pub const VARIABLE_LENGTH: Self = Self(1 << 18);
    /// Pushes a pointer-sized value onto the stack (SP decremented).
    pub const STACK_PUSH: Self = Self(1 << 19);
    /// Pops a pointer-sized value from the stack (SP incremented).
    pub const STACK_POP: Self = Self(1 << 20);
    /// Explicitly decrements the stack pointer by an operand amount
    /// (for example `sub rsp, imm` or `sub sp, sp, #imm`).
    pub const STACK_POINTER_DECREMENT: Self = Self(1 << 21);
    /// Explicitly increments the stack pointer by an operand amount
    /// (for example `add rsp, imm` or `add sp, sp, #imm`).
    pub const STACK_POINTER_INCREMENT: Self = Self(1 << 22);

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// Condition kind. Architecture condition-code numbers live in extensions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Condition {
    Always,
    Conditional,
}

/// Control-flow classification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlFlow {
    Sequential,
    Branch {
        target: Target,
        condition: Condition,
    },
    Call {
        target: Target,
    },
    Return,
    IndirectBranch {
        target: Target,
    },
    Trap,
    Syscall,
}

impl ControlFlow {
    pub fn is_branch(&self) -> bool {
        matches!(self, Self::Branch { .. } | Self::IndirectBranch { .. })
    }
    pub fn is_call(&self) -> bool {
        matches!(self, Self::Call { .. })
    }
    pub fn is_return(&self) -> bool {
        matches!(self, Self::Return)
    }
    pub fn is_conditional(&self) -> bool {
        matches!(
            self,
            Self::Branch {
                condition: Condition::Conditional,
                ..
            }
        )
    }
    pub fn target(&self) -> Option<Target> {
        match self {
            Self::Branch { target, .. } | Self::Call { target } => Some(*target),
            Self::IndirectBranch { target } => Some(*target),
            _ => None,
        }
    }
}

/// Reference to original bytes without copying the file buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct ByteRef {
    /// Offset of the instruction bytes in the decoder's source buffer.
    pub offset: u64,
    /// Length in bytes.
    pub length: u8,
}

impl ByteRef {
    pub const fn new(offset: u64, length: u8) -> Self {
        Self { offset, length }
    }

    /// Borrow the original bytes from the source buffer.
    pub fn bytes<'a>(&self, source: &'a [u8]) -> Option<&'a [u8]> {
        let start = usize::try_from(self.offset).ok()?;
        let end = start.checked_add(self.length as usize)?;
        source.get(start..end)
    }
}

/// Encoding details common enough to keep on every instruction. Architecture
/// specific prefix / mask / condition detail lives in [`ArchExtension`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Encoding {
    pub bytes: ByteRef,
    /// Bit flags reserved for decoder-specific low-level encoding attributes
    /// that are useful to inspect without an extension allocation.
    pub flags: u16,
}

impl Encoding {
    pub const fn new(offset: u64, length: u8) -> Self {
        Self {
            bytes: ByteRef::new(offset, length),
            flags: 0,
        }
    }
}

/// x86/x86-64 extension data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct X86Extension {
    /// Raw legacy prefix bytes (e.g. 0x66, 0xF2, 0xF3, segment overrides).
    pub prefixes: Vec<u8>,
    /// REX prefix byte when present.
    pub rex: Option<u8>,
    /// VEX / EVEX / XOP encoding prefix bytes, if present.
    pub vex: Option<Arc<[u8]>>,
    /// EVEX/AVX-512 writemask register (k0..k7).
    pub mask_register: Option<u8>,
    /// AVX-512 zeroing-masking flag.
    pub zeroing: bool,
    /// Operand-size override in bits, when meaningful.
    pub operand_size: Option<u16>,
    /// Address-size override in bits.
    pub address_size: Option<u16>,
    /// Prefix lock / rep / repne state preserved separately from raw bytes.
    pub lock: bool,
    pub rep: bool,
    pub repne: bool,
}

impl Default for X86Extension {
    fn default() -> Self {
        Self {
            prefixes: Vec::new(),
            rex: None,
            vex: None,
            mask_register: None,
            zeroing: false,
            operand_size: None,
            address_size: None,
            lock: false,
            rep: false,
            repne: false,
        }
    }
}

/// ARM / AArch64 condition code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArmCondition {
    Eq,
    Ne,
    Cs,
    Cc,
    Mi,
    Pl,
    Vs,
    Vc,
    Hi,
    Ls,
    Ge,
    Lt,
    Gt,
    Le,
    Al,
    Nv,
    Custom(u8),
}

impl ArmCondition {
    /// Four-bit architectural condition encoding.
    pub const fn bits(self) -> u8 {
        match self {
            Self::Eq => 0,
            Self::Ne => 1,
            Self::Cs => 2,
            Self::Cc => 3,
            Self::Mi => 4,
            Self::Pl => 5,
            Self::Vs => 6,
            Self::Vc => 7,
            Self::Hi => 8,
            Self::Ls => 9,
            Self::Ge => 10,
            Self::Lt => 11,
            Self::Gt => 12,
            Self::Le => 13,
            Self::Al => 14,
            Self::Nv => 15,
            Self::Custom(value) => value & 0x0f,
        }
    }

    /// Decode a four-bit architectural condition encoding.
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0x0f {
            0 => Self::Eq,
            1 => Self::Ne,
            2 => Self::Cs,
            3 => Self::Cc,
            4 => Self::Mi,
            5 => Self::Pl,
            6 => Self::Vs,
            7 => Self::Vc,
            8 => Self::Hi,
            9 => Self::Ls,
            10 => Self::Ge,
            11 => Self::Lt,
            12 => Self::Gt,
            13 => Self::Le,
            14 => Self::Al,
            value => Self::Custom(value),
        }
    }
}

/// Execution state for architectures whose instruction set can switch modes
/// (ARM and Thumb interworking). Other architectures leave this `Unknown`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExecutionState {
    #[default]
    Unknown,
    Arm,
    Thumb,
}

impl ExecutionState {
    pub const fn from_iset(iset: InstructionSet) -> Self {
        match iset {
            InstructionSet::Arm => Self::Arm,
            InstructionSet::Thumb => Self::Thumb,
            _ => Self::Unknown,
        }
    }

    pub const fn is_arm_family(self) -> bool {
        matches!(self, Self::Arm | Self::Thumb)
    }
}

/// ARM/Thumb IT (If-Then) execution state. The condition and low four bits
/// correspond to the architectural ITSTATE accumulator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ItState {
    pub condition: ArmCondition,
    /// Four-bit ITSTATE mask. The lowest set bit marks the end of the block.
    pub mask: u8,
}

impl ItState {
    pub const fn new(condition: ArmCondition, mask: u8) -> Self {
        Self {
            condition,
            mask: mask & 0x0f,
        }
    }

    pub const fn from_bits(bits: u8) -> Option<Self> {
        if bits & 0x0f == 0 {
            None
        } else {
            Some(Self {
                condition: ArmCondition::from_bits(bits >> 4),
                mask: bits & 0x0f,
            })
        }
    }

    pub const fn bits(self) -> u8 {
        (self.condition.bits() << 4) | (self.mask & 0x0f)
    }

    /// Advance the ITSTATE accumulator as ARM `ITAdvance` does. Returns
    /// `None` once the block has ended.
    pub const fn advance(self) -> Option<Self> {
        let bits = self.bits();
        if bits & 0b111 == 0 {
            None
        } else {
            Self::from_bits((bits & 0xe0) | ((bits << 1) & 0x1f))
        }
    }

    pub const fn is_last(self) -> bool {
        self.mask == 0b1000
    }
}

/// How an instruction determines the execution state of its control-flow
/// target. Decoders emit this common-model fact so analysis never needs to
/// inspect instruction mnemonics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ExecutionStateTransition {
    /// The target remains in the current execution state.
    #[default]
    None,
    /// The target is always decoded in the named state (for example BLX
    /// immediate from ARM to Thumb or Thumb to ARM).
    SwitchTo(ExecutionState),
    /// The target state is selected by bit 0 of the target address (BX/BLX
    /// register and other interworking branches: 0 = ARM, 1 = Thumb).
    Interworking,
    /// Return to the caller's execution state; when a target address is known
    /// bit 0 selects ARM/Thumb exactly like interworking.
    Return,
}

impl ExecutionStateTransition {
    /// Execution state for a target at `target` entered from `current`.
    pub fn target_state(
        self,
        current: ExecutionState,
        target: Option<u64>,
    ) -> ExecutionState {
        match self {
            Self::None => current,
            Self::SwitchTo(state) => state,
            Self::Interworking | Self::Return => match target {
                Some(address) if address & 1 != 0 => ExecutionState::Thumb,
                Some(_) => ExecutionState::Arm,
                None => ExecutionState::Unknown,
            },
        }
    }

    /// Strip interworking address tag bits from a resolved target address.
    pub const fn normalize_target(self, target: u64) -> u64 {
        match self {
            Self::Interworking | Self::Return => target & !1,
            Self::None | Self::SwitchTo(_) => target,
        }
    }
}

/// Address plus decoded execution state used by analysis locations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AnalysisLocation {
    pub address: Address,
    pub execution_state: ExecutionState,
    pub it_state: Option<ItState>,
}

/// SIMD vector arrangement / lane metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimdInfo {
    /// Register width in bits (64, 128, 256, 512).
    pub width: u16,
    /// Element size in bits (8, 16, 32, 64, 128).
    pub element_bits: u8,
    /// Number of lanes, when fixed by the encoding/instruction.
    pub lanes: Option<u8>,
    /// Decoder-defined arrangement name/index (e.g. ARM arrangement specifier).
    pub arrangement: Option<u16>,
}

/// ARM / AArch64 extension data.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArmExtension {
    pub condition: Option<ArmCondition>,
    pub set_flags: bool,
    pub simd: Option<SimdInfo>,
    /// Raw arrangement / qualifier bits from the instruction encoding.
    pub encoding_qualifiers: u32,
    /// Optional shift applied to the immediate/register.
    pub shift: Option<IndexExtend>,
}

/// RISC-V extension data.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RiscVExtension {
    pub compressed: bool,
    pub rounding_mode: Option<u8>,
    pub vector_lmul: Option<u8>,
    pub predicate_mask: Option<Register>,
    pub raw_prefix: Option<u8>,
}

/// CLR IL extension data.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClrExtension {
    /// Raw opcode bytes (one- or two-byte IL opcode).
    pub opcode: Vec<u8>,
    /// Whether this is a two-byte `0xFE` prefixed opcode.
    pub two_byte: bool,
    /// Optional exception-handling / region marker if supplied by decoder.
    pub region: Option<u32>,
}

/// JVM bytecode extension data.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JvmExtension {
    pub opcode: u8,
    pub wide: bool,
    /// True when the branch target is a signed 16-bit offset (`goto_w` etc.).
    pub wide_branch: bool,
    /// Optional resolved constant-pool tag / descriptor detail.
    pub constant_tag: Option<u8>,
}

/// WebAssembly instruction extension data.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WasmExtension {
    /// Primary opcode byte for core instructions.
    pub opcode: u8,
    /// Prefix byte for prefixed opcode families (`0xFB`-`0xFE`).
    pub prefix: Option<u8>,
    /// Sub-opcode within a prefixed family.
    pub sub_opcode: Option<u32>,
}

/// Extensible, decoder-supplied detail that does not fit the common model.
/// A decoder may emit several entries; none should be silently dropped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArchExtension {
    X86(X86Extension),
    Arm(ArmExtension),
    RiscV(RiscVExtension),
    Clr(ClrExtension),
    Jvm(JvmExtension),
    Wasm(WasmExtension),
    /// Open extension for future decoders/architectures without editing the
    /// shared enum. Payload is an opaque but inspectable byte blob.
    Custom {
        namespace: Arc<str>,
        tag: Arc<str>,
        payload: Arc<[u8]>,
    },
}

/// Data operation performed by an instruction, derived by the decoder from
/// its native opcode/encoding rather than from rendered mnemonic text. Analysis
/// uses this to track pointer arithmetic and address formation without
/// architecture-specific string checks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum DataOperation {
    /// Not a recognised data-flow operation (control flow, compare, unknown).
    #[default]
    Unknown,
    /// Copy a value or load from memory into a destination.
    Move,
    /// Compute an effective address without accessing memory (`lea`, `adr`).
    AddressOf,
    /// Integer/pointer addition.
    Add,
    /// Integer/pointer subtraction.
    Subtract,
    /// Integer/pointer multiplication or scaling.
    Multiply,
    /// Logical/bitwise operation.
    Bitwise,
    /// Shift or rotate operation.
    Shift,
}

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

/// Independent analysis results derived from [`Instruction`] facts.
/// Kept separate so inferred facts are never confused with decoder output.
pub mod analysis {
    use super::*;

    /// Register access derived from explicit and implicit register operands.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct RegisterEffects {
        pub reads: Vec<Register>,
        pub writes: Vec<Register>,
        /// Registers read and written (e.g. `add eax, ebx`, `pop rbp`).
        pub read_writes: Vec<Register>,
    }

    impl RegisterEffects {
        pub fn is_empty(&self) -> bool {
            self.reads.is_empty() && self.writes.is_empty() && self.read_writes.is_empty()
        }
    }

    /// Memory effects from memory operands and stack-oriented instructions.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct MemoryEffects {
        pub reads: Vec<Memory>,
        pub writes: Vec<Memory>,
        pub read_writes: Vec<Memory>,
        /// Net stack pointer delta in bytes when determinable.
        pub stack_delta: Option<i32>,
    }

    /// Inferred control-flow relation for one instruction.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct FlowEffects {
        pub fallthrough: bool,
        pub branch_targets: Vec<Target>,
        pub is_call: bool,
        pub is_return: bool,
        pub is_indirect: bool,
    }

    /// Aggregated derived facts for an instruction.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct InstructionAnalysis {
        pub registers: RegisterEffects,
        pub memory: MemoryEffects,
        pub flow: Option<FlowEffects>,
    }

    fn classify_register(
        effects: &mut RegisterEffects,
        operand: &Operand,
        access: OperandAccess,
        implicit: bool,
    ) {
        let _ = implicit;
        let Operand::Register(reg) = operand else {
            return;
        };
        match (access.reads(), access.writes()) {
            (true, true) => effects.read_writes.push(reg.clone()),
            (true, false) => effects.reads.push(reg.clone()),
            (false, true) => effects.writes.push(reg.clone()),
            _ => {}
        }
    }

    fn classify_memory(
        effects: &mut MemoryEffects,
        operand: &Operand,
        access: OperandAccess,
    ) {
        let Operand::Memory(mem) = operand else {
            return;
        };
        match (access.reads(), access.writes()) {
            (true, true) => effects.read_writes.push(mem.clone()),
            (true, false) => effects.reads.push(mem.clone()),
            (false, true) => effects.writes.push(mem.clone()),
            _ => {}
        }
    }

    /// Explicit memory operands' base/index registers are also read even when
    /// the operand itself is address-only or a write (address computation
    /// reads the base/index).
    fn address_registers(effects: &mut RegisterEffects, operand: &Operand) {
        let Operand::Memory(mem) = operand else {
            return;
        };
        for reg in [mem.base.clone(), mem.index.clone()].into_iter().flatten() {
            if !effects.reads.contains(&reg)
                && !effects.read_writes.contains(&reg)
                && !effects.writes.contains(&reg)
            {
                effects.reads.push(reg);
            }
        }
    }

    /// Derive register/memory/flow effects solely from common-model facts.
    /// This never inspects mnemonic strings.
    pub fn analyze(instruction: &Instruction) -> InstructionAnalysis {
        let mut out = InstructionAnalysis::default();
        for entry in &instruction.operands {
            classify_register(&mut out.registers, &entry.operand, entry.access, entry.implicit);
            classify_memory(&mut out.memory, &entry.operand, entry.access);
            address_registers(&mut out.registers, &entry.operand);
        }

        // Stack delta heuristics driven by explicit stack-pointer operands and
        // stack flags, not mnemonics.
        let sp = instruction
            .operands
            .iter()
            .find(|e| {
                matches!(
                    e.operand,
                    Operand::Register(Register {
                        class: RegisterClass::StackPointer,
                        ..
                    })
                )
            });
        if instruction.flags.contains(InstructionFlags::STACK_OPERATION) {
            if let Some(entry) = sp {
                if let Operand::Register(_) = entry.operand {
                    if let Some(imm) = instruction.operands.iter().find_map(|e| {
                        if let Operand::Immediate(imm) = &e.operand {
                            Some(imm.value)
                        } else {
                            None
                        }
                    }) {
                        out.memory.stack_delta = i32::try_from(imm).ok();
                    }
                }
            }
        }

        // Flow effects from control-flow classification.
        let flow = match &instruction.control_flow {
            ControlFlow::Sequential => FlowEffects {
                fallthrough: true,
                branch_targets: Vec::new(),
                is_call: false,
                is_return: false,
                is_indirect: false,
            },
            ControlFlow::Branch { target, condition } => FlowEffects {
                fallthrough: *condition == Condition::Conditional
                    || matches!(target, Target::Indirect | Target::Unknown),
                branch_targets: vec![*target],
                is_call: false,
                is_return: false,
                is_indirect: matches!(target, Target::Indirect | Target::Unknown),
            },
            ControlFlow::Call { target } => FlowEffects {
                fallthrough: true,
                branch_targets: vec![*target],
                is_call: true,
                is_return: false,
                is_indirect: matches!(target, Target::Indirect | Target::Unknown),
            },
            ControlFlow::Return => FlowEffects {
                fallthrough: false,
                branch_targets: Vec::new(),
                is_call: false,
                is_return: true,
                is_indirect: false,
            },
            ControlFlow::IndirectBranch { target } => FlowEffects {
                fallthrough: false,
                branch_targets: vec![*target],
                is_call: false,
                is_return: false,
                is_indirect: true,
            },
            ControlFlow::Trap | ControlFlow::Syscall => FlowEffects {
                fallthrough: false,
                branch_targets: Vec::new(),
                is_call: false,
                is_return: false,
                is_indirect: false,
            },
        };
        out.flow = Some(flow);
        out
    }

    /// Derive register read/write sets for a sequence without mutating
    /// decoded facts.
    pub fn register_effects(instruction: &Instruction) -> RegisterEffects {
        analyze(instruction).registers
    }

    pub fn memory_effects(instruction: &Instruction) -> MemoryEffects {
        analyze(instruction).memory
    }

    pub fn flow_effects(instruction: &Instruction) -> Option<FlowEffects> {
        analyze(instruction).flow
    }
}

#[cfg(test)]
mod tests {
    use super::analysis::*;
    use super::*;

    fn reg(
        iset: InstructionSet,
        class: RegisterClass,
        index: u16,
        width: u16,
    ) -> Register {
        Register::new(iset, class, index, width)
    }

    #[test]
    fn address_kinds_are_distinct() {
        assert_ne!(Address::FileOffset(0x10), Address::Virtual(0x10));
        assert_ne!(Address::MethodOffset(0x10), Address::Virtual(0x10));
        assert_eq!(Address::Virtual(0x1000).as_u64(), Some(0x1000));
        assert_eq!(Address::MethodOffset(4).as_u64(), None);
    }

    #[test]
    fn represents_x86_simd_masking_memory_and_partial_register() {
        // vaddps zmm0 {k1}{z}, zmm1, [rax + rbx*4 - 0x20]
        let rax = reg(InstructionSet::X86_64, RegisterClass::GeneralPurpose, 0, 64);
        let rbx = reg(InstructionSet::X86_64, RegisterClass::GeneralPurpose, 3, 64);
        let zmm0 = reg(InstructionSet::X86_64, RegisterClass::Simd, 0, 512);
        let zmm1 = reg(InstructionSet::X86_64, RegisterClass::Simd, 1, 512);
        let mut mem = Memory::new(AddressingMode::ScaledIndex)
            .base(rax.clone())
            .index(rbx.clone(), 4)
            .displacement(-0x20);
        mem.extension = Some(1);

        let insn = Instruction::new(
            Address::Virtual(0x401000),
            6,
            InstructionSet::X86_64,
            "vaddps",
            0,
        )
        .with_flags(InstructionFlags::SIMD.union(InstructionFlags::MEMORY_ACCESS))
        .with_operand(OperandEntry::explicit(
            Operand::Register(zmm0),
            OperandAccess::WRITE,
        ))
        .with_operand(OperandEntry::explicit(
            Operand::Register(zmm1),
            OperandAccess::READ,
        ))
        .with_operand(OperandEntry::explicit(
            Operand::Memory(mem),
            OperandAccess::READ,
        ))
        .with_extension(ArchExtension::X86(X86Extension {
            prefixes: vec![0x62, 0xF1, 0x7C, 0x49],
            rex: None,
            vex: Some(Arc::from([0x62u8, 0xF1, 0x7C, 0x49])),
            mask_register: Some(1),
            zeroing: true,
            operand_size: Some(512),
            address_size: Some(64),
            lock: false,
            rep: false,
            repne: false,
        }));
        assert_eq!(insn.size, 6);
        assert!(insn.flags.contains(InstructionFlags::SIMD));
        assert!(insn.reads_memory());
        let Some(ArchExtension::X86(x86)) = insn.extensions.first() else {
            panic!("missing x86 extension");
        };
        assert_eq!(x86.mask_register, Some(1));
        assert!(x86.zeroing);
        assert_eq!(insn.operands.len(), 3);

        // Partial register view: AH aliases RAX bits 8..16.
        let ah = reg(InstructionSet::X86_64, RegisterClass::GeneralPurpose, 4, 8)
            .partial(8, 8, 0);
        assert_eq!(ah.alias_of, Some(0));
        assert_eq!(ah.bit_offset, 8);
        assert_eq!(ah.width, 8);
        assert_eq!(rax.width, 64);
    }

    #[test]
    fn represents_x86_implicit_operands_and_call() {
        // mul rbx: implicit RAX read, RDX:RAX write
        let rax = reg(InstructionSet::X86_64, RegisterClass::GeneralPurpose, 0, 64);
        let rbx = reg(InstructionSet::X86_64, RegisterClass::GeneralPurpose, 3, 64);
        let rdx = reg(InstructionSet::X86_64, RegisterClass::GeneralPurpose, 2, 64);
        let insn = Instruction::new(
            Address::Virtual(0x401010),
            3,
            InstructionSet::X86_64,
            "mul",
            0,
        )
        .with_flags(InstructionFlags::SET_FLAGS)
        .with_operand(OperandEntry::explicit(
            Operand::Register(rbx.clone()),
            OperandAccess::READ,
        ))
        .with_operand(OperandEntry::implicit(
            Operand::Register(rax.clone()),
            OperandAccess::READ_WRITE,
        ))
        .with_operand(OperandEntry::implicit(
            Operand::Register(rdx.clone()),
            OperandAccess::WRITE,
        ));
        let effects = register_effects(&insn);
        assert!(effects.reads.contains(&rbx));
        assert!(effects.read_writes.contains(&rax));
        assert!(effects.writes.contains(&rdx));

        // call rax (indirect call)
        let call = Instruction::new(
            Address::Virtual(0x401013),
            2,
            InstructionSet::X86_64,
            "call",
            3,
        )
        .with_flags(InstructionFlags::CALL)
        .with_control_flow(ControlFlow::Call {
            target: Target::Indirect,
        })
        .with_operand(OperandEntry::explicit(
            Operand::Register(rax.clone()),
            OperandAccess::READ,
        ));
        let flow = flow_effects(&call).unwrap();
        assert!(flow.is_call);
        assert!(flow.is_indirect);
        assert!(flow.fallthrough);
    }

    #[test]
    fn represents_aarch64_condition_simd_and_pre_post_indexing() {
        // ldr q0, [x1, #16]!  (pre-indexed), condition AL, SIMD 128/8
        let x1 = reg(InstructionSet::AArch64, RegisterClass::GeneralPurpose, 1, 64);
        let q0 = reg(InstructionSet::AArch64, RegisterClass::Simd, 0, 128);
        let mut mem = Memory::new(AddressingMode::PreIndexed)
            .base(x1.clone())
            .displacement(16);
        mem.extension = Some(7);
        let insn = Instruction::new(
            Address::Virtual(0x1000),
            4,
            InstructionSet::AArch64,
            "ldr",
            0x40,
        )
        .with_flags(InstructionFlags::SIMD.union(InstructionFlags::MEMORY_ACCESS))
        .with_operand(OperandEntry::explicit(
            Operand::Register(q0),
            OperandAccess::WRITE,
        ))
        .with_operand(OperandEntry::explicit(
            Operand::Memory(mem),
            OperandAccess::READ,
        ))
        .with_operand(OperandEntry::implicit(
            Operand::Register(x1.clone()),
            OperandAccess::WRITE,
        ))
        .with_extension(ArchExtension::Arm(ArmExtension {
            condition: Some(ArmCondition::Al),
            set_flags: false,
            simd: Some(SimdInfo {
                width: 128,
                element_bits: 8,
                lanes: Some(16),
                arrangement: Some(4),
            }),
            encoding_qualifiers: 0x3C00,
            shift: None,
        }));
        let ArchExtension::Arm(arm) = &insn.extensions[0] else {
            panic!("missing arm extension");
        };
        assert_eq!(arm.condition, Some(ArmCondition::Al));
        assert_eq!(arm.simd.as_ref().unwrap().lanes, Some(16));
        let effects = memory_effects(&insn);
        assert_eq!(effects.reads.len(), 1);
        assert_eq!(effects.reads[0].mode.clone(), AddressingMode::PreIndexed);
        assert!(effects.reads[0].base.clone().unwrap().class == RegisterClass::GeneralPurpose);
    }

    #[test]
    fn represents_riscv_compressed_and_scaled_memory() {
        // c.ld a0, 8(a1) compressed; plus vector extension detail
        let a0 = reg(InstructionSet::RiscV64, RegisterClass::GeneralPurpose, 10, 64);
        let a1 = reg(InstructionSet::RiscV64, RegisterClass::GeneralPurpose, 11, 64);
        let mem = Memory::new(AddressingMode::BaseDisplacement)
            .base(a1)
            .displacement(8);
        let insn = Instruction::new(
            Address::Virtual(0x2000),
            2,
            InstructionSet::RiscV64,
            "c.ld",
            0x10,
        )
        .with_flags(InstructionFlags::MEMORY_ACCESS)
        .with_operand(OperandEntry::explicit(
            Operand::Register(a0),
            OperandAccess::WRITE,
        ))
        .with_operand(OperandEntry::explicit(
            Operand::Memory(mem),
            OperandAccess::READ,
        ))
        .with_extension(ArchExtension::RiscV(RiscVExtension {
            compressed: true,
            rounding_mode: Some(7),
            vector_lmul: Some(2),
            predicate_mask: None,
            raw_prefix: None,
        }));
        let ArchExtension::RiscV(rv) = &insn.extensions[0] else {
            panic!("missing riscv extension");
        };
        assert!(rv.compressed);
        assert_eq!(rv.vector_lmul, Some(2));
        assert_eq!(insn.size, 2);
    }

    #[test]
    fn represents_clr_stack_metadata_and_call() {
        // call instance void [mscorlib]System.Console::WriteLine(string)
        let metadata = MetadataRef {
            kind: MetadataKind::Method,
            token: 0x0A00000A,
            name: Some(Arc::from("System.Console::WriteLine")),
            owner: Some(Arc::from("mscorlib")),
        };
        let insn = Instruction::new(
            Address::MethodOffset(0x1A),
            5,
            InstructionSet::Clr,
            "call",
            0x20,
        )
        .with_flags(InstructionFlags::CALL.union(InstructionFlags::STACK_OPERATION))
        .with_control_flow(ControlFlow::Call {
            target: Target::Direct(Address::MethodOffset(0x1A)),
        })
        .with_operand(OperandEntry::implicit(
            Operand::StackValue(StackValue {
                slot: 0,
                width: Some(32),
            }),
            OperandAccess::READ,
        ))
        .with_operand(OperandEntry::explicit(
            Operand::MetadataRef(metadata),
            OperandAccess::READ,
        ))
        .with_extension(ArchExtension::Clr(ClrExtension {
            opcode: vec![0x28],
            two_byte: false,
            region: Some(1),
        }));
        assert_eq!(insn.iset.execution_model(), ExecutionModel::StackBased);
        assert!(matches!(
            insn.operands[0].operand,
            Operand::StackValue(_)
        ));
        let flow = flow_effects(&insn).unwrap();
        assert!(flow.is_call);
        assert!(flow.fallthrough);
        let Some(ArchExtension::Clr(clr)) = insn.extensions.first() else {
            panic!("missing clr extension");
        };
        assert_eq!(clr.opcode, vec![0x28]);
        assert!(!clr.two_byte);
    }

    #[test]
    fn represents_jvm_locals_wide_branch_metadata_and_return() {
        // iload_2 / invokevirtual java/lang/Object.toString()Ljava/lang/String;
        let local = LocalVariable {
            index: 2,
            width: Some(32),
            name: Some(Arc::from("this")),
        };
        let iload = Instruction::new(
            Address::MethodOffset(0),
            1,
            InstructionSet::Jvm,
            "iload_2",
            0x100,
        )
        .with_flags(InstructionFlags::STACK_OPERATION)
        .with_operand(OperandEntry::explicit(
            Operand::LocalVariable(local.clone()),
            OperandAccess::READ,
        ))
        .with_operand(OperandEntry::implicit(
            Operand::StackValue(StackValue {
                slot: 0,
                width: Some(32),
            }),
            OperandAccess::WRITE,
        ))
        .with_extension(ArchExtension::Jvm(JvmExtension {
            opcode: 0x1C,
            wide: false,
            wide_branch: false,
            constant_tag: None,
        }));
        assert_eq!(iload.iset.execution_model(), ExecutionModel::StackBased);
        assert_eq!(iload.operands.len(), 2);

        // invokevirtual #42
        let invoke = Instruction::new(
            Address::MethodOffset(1),
            3,
            InstructionSet::Jvm,
            "invokevirtual",
            0x101,
        )
        .with_flags(InstructionFlags::CALL.union(InstructionFlags::STACK_OPERATION))
        .with_control_flow(ControlFlow::Call {
            target: Target::Unknown,
        })
        .with_operand(OperandEntry::explicit(
            Operand::MetadataRef(MetadataRef {
                kind: MetadataKind::Method,
                token: 42,
                name: Some(Arc::from("java/lang/Object.toString")),
                owner: Some(Arc::from("java/lang/Object")),
            }),
            OperandAccess::READ,
        ))
        .with_operand(OperandEntry::implicit(
            Operand::StackValue(StackValue {
                slot: 0,
                width: Some(32),
            }),
            OperandAccess::READ,
        ))
        .with_extension(ArchExtension::Jvm(JvmExtension {
            opcode: 0xB6,
            wide: false,
            wide_branch: false,
            constant_tag: Some(10),
        }));

        assert!(invoke.is_branch() == false);
        assert!(invoke.control_flow.is_call());

        // goto_w 0x7FFF0000
        let branch = Instruction::new(
            Address::MethodOffset(4),
            5,
            InstructionSet::Jvm,
            "goto_w",
            0x104,
        )
        .with_flags(InstructionFlags::BRANCH)
        .with_control_flow(ControlFlow::Branch {
            target: Target::Direct(Address::MethodOffset(0x1234)),
            condition: Condition::Always,
        })
        .with_extension(ArchExtension::Jvm(JvmExtension {
            opcode: 0xC8,
            wide: false,
            wide_branch: true,
            constant_tag: None,
        }));

        let flow = flow_effects(&branch).unwrap();
        assert!(!flow.fallthrough);
        assert_eq!(
            flow.branch_targets,
            vec![Target::Direct(Address::MethodOffset(0x1234))]
        );

        // return
        let ret = Instruction::new(
            Address::MethodOffset(9),
            1,
            InstructionSet::Jvm,
            "return",
            0x109,
        )
        .with_flags(InstructionFlags::RETURN)
        .with_control_flow(ControlFlow::Return);
        let flow = flow_effects(&ret).unwrap();
        assert!(flow.is_return);
        assert!(!flow.fallthrough);
    }

    #[test]
    fn encodes_bytes_by_reference_without_copying() {
        let source = [0x48u8, 0x89, 0xD8, 0xC3];
        let insn = Instruction::new(
            Address::Virtual(0x100),
            3,
            InstructionSet::X86_64,
            "mov",
            0,
        );
        assert_eq!(insn.raw_bytes(&source), Some(&source[..3]));
        assert_eq!(insn.encoding.bytes, ByteRef::new(0, 3));
        assert_eq!(insn.raw_bytes(&source[..2]), None);
    }

    #[test]
    fn custom_extension_and_operand_preserve_unknown_decoder_detail() {
        let insn = Instruction::new(
            Address::FileOffset(0x50),
            2,
            InstructionSet::Custom(42),
            "weird",
            0x50,
        )
        .with_operand(OperandEntry::explicit(
            Operand::Custom(CustomOperand {
                tag: Arc::from("sve-predicate"),
                payload: Arc::from([1u8, 2, 3]),
            }),
            OperandAccess::READ,
        ))
        .with_extension(ArchExtension::Custom {
            namespace: Arc::from("decoderX"),
            tag: Arc::from("unmapped-modifier"),
            payload: Arc::from([0xAA, 0xBB]),
        });
        assert_eq!(insn.iset, InstructionSet::Custom(42));
        assert_eq!(insn.extensions.len(), 1);
    }

    #[test]
    fn analysis_derives_address_registers_and_stack_delta_without_mnemonics() {
        // push rbp: RSP read-write, memory write, stack delta -8
        let rsp = reg(InstructionSet::X86_64, RegisterClass::StackPointer, 4, 64);
        let rbp = reg(InstructionSet::X86_64, RegisterClass::GeneralPurpose, 5, 64);
        let mem = Memory::new(AddressingMode::StackRelative)
            .base(rsp.clone())
            .displacement(-8);
        let push = Instruction::new(
            Address::Virtual(0x1000),
            1,
            InstructionSet::X86_64,
            "push",
            0,
        )
        .with_flags(InstructionFlags::STACK_OPERATION.union(InstructionFlags::MEMORY_ACCESS))
        .with_operand(OperandEntry::implicit(
            Operand::Register(rsp.clone()),
            OperandAccess::READ_WRITE,
        ))
        .with_operand(OperandEntry::implicit(
            Operand::Memory(mem),
            OperandAccess::WRITE,
        ))
        .with_operand(OperandEntry::explicit(
            Operand::Register(rbp.clone()),
            OperandAccess::READ,
        ));
        let effects = register_effects(&push);
        assert!(effects.read_writes.contains(&rsp));
        assert!(effects.reads.contains(&rbp));
        let mem_effects = memory_effects(&push);
        assert_eq!(mem_effects.writes.len(), 1);
    }
    #[test]
    fn relative_targets_resolve_from_instruction_end() {
        use crate::{Address, Target};
        // Forward and backward relative branches with different lengths.
        assert_eq!(Target::Relative(3).resolve(Address::Virtual(0x1000), 2), Some(Address::Virtual(0x1005)));
        assert_eq!(Target::Relative(-2).resolve(Address::Virtual(0x1000), 2), Some(Address::Virtual(0x1000)));
        assert_eq!(Target::Relative(-8).resolve(Address::Virtual(0x1000), 4), Some(Address::Virtual(0xFFC)));
        assert_eq!(Target::Relative(0).resolve(Address::FileOffset(0x20), 5), Some(Address::FileOffset(0x25)));
        assert_eq!(Target::Relative(4).resolve(Address::MethodOffset(0x10), 2), Some(Address::MethodOffset(0x16)));
        assert_eq!(Target::Relative(-0x20).resolve(Address::MethodOffset(0x10), 1), None);
        assert_eq!(Target::Direct(Address::Virtual(0x2000)).resolve(Address::Virtual(0x1000), 7), Some(Address::Virtual(0x2000)));
        assert_eq!(Target::Indirect.resolve(Address::Virtual(0x1000), 7), None);
        let mut insn = Instruction::new(Address::Virtual(0x1000), 5, InstructionSet::X86_64, "jmp", 0);
        insn.control_flow = ControlFlow::Branch {
            target: Target::Relative(0x20),
            condition: Condition::Always,
        };
        assert_eq!(insn.resolved_target(Target::Relative(0x20)), Some(Address::Virtual(0x1025)));
    }

}
