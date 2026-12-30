use std::sync::Arc;
use super::*;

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
    Proto,
    MethodHandle,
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
