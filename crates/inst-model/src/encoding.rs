use std::sync::Arc;
use super::*;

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

/// Dalvik bytecode extension data.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DexExtension {
    /// Primary opcode byte.
    pub opcode: u8,
    /// Encoded instruction width in 16-bit code units (1-5, or full payload).
    pub code_units: u8,
    /// Metadata index space referenced by the instruction, when any.
    pub index_kind: Option<DexIndexKind>,
}

/// DEX metadata index space referenced by an instruction operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DexIndexKind {
    String,
    Type,
    Field,
    Method,
    Proto,
    CallSite,
    MethodHandle,
}

impl DexIndexKind {
    /// High bits used to keep separate DEX index spaces distinct in common
    /// `MetadataRef::token` values and analysis call edges.
    pub const fn token_base(self) -> u32 {
        match self {
            Self::String => 0x0100_0000,
            Self::Type => 0x0200_0000,
            Self::Field => 0x0300_0000,
            Self::Method => 0x0400_0000,
            Self::Proto => 0x0500_0000,
            Self::CallSite => 0x0600_0000,
            Self::MethodHandle => 0x0700_0000,
        }
    }

    pub const fn token(self, index: u32) -> u32 {
        self.token_base() | (index & 0x00FF_FFFF)
    }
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
    Dex(DexExtension),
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
