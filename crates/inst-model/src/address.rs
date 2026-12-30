
/// A position in a binary. These units are never interchangeable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Address {
    /// Address from the start of a file or section image.
    FileOffset(u64),
    /// Virtual address in the process address space.
    Virtual(u64),
    /// Byte offset inside a managed bytecode method body (CLR / JVM / DEX).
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
    /// Dalvik bytecode from Android DEX / APK files.
    Dex,
    /// Decoder-defined instruction set identity.
    Custom(u16),
}

impl InstructionSet {
    /// Native code is generally register based; managed bytecode is stack
    /// based (or hybrid where a VM has registers as well).
    pub const fn execution_model(self) -> ExecutionModel {
        match self {
            Self::Clr | Self::Jvm | Self::Wasm => ExecutionModel::StackBased,
            Self::Dex => ExecutionModel::Hybrid,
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
