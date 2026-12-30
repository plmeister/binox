use std::fmt;
use std::sync::Arc;
use super::*;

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
