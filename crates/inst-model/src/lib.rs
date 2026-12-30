//! Binox common instruction model (`inst-model`).
//!
//! A compact, architecture-independent description of decoded instructions for
//! register-based native code and stack-based managed bytecode. Decoders
//! produce this model; UI and analysis code consume it without depending on a
//! particular disassembly library. Anything that does not fit the common model
//! is preserved in [`ArchExtension`] rather than dropped.

mod address;
mod register;
mod operand;
mod encoding;
mod instruction;
pub mod analysis;

#[cfg(test)]
mod tests;

pub use address::*;
pub use register::*;
pub use operand::*;
pub use encoding::*;
pub use instruction::*;
