//! CLR / CIL bytecode.
//!
//! Thin application wrapper around the standalone `inst-decoders` CLR backend
//! (dotscope). Addresses are method byte offsets.

use super::Instruction;

/// SIMD / vector-related CLR surface.
#[allow(dead_code)]
pub const SIMD_EXTENSIONS: &[&str] = &["Vector128/256/512", "System.Runtime.Intrinsics"];

pub fn disassemble(
    bytes: &[u8],
    base_offset: u32,
    max_instructions: usize,
) -> Result<Vec<Instruction>, String> {
    inst_decoders::clr::disassemble(
        bytes,
        inst_model::Address::MethodOffset(base_offset),
        max_instructions,
    )
}
