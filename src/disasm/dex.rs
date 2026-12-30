//! Android DEX / Dalvik bytecode.
//!
//! Thin application wrapper around the standalone `inst-decoders` DEX backend.
//! Addresses are method-relative code-unit offsets (bytes) or file offsets.

use super::Instruction;

/// Instruction-set surface decoded for DEX/Dalvik.
#[allow(dead_code)]
pub const SIMD_EXTENSIONS: &[&str] = &["DEX 035–039 (Dalvik bytecode)", "Android packed/sparse switch payloads"];

pub fn disassemble(
    bytes: &[u8],
    base_offset: u32,
    max_instructions: usize,
) -> Result<Vec<Instruction>, String> {
    inst_decoders::dex::disassemble(
        bytes,
        inst_model::Address::MethodOffset(base_offset),
        max_instructions,
    )
}
