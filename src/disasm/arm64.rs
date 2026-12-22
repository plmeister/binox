//! AArch64 (ARM64) instruction set.
//!
//! Thin application wrapper around the standalone `inst-decoders` AArch64
//! backend (exarmo-aarch64), including general-purpose, floating-point,
//! Advanced SIMD (NEON) and SVE.

use super::Instruction;

/// SIMD / vector extensions decoded for AArch64.
#[allow(dead_code)]
pub const SIMD_EXTENSIONS: &[&str] = &["NEON", "Advanced SIMD", "SVE", "SVE2", "FP/SIMD"];

pub fn disassemble(
    bytes: &[u8],
    address: u64,
    max_instructions: usize,
) -> Result<Vec<Instruction>, String> {
    inst_decoders::arm64::disassemble(bytes, inst_model::Address::Virtual(address), max_instructions)
}
