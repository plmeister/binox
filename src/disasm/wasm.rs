//! WebAssembly bytecode.
//!
//! Thin application wrapper around the standalone `inst-decoders` WASM
//! backend. Addresses are file offsets inside the module.

use super::Instruction;

/// SIMD / vector-related WASM proposals surfaced by the decoder.
#[allow(dead_code)]
pub const SIMD_EXTENSIONS: &[&str] = &["SIMD (v128, 0xFD)", "Threads/Atomics (0xFE)", "GC (0xFB)"];

pub fn disassemble(
    bytes: &[u8],
    base_offset: u64,
    max_instructions: usize,
) -> Result<Vec<Instruction>, String> {
    inst_decoders::wasm::disassemble(
        bytes,
        inst_model::Address::FileOffset(base_offset),
        max_instructions,
    )
}
