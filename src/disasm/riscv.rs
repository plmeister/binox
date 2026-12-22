//! RISC-V RV32/RV64 instruction set.
//!
//! Thin application wrapper around the standalone `inst-decoders` RISC-V
//! backend (disc-v), including the compressed, floating-point, atomic and
//! vector extensions.

use super::{Arch, Instruction};

/// SIMD / vector extensions decoded for RISC-V.
#[allow(dead_code)]
pub const SIMD_EXTENSIONS: &[&str] = &["RVV 1.0", "Zvbb", "Zvbc", "Zvkg", "Zvkned", "Zvknh"];

pub fn disassemble(
    arch_kind: Arch,
    bytes: &[u8],
    address: u64,
    max_instructions: usize,
) -> Result<Vec<Instruction>, String> {
    let rv64 = match arch_kind {
        Arch::RiscV32 => false,
        Arch::RiscV64 => true,
        _ => return Err(format!("{arch_kind:?} is not a RISC-V mode")),
    };
    inst_decoders::riscv::disassemble(rv64, bytes, inst_model::Address::Virtual(address), max_instructions)
}
