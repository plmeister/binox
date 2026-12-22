//! AArch64 (ARM64) instruction set.
//!
//! Little-endian decodes include general-purpose, floating-point, Advanced
//! SIMD (NEON), and SVE encodings supported by Capstone.

use capstone::prelude::*;
use capstone::{Endian, arch};

use super::{Arch, Instruction, collect};

/// SIMD / vector extensions decoded for AArch64.
#[allow(dead_code)]
pub const SIMD_EXTENSIONS: &[&str] = &["NEON", "Advanced SIMD", "SVE", "SVE2", "FP/SIMD"];

pub fn disassemble(
    bytes: &[u8],
    address: u64,
    max_instructions: usize,
) -> Result<Vec<Instruction>, String> {
    let cs = Capstone::new()
        .arm64()
        .mode(arch::arm64::ArchMode::Arm)
        .endian(Endian::Little)
        .detail(true)
        .build()
        .map_err(|err| format!("ARM64 engine init failed: {err:?}"))?;
    let insns = cs
        .disasm_all(bytes, address)
        .map_err(|err| format!("ARM64 disassembly failed: {err:?}"))?;
    Ok(collect(&cs, Arch::Arm64, address, bytes.len(), &insns, max_instructions))
}
