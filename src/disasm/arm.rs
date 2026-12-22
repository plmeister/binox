//! ARM (A32) and Thumb / Thumb-2 (T32) instruction set.
//!
//! Little-endian decodes include the floating-point (VFP) and Advanced SIMD
//! (NEON) instruction families emitted by Capstone.

use capstone::prelude::*;
use capstone::{Endian, arch};

use super::{Arch, Instruction, collect};

/// SIMD / vector extensions decoded for ARM and Thumb.
#[allow(dead_code)]
pub const SIMD_EXTENSIONS: &[&str] = &["NEON", "VFPv2", "VFPv3", "VFPv4", "Thumb-2"];

pub fn disassemble(
    arch_kind: Arch,
    bytes: &[u8],
    address: u64,
    max_instructions: usize,
) -> Result<Vec<Instruction>, String> {
    let mode = match arch_kind {
        Arch::Arm => arch::arm::ArchMode::Arm,
        Arch::Thumb => arch::arm::ArchMode::Thumb,
        _ => return Err(format!("{arch_kind:?} is not an ARM mode")),
    };
    let cs = Capstone::new()
        .arm()
        .mode(mode)
        .endian(Endian::Little)
        .detail(true)
        .build()
        .map_err(|err| format!("ARM engine init failed: {err:?}"))?;
    let insns = cs
        .disasm_all(bytes, address)
        .map_err(|err| format!("ARM disassembly failed: {err:?}"))?;
    Ok(collect(&cs, arch_kind, address, bytes.len(), &insns, max_instructions))
}
