//! ARM (A32) and Thumb / Thumb-2 (T32) instruction set.
//!
//! Thin application wrapper around the standalone `inst-decoders` ARM backend
//! (exarmo-aarch32), including VFP and Advanced SIMD (NEON).

use super::{Arch, Instruction};

/// SIMD / vector extensions decoded for ARM and Thumb.
#[allow(dead_code)]
pub const SIMD_EXTENSIONS: &[&str] = &["NEON", "VFPv2", "VFPv3", "VFPv4", "Thumb-2"];

#[allow(dead_code)]
pub fn disassemble(
    arch_kind: Arch,
    bytes: &[u8],
    address: u64,
    max_instructions: usize,
) -> Result<Vec<Instruction>, String> {
    disassemble_with_options(
        arch_kind,
        bytes,
        address,
        max_instructions,
        super::DisasmOptions::default(),
    )
}

pub fn disassemble_with_options(
    arch_kind: Arch,
    bytes: &[u8],
    address: u64,
    max_instructions: usize,
    options: super::DisasmOptions,
) -> Result<Vec<Instruction>, String> {
    let mode = match arch_kind {
        Arch::Arm => inst_decoders::arm::ArmMode::A32,
        Arch::Thumb => inst_decoders::arm::ArmMode::T32,
        _ => return Err(format!("{arch_kind:?} is not an ARM mode")),
    };
    inst_decoders::arm::disassemble_with_options(
        mode,
        bytes,
        inst_model::Address::Virtual(address),
        max_instructions,
        options,
    )
}
