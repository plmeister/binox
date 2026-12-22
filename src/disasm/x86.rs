//! x86 / x86-64 instruction set (Intel syntax).
//!
//! Covers 16-bit, 32-bit (IA-32), and 64-bit modes, including the full
//! scalar SIMD/vector families decoded by Capstone: MMX, 3DNow!, SSE through
//! SSE4.2, AVX/AVX2, FMA, XOP, F16C, and AVX-512.

use capstone::prelude::*;
use capstone::{Endian, arch};

use super::{Arch, Instruction, collect};

/// SIMD / vector extensions decoded for x86.
#[allow(dead_code)]
pub const SIMD_EXTENSIONS: &[&str] = &[
    "MMX",
    "3DNow!",
    "SSE",
    "SSE2",
    "SSE3",
    "SSSE3",
    "SSE4.1",
    "SSE4.2",
    "AVX",
    "AVX2",
    "FMA",
    "FMA4",
    "XOP",
    "F16C",
    "AVX-512F",
    "AVX-512CD",
    "AVX-512BW",
    "AVX-512DQ",
    "AVX-512VL",
    "AVX-512VBMI",
    "AVX-512IFMA",
    "AVX-512FP16",
];

pub fn disassemble(
    arch_kind: Arch,
    bytes: &[u8],
    address: u64,
    max_instructions: usize,
) -> Result<Vec<Instruction>, String> {
    let mode = match arch_kind {
        Arch::X86_16 => arch::x86::ArchMode::Mode16,
        Arch::X86_32 => arch::x86::ArchMode::Mode32,
        Arch::X86_64 => arch::x86::ArchMode::Mode64,
        _ => return Err(format!("{arch_kind:?} is not an x86 mode")),
    };
    let cs = Capstone::new()
        .x86()
        .mode(mode)
        .syntax(arch::x86::ArchSyntax::Intel)
        .detail(true)
        .build()
        .map_err(|err| format!("x86 engine init failed: {err:?}"))?;
    let insns = cs
        .disasm_all(bytes, address)
        .map_err(|err| format!("x86 disassembly failed: {err:?}"))?;
    Ok(collect(&cs, arch_kind, address, bytes.len(), &insns, max_instructions))
}

// Endian is single-endian on x86; referenced so the import documents intent.
#[allow(dead_code)]
const _LE: Endian = Endian::Little;
