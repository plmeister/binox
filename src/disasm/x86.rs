//! x86 / x86-64 instruction set (Intel syntax).
//!
//! Thin application wrapper around the standalone `inst-decoders` x86 backend
//! (iced-x86), including MMX, SSE through SSE4.2, AVX/AVX2, FMA, XOP, F16C and
//! AVX-512.

use super::{Arch, Instruction};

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
        Arch::X86_16 => inst_decoders::x86::X86Mode::Bits16,
        Arch::X86_32 => inst_decoders::x86::X86Mode::Bits32,
        Arch::X86_64 => inst_decoders::x86::X86Mode::Bits64,
        _ => return Err(format!("{arch_kind:?} is not an x86 mode")),
    };
    inst_decoders::x86::disassemble(mode, bytes, inst_model::Address::Virtual(address), max_instructions)
}
