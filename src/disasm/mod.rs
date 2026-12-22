//! Disassembly model shared by the GUI and the console UI.
//!
//! Each instruction-set family lives in its own submodule and exposes a
//! `disassemble` entry point plus a list of the SIMD/vector extensions it
//! decodes:
//!
//! - [`x86`] — x86-16/32/64 (Intel syntax), MMX/SSE/AVX/AVX-512
//! - [`arm`] — ARM and Thumb, VFP and NEON
//! - [`arm64`] — AArch64, Advanced SIMD (NEON) and SVE
//!
//! The backend is the Capstone engine (`capstone` crate), compiled only
//! with the `arch_x86`, `arch_arm`, and `arch_arm64` features.

pub mod arm;
pub mod arm64;
pub mod listing;
pub mod x86;

/// A single decoded instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instruction {
    pub address: u64,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub operands: String,
}

impl Instruction {
    /// Text form used by the list: `mnemonic operands`.
    pub fn text(&self) -> String {
        if self.operands.is_empty() {
            self.mnemonic.clone()
        } else {
            format!("{} {}", self.mnemonic, self.operands)
        }
    }
}

/// Selectable architectures. Each maps to one of the ISA modules.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Arch {
    X86_16,
    X86_32,
    #[default]
    X86_64,
    Arm,
    Thumb,
    Arm64,
}

impl Arch {
    pub const ALL: [Arch; 6] = [
        Arch::X86_16,
        Arch::X86_32,
        Arch::X86_64,
        Arch::Arm,
        Arch::Thumb,
        Arch::Arm64,
    ];

    /// Short toolbar label.
    pub fn label(self) -> &'static str {
        match self {
            Arch::X86_16 => "x86-16",
            Arch::X86_32 => "x86-32",
            Arch::X86_64 => "x86-64",
            Arch::Arm => "ARM",
            Arch::Thumb => "Thumb",
            Arch::Arm64 => "ARM64",
        }
    }

    /// Tooltip description.
    #[allow(dead_code)]
    pub fn description(self) -> &'static str {
        match self {
            Arch::X86_16 => "Intel 8086/80286, 16-bit mode",
            Arch::X86_32 => "IA-32 (i386), 32-bit mode",
            Arch::X86_64 => "x86-64 (AMD64) in Intel syntax",
            Arch::Arm => "ARM (A32), little-endian, including NEON",
            Arch::Thumb => "Thumb / Thumb-2 (T32), little-endian, including NEON",
            Arch::Arm64 => "AArch64 (ARMv8+), little-endian, including NEON",
        }
    }

    /// SIMD / vector instruction sets decoded for this architecture.
    #[allow(dead_code)]
    pub fn simd_extensions(self) -> &'static [&'static str] {
        match self {
            Arch::X86_16 | Arch::X86_32 | Arch::X86_64 => x86::SIMD_EXTENSIONS,
            Arch::Arm | Arch::Thumb => arm::SIMD_EXTENSIONS,
            Arch::Arm64 => arm64::SIMD_EXTENSIONS,
        }
    }

    /// Parse a short CLI name (case-insensitive, accepts common aliases).
    pub fn parse(raw: &str) -> Option<Arch> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "x86-16" | "x86_16" | "x86" | "8086" | "16" => Some(Arch::X86_16),
            "x86-32" | "x86_32" | "i386" | "ia32" | "32" => Some(Arch::X86_32),
            "x86-64" | "x86_64" | "amd64" | "intel" | "64" => Some(Arch::X86_64),
            "arm" | "arm32" | "a32" => Some(Arch::Arm),
            "thumb" | "thumb2" | "t32" => Some(Arch::Thumb),
            "arm64" | "aarch64" | "a64" => Some(Arch::Arm64),
            _ => None,
        }
    }
}

/// Decode `bytes` starting at virtual `address`, up to `max_instructions`.
pub fn disassemble(
    arch: Arch,
    bytes: &[u8],
    address: u64,
    max_instructions: usize,
) -> Result<Vec<Instruction>, String> {
    match arch {
        Arch::X86_16 | Arch::X86_32 | Arch::X86_64 => {
            x86::disassemble(arch, bytes, address, max_instructions)
        }
        Arch::Arm | Arch::Thumb => arm::disassemble(arch, bytes, address, max_instructions),
        Arch::Arm64 => arm64::disassemble(bytes, address, max_instructions),
    }
}

/// Shared helper: turn a Capstone instruction list into our rows.
fn collect(insns: &capstone::Instructions, max_instructions: usize) -> Vec<Instruction> {
    insns
        .iter()
        .take(max_instructions)
        .map(|insn| Instruction {
            address: insn.address(),
            bytes: insn.bytes().to_vec(),
            mnemonic: insn.mnemonic().unwrap_or("???").to_string(),
            operands: insn.op_str().unwrap_or("").to_string(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(arch: Arch, bytes: &[u8]) -> Vec<String> {
        disassemble(arch, bytes, 0, 8)
            .unwrap_or_else(|err| panic!("{arch:?}: {err}"))
            .into_iter()
            .map(|insn| insn.text())
            .collect()
    }

    #[test]
    fn parse_arch_aliases() {
        assert_eq!(Arch::parse("x86_64"), Some(Arch::X86_64));
        assert_eq!(Arch::parse("intel"), Some(Arch::X86_64));
        assert_eq!(Arch::parse("thumb2"), Some(Arch::Thumb));
        assert_eq!(Arch::parse("aarch64"), Some(Arch::Arm64));
        assert_eq!(Arch::parse("riscv"), None);
    }

    #[test]
    fn every_arch_reports_simd_extensions() {
        for arch in Arch::ALL {
            assert!(
                !arch.simd_extensions().is_empty(),
                "{arch:?} has no SIMD list"
            );
        }
        assert!(x86::SIMD_EXTENSIONS.contains(&"AVX2"));
        assert!(arm::SIMD_EXTENSIONS.contains(&"NEON"));
        assert!(arm64::SIMD_EXTENSIONS.contains(&"NEON"));
    }

    #[test]
    fn x86_decodes_scalar_and_simd() {
        // mov rbp, rsp ; xor eax, eax
        assert_eq!(
            texts(Arch::X86_64, &[0x48, 0x89, 0xE5, 0x31, 0xC0]),
            ["mov rbp, rsp", "xor eax, eax"]
        );
        // pxor xmm0, xmm0 (SSE2)
        assert_eq!(texts(Arch::X86_64, &[0x66, 0x0F, 0xEF, 0xC0]), ["pxor xmm0, xmm0"]);
        // vxorps xmm0, xmm0, xmm0 (AVX)
        assert_eq!(
            texts(Arch::X86_64, &[0xC5, 0xF8, 0x57, 0xC0]),
            ["vxorps xmm0, xmm0, xmm0"]
        );
    }

    #[test]
    fn arm_thumb_and_neon_decode() {
        // add r0, r1, r2 (A32, LE: 02 00 81 E0)
        assert_eq!(texts(Arch::Arm, &[0x02, 0x00, 0x81, 0xE0]), ["add r0, r1, r2"]);
        // add r0, r1, r2 in Thumb: adds r0, r1, r2? use `movs r0, #1` = 01 20
        assert_eq!(texts(Arch::Thumb, &[0x01, 0x20]), ["movs r0, #1"]);
        // vadd.i32 d16, d17, d16 (NEON, A32 LE: a0 08 61 f2)
        assert_eq!(
            texts(Arch::Arm, &[0xA0, 0x08, 0x61, 0xF2]),
            ["vadd.i32 d16, d17, d16"]
        );
    }

    #[test]
    fn arm64_decodes_scalar_and_neon() {
        // add x0, x1, x2 = 20 00 02 8B (LE)
        assert_eq!(texts(Arch::Arm64, &[0x20, 0x00, 0x02, 0x8B]), ["add x0, x1, x2"]);
        // add v0.4s, v1.4s, v2.4s = 20 84 A2 4E (LE)
        assert_eq!(
            texts(Arch::Arm64, &[0x20, 0x84, 0xA2, 0x4E]),
            ["add v0.4s, v1.4s, v2.4s"]
        );
    }
}
