//! Disassembly model shared by the GUI and the console UI.
//!
//! Each instruction-set family lives in its own submodule and exposes a
//! `disassemble` entry point plus a list of the SIMD/vector extensions it
//! decodes:
//!
//! - [`x86`] — x86-16/32/64 (Intel syntax), MMX/SSE/AVX/AVX-512
//! - [`arm`] — ARM and Thumb, VFP and NEON
//! - [`arm64`] — AArch64, Advanced SIMD (NEON) and SVE
//! - [`riscv`] — RISC-V RV32/RV64
//! - [`clr`] — CLR / CIL bytecode
//! - [`jvm`] — JVM bytecode
//! - [`dex`] — Android DEX / Dalvik bytecode
//! - [`wasm`] — WebAssembly bytecode
//!
//! Decoding lives in the standalone `inst-decoders` crate; this module is the
//! application-facing dispatch and formatting layer.

pub mod arm;
pub mod arm64;
pub mod clr;
pub mod dex;
pub mod jvm;
pub mod listing;
pub mod riscv;
pub mod wasm;
pub mod x86;

pub use inst_decoders::DisasmOptions;
pub use inst_model::Instruction;

/// Convenience helpers for rendering and indexing common-model instructions.
///
/// Implemented as an extension trait so the core `inst-model` crate stays free
/// of UI formatting policy.
pub trait InstructionExt {
    /// Virtual address as a plain integer for the existing u64-based UI.
    fn address_u64(&self) -> u64;
    /// Text form used by the list: `mnemonic operands`.
    fn text(&self) -> String;
}

impl InstructionExt for Instruction {
    fn address_u64(&self) -> u64 {
        match self.address {
            inst_model::Address::FileOffset(v) | inst_model::Address::Virtual(v) => v,
            inst_model::Address::MethodOffset(v) => v as u64,
        }
    }

    fn text(&self) -> String {
        if let Some(text) = inst_decoders::syntax(self) {
            text.to_string()
        } else {
            format_model(self)
        }
    }
}

fn format_model(insn: &Instruction) -> String {
    let mut parts = Vec::new();
    for entry in insn.operands.iter().filter(|entry| !entry.implicit) {
        parts.push(format_operand(&entry.operand));
    }
    if parts.is_empty() {
        insn.mnemonic.to_string()
    } else {
        format!("{} {}", insn.mnemonic, parts.join(", "))
    }
}

fn format_operand(operand: &inst_model::Operand) -> String {
    use inst_model::Operand;
    match operand {
        Operand::Register(reg) => reg
            .name
            .as_ref()
            .map(|name| name.to_string())
            .unwrap_or_else(|| format!("{:?}_{}", reg.class, reg.index)),
        Operand::Immediate(imm) => match &imm.bytes {
            Some(bytes) => bytes
                .iter()
                .map(|byte| format!("{byte:02X}"))
                .collect::<String>(),
            None if imm.value < 0 => format!("{}", imm.value),
            None if imm.value <= 9 => format!("{}", imm.value),
            None => format!("0x{:X}", imm.value),
        },
        Operand::Memory(mem) => {
            let mut inner = String::new();
            if let Some(base) = &mem.base {
                inner.push_str(base.name.as_deref().unwrap_or("reg"));
            }
            if let Some(index) = &mem.index {
                if !inner.is_empty() {
                    inner.push_str(" + ");
                }
                inner.push_str(index.name.as_deref().unwrap_or("reg"));
                if mem.scale > 1 {
                    inner.push_str(&format!("*{}", mem.scale));
                }
            }
            if mem.displacement != 0 {
                if inner.is_empty() {
                    inner.push_str(&format!("0x{:X}", mem.displacement as u64));
                } else if mem.displacement > 0 {
                    inner.push_str(&format!(" + 0x{:X}", mem.displacement));
                } else {
                    inner.push_str(&format!(" - 0x{:X}", mem.displacement.unsigned_abs()));
                }
            }
            if inner.is_empty() {
                inner.push('0');
            }
            let bracket = format!("[{inner}]");
            match mem.mode {
                inst_model::AddressingMode::PreIndexed => format!("{bracket}!"),
                inst_model::AddressingMode::PostIndexed => format!("{bracket}, #{}", mem.displacement),
                _ => bracket,
            }
        }
        Operand::BranchTarget(target) => match target {
            inst_model::Target::Direct(address) => match address {
                inst_model::Address::Virtual(v) | inst_model::Address::FileOffset(v) => {
                    format!("0x{v:X}")
                }
                inst_model::Address::MethodOffset(v) => format!("IL_{v:04X}"),
            },
            inst_model::Target::Relative(disp) => format!("{disp:+}"),
            inst_model::Target::Indirect | inst_model::Target::Unknown => String::new(),
        },
        Operand::LocalVariable(local) => format!("local{}", local.index),
        Operand::StackValue(value) => format!("stack[{}]", value.slot),
        Operand::MetadataRef(meta) => match &meta.name {
            Some(name) => name.to_string(),
            None => format!("0x{:08X}", meta.token),
        },
        Operand::Custom(custom) => format!("<{}>", custom.tag),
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
    RiscV32,
    RiscV64,
    Clr,
    Jvm,
    Dex,
    Wasm,
}

impl Arch {
    pub const ALL: [Arch; 12] = [
        Arch::X86_16,
        Arch::X86_32,
        Arch::X86_64,
        Arch::Arm,
        Arch::Thumb,
        Arch::Arm64,
        Arch::RiscV32,
        Arch::RiscV64,
        Arch::Clr,
        Arch::Jvm,
        Arch::Dex,
        Arch::Wasm,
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
            Arch::RiscV32 => "RV32",
            Arch::RiscV64 => "RV64",
            Arch::Clr => "CLR",
            Arch::Jvm => "JVM",
            Arch::Dex => "DEX",
            Arch::Wasm => "WASM",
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
            Arch::RiscV32 => "RISC-V 32-bit (RV32), little-endian",
            Arch::RiscV64 => "RISC-V 64-bit (RV64), little-endian",
            Arch::Clr => "CLR / CIL bytecode, method offsets",
            Arch::Jvm => "JVM class-file bytecode, method offsets",
            Arch::Dex => "Android DEX / Dalvik bytecode, method offsets",
            Arch::Wasm => "WebAssembly bytecode, file offsets",
        }
    }

    /// SIMD / vector instruction sets decoded for this architecture.
    #[allow(dead_code)]
    pub fn simd_extensions(self) -> &'static [&'static str] {
        match self {
            Arch::X86_16 | Arch::X86_32 | Arch::X86_64 => x86::SIMD_EXTENSIONS,
            Arch::Arm | Arch::Thumb => arm::SIMD_EXTENSIONS,
            Arch::Arm64 => arm64::SIMD_EXTENSIONS,
            Arch::RiscV32 | Arch::RiscV64 => riscv::SIMD_EXTENSIONS,
            Arch::Clr => clr::SIMD_EXTENSIONS,
            Arch::Jvm => jvm::SIMD_EXTENSIONS,
            Arch::Dex => dex::SIMD_EXTENSIONS,
            Arch::Wasm => wasm::SIMD_EXTENSIONS,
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
            "riscv" | "riscv32" | "rv32" | "riscv-32" => Some(Arch::RiscV32),
            "riscv64" | "rv64" | "riscv-64" => Some(Arch::RiscV64),
            "clr" | "cil" | "il" | "msil" | "dotnet" => Some(Arch::Clr),
            "jvm" | "java" | "class" | "bytecode" => Some(Arch::Jvm),
            "dex" | "dalvik" | "android" => Some(Arch::Dex),
            "wasm" | "webassembly" | "wasm32" => Some(Arch::Wasm),
            _ => None,
        }
    }
}

/// Decode `bytes` starting at `address`, up to `max_instructions`.
///
/// Native architectures receive `Address::Virtual`; managed bytecode
/// architectures receive `Address::MethodOffset`.
#[allow(dead_code)]
pub fn disassemble(
    arch: Arch,
    bytes: &[u8],
    address: u64,
    max_instructions: usize,
) -> Result<Vec<Instruction>, String> {
    disassemble_with_options(
        arch,
        bytes,
        address,
        max_instructions,
        DisasmOptions::default(),
    )
}

/// Decode with explicit rendering options; the common-model instruction data
/// (address, operands, control flow, flags) is unchanged.
pub fn disassemble_with_options(
    arch: Arch,
    bytes: &[u8],
    address: u64,
    max_instructions: usize,
    options: DisasmOptions,
) -> Result<Vec<Instruction>, String> {
    match arch {
        Arch::X86_16 | Arch::X86_32 | Arch::X86_64 => x86::disassemble(arch, bytes, address, max_instructions),
        Arch::Arm | Arch::Thumb => {
            arm::disassemble_with_options(arch, bytes, address, max_instructions, options)
        }
        Arch::Arm64 => arm64::disassemble(bytes, address, max_instructions),
        Arch::RiscV32 | Arch::RiscV64 => riscv::disassemble(arch, bytes, address, max_instructions),
        Arch::Clr => clr::disassemble(bytes, address as u32, max_instructions),
        Arch::Jvm => jvm::disassemble(bytes, address as u32, max_instructions),
        Arch::Dex => dex::disassemble(bytes, address as u32, max_instructions),
        Arch::Wasm => wasm::disassemble(bytes, address, max_instructions),
    }
}

/// Decode linearly in an explicit execution state. ARM/Thumb honour the
/// requested state and thread IT state across instructions; other
/// architectures ignore it.
pub fn disassemble_with_state(
    arch: Arch,
    bytes: &[u8],
    address: u64,
    execution_state: inst_model::ExecutionState,
    max_instructions: usize,
    options: DisasmOptions,
) -> Result<Vec<Instruction>, String> {
    let decoder = decoder_arch(arch);
    let address = if matches!(arch, Arch::Clr | Arch::Jvm | Arch::Dex) {
        inst_model::Address::MethodOffset(address as u32)
    } else {
        inst_model::Address::Virtual(address)
    };
    inst_decoders::disassemble_with_state(
        decoder,
        bytes,
        address,
        execution_state,
        max_instructions,
        options,
    )
}

fn decoder_arch(arch: Arch) -> inst_decoders::DecoderArch {
    match arch {
        Arch::X86_16 => inst_decoders::DecoderArch::X86_16,
        Arch::X86_32 => inst_decoders::DecoderArch::X86_32,
        Arch::X86_64 => inst_decoders::DecoderArch::X86_64,
        Arch::Arm => inst_decoders::DecoderArch::Arm,
        Arch::Thumb => inst_decoders::DecoderArch::Thumb,
        Arch::Arm64 => inst_decoders::DecoderArch::Arm64,
        Arch::RiscV32 => inst_decoders::DecoderArch::RiscV32,
        Arch::RiscV64 => inst_decoders::DecoderArch::RiscV64,
        Arch::Clr => inst_decoders::DecoderArch::Clr,
        Arch::Jvm => inst_decoders::DecoderArch::Jvm,
        Arch::Dex => inst_decoders::DecoderArch::Dex,
        Arch::Wasm => inst_decoders::DecoderArch::Wasm,
    }
}

/// Decode one instruction in an explicit execution and IT state. Returns
/// `None` when the architecture cannot decode the supplied bytes.
pub fn decode_with_state(
    arch: Arch,
    bytes: &[u8],
    address: u64,
    execution_state: inst_model::ExecutionState,
    it_state: Option<inst_model::ItState>,
    options: DisasmOptions,
) -> Option<Instruction> {
    let decoder = decoder_arch(arch);
    let address = if matches!(arch, Arch::Clr | Arch::Jvm | Arch::Dex) {
        inst_model::Address::MethodOffset(address as u32)
    } else {
        inst_model::Address::Virtual(address)
    };
    inst_decoders::decode_with_state(
        decoder,
        bytes,
        address,
        execution_state,
        it_state,
        options,
    )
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
        assert_eq!(Arch::parse("riscv"), Some(Arch::RiscV32));
        assert_eq!(Arch::parse("rv64"), Some(Arch::RiscV64));
        assert_eq!(Arch::parse("clr"), Some(Arch::Clr));
        assert_eq!(Arch::parse("jvm"), Some(Arch::Jvm));
        assert_eq!(Arch::parse("dex"), Some(Arch::Dex));
        assert_eq!(Arch::parse("dalvik"), Some(Arch::Dex));
        assert_eq!(Arch::parse("android"), Some(Arch::Dex));
        assert_eq!(Arch::parse("wasm"), Some(Arch::Wasm));
        assert_eq!(Arch::parse("webassembly"), Some(Arch::Wasm));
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

    #[test]
    fn adapter_preserves_control_flow_and_encoding() {
        use inst_model::{Address, ControlFlow, Target};

        let bytes = [0xEB, 0x03, 0x90, 0x90, 0x90, 0xC3];
        let insns = disassemble(Arch::X86_64, &bytes, 0x1000, 8).unwrap();
        assert_eq!(
            insns[0].control_flow,
            ControlFlow::Branch {
                target: Target::Direct(Address::Virtual(0x1005)),
                condition: inst_model::Condition::Always,
            }
        );
        assert_eq!(insns[0].raw_bytes(&bytes), Some(&bytes[..2]));
        assert_eq!(insns[4].control_flow, ControlFlow::Return);
        assert!(insns[0].flags.contains(inst_model::InstructionFlags::BRANCH));
        assert!(insns[4].flags.contains(inst_model::InstructionFlags::RETURN));
    }

    #[test]
    fn adapter_maps_rip_relative_memory() {
        use inst_model::{AddressingMode, Operand, RegisterClass};

        let bytes = [0x48, 0x8D, 0x3D, 0x10, 0x00, 0x00, 0x00];
        let insn = disassemble(Arch::X86_64, &bytes, 0x1000, 1)
            .unwrap()
            .remove(0);
        let mem = insn
            .operands
            .iter()
            .find_map(|entry| match &entry.operand {
                Operand::Memory(mem) => Some(mem),
                _ => None,
            })
            .expect("memory operand");
        assert_eq!(mem.mode, AddressingMode::PcRelative);
        assert_eq!(mem.displacement, 0x10);
        assert_eq!(
            mem.base.as_ref().map(|r| r.class),
            Some(RegisterClass::InstructionPointer)
        );
    }

    #[test]
    fn adapter_adds_implicit_registers_and_simd_flag() {
        use inst_model::{InstructionFlags, Operand, Register};

        // mul ecx (unsigned multiply EDX:EAX by ECX)
        let mul = disassemble(Arch::X86_64, &[0xF7, 0xE1], 0, 1)
            .unwrap()
            .remove(0);
        let implicit_write = mul.operands.iter().any(|entry| {
            entry.implicit
                && entry.access.writes()
                && matches!(&entry.operand, Operand::Register(Register { class, index: 2, .. }) if *class == inst_model::RegisterClass::GeneralPurpose)
        });
        assert!(implicit_write, "expected implicit edx write: {:?}", mul.operands);

        let pxor = disassemble(Arch::X86_64, &[0x66, 0x0F, 0xEF, 0xC0], 0, 1)
            .unwrap()
            .remove(0);
        assert!(pxor.flags.contains(InstructionFlags::SIMD));
    }

    #[test]
    fn adapter_stack_flags_drive_stack_analysis() {
        use inst_model::InstructionFlags;
        use inst_analysis::{StackState, StackDirection};

        // push rbp ; mov rbp, rsp ; sub rsp, 0x20 ; add rsp, 0x20 ; pop rbp ; ret
        let bytes = [
            0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x83, 0xC4, 0x20, 0x5D, 0xC3,
        ];
        let insns = disassemble(Arch::X86_64, &bytes, 0x1000, 16).unwrap();
        assert!(insns[0].flags.contains(InstructionFlags::STACK_PUSH));
        assert!(insns[2].flags.contains(InstructionFlags::STACK_POINTER_DECREMENT));
        assert!(insns[4].flags.contains(InstructionFlags::STACK_POP));

        let mut state = StackState::new();
        let effects = state.track(&insns);
        let deltas: Vec<Option<i32>> = effects.iter().map(|effect| effect.delta).collect();
        assert_eq!(
            deltas,
            vec![Some(-8), Some(0), Some(-32), Some(32), Some(8), Some(8)]
        );
        assert_eq!(state.depth, Some(8));
        assert_eq!(effects[2].direction, StackDirection::Grow);

        // sub sp, sp, #0x20 (AArch64)
        let arm64 = disassemble(Arch::Arm64, &[0xFF, 0x83, 0x00, 0xD1], 0x2000, 1).unwrap();
        assert!(
            arm64[0]
                .flags
                .contains(InstructionFlags::STACK_POINTER_DECREMENT)
        );
        assert_eq!(inst_analysis::stack_effect(&arm64[0]).delta, Some(-32));
    }

    #[test]
    fn wasm_decodes_instructions_at_file_offsets() {
        use inst_model::Address;

        // i32.const 42 ; return ; end
        let insns = disassemble(Arch::Wasm, &[0x41, 0x2A, 0x0F, 0x0B], 0x40, 8).unwrap();
        let texts: Vec<String> = insns.iter().map(InstructionExt::text).collect();
        assert_eq!(texts, ["i32.const 42", "return", "end"]);
        assert_eq!(insns[0].address, Address::FileOffset(0x40));
        assert_eq!(insns[1].address, Address::FileOffset(0x42));
        assert_eq!(insns[2].address, Address::FileOffset(0x43));
    }

    #[test]
    fn adapter_preserves_arm_conditions() {
        use inst_model::{ControlFlow, Condition};

        // b.eq #8 at 0x1000
        let insn = disassemble(Arch::Arm64, &[0x40, 0x00, 0x00, 0x54], 0x1000, 1)
            .unwrap()
            .remove(0);
        assert!(matches!(
            insn.control_flow,
            ControlFlow::Branch {
                condition: Condition::Conditional,
                ..
            }
        ));
    }
    #[test]
    fn branch_targets_agree_across_architectures_and_analysis_layers() {
        use crate::annotations::Annotations;
        use inst_analysis::{build_cfg, build_xrefs, resolve_constants};

        // (arch, bytes, base, expected target, expect CFG self-loop)
        let cases: &[(Arch, &[u8], u64, u64, bool)] = &[
            // x86 forward short branch: end 0x1002 + 3 = 0x1005
            (Arch::X86_64, &[0xEB, 0x03, 0x90, 0x90, 0x90, 0xC3], 0x1000, 0x1005, false),
            // x86 backward short branch to itself: end 0x1002 - 2 = 0x1000
            (Arch::X86_64, &[0xEB, 0xFE], 0x1000, 0x1000, true),
            // ARM branch to itself (A32 PC = instr + 8): 0x1008 - 8 = 0x1000
            (Arch::Arm, &[0xFE, 0xFF, 0xFF, 0xEA], 0x1000, 0x1000, true),
            // Thumb branch to itself (T32 PC = instr + 4): 0x1004 - 4 = 0x1000
            (Arch::Thumb, &[0xFE, 0xE7], 0x1000, 0x1000, true),
            // AArch64 branch to itself (imm26 = 0)
            (Arch::Arm64, &[0x00, 0x00, 0x00, 0x14], 0x1000, 0x1000, true),
            // AArch64 forward branch (imm26 = 2)
            (Arch::Arm64, &[0x02, 0x00, 0x00, 0x14], 0x1000, 0x1008, false),
        ];

        for &(arch, bytes, base, expected, self_loop) in cases {
            let listing = listing::build(arch, bytes, base, 16, &Annotations::default()).unwrap();
            assert_eq!(listing.rows[0].target, Some(expected), "{arch:?} listing");
            assert_eq!(listing::branch_target(&listing.rows[0].instruction), Some(expected));

            let refs = build_xrefs(std::slice::from_ref(&listing.rows[0].instruction));
            assert_eq!(refs.references_to(expected).len(), 1, "{arch:?} xrefs");

            let constants = resolve_constants(&listing.rows[0].instruction);
            assert!(
                constants.iter().any(|constant| constant.value == expected),
                "{arch:?} constants"
            );

            let cfg = build_cfg(
                &listing
                    .rows
                    .iter()
                    .map(|row| row.instruction.clone())
                    .collect::<Vec<_>>(),
            );
            if self_loop {
                assert_eq!(cfg.blocks[0].successors, vec![0], "{arch:?} cfg self-loop");
            } else if expected == 0x1005 {
                // The x86 case includes the target instruction at 0x1005.
                let target_block = cfg
                    .block_for_address(inst_model::Address::Virtual(expected))
                    .expect("target block");
                assert!(
                    cfg.blocks[0].successors.contains(&target_block),
                    "{arch:?} cfg forward"
                );
            }
        }
    }

}
