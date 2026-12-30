//! Native and managed bytecode decoders for `inst-model`.
//!
//! Each architecture module maps an upstream decoder into the architecture-
//! independent common model. Rendered instruction text is preserved in a
//! `decoder`/`syntax` custom extension so formatting never loses decoder
//! qualifiers.

use std::sync::Arc;

use inst_model::{ArchExtension, Instruction};

pub mod arm;
pub mod arm64;
pub mod clr;
pub mod dex;
pub mod jvm;
pub mod riscv;
pub mod wasm;
pub mod x86;

/// Architecture / mode selector for the standalone decoder crate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DecoderArch {
    X86_16,
    X86_32,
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

/// Rendering options for decoded instructions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DisasmOptions {
    /// Render ARM/Thumb stack-multiple aliases as `push`/`pop` (default).
    /// When false, show the canonical `stmfd`/`ldmfd` forms instead.
    pub arm_push_pop_aliases: bool,
}

impl Default for DisasmOptions {
    fn default() -> Self {
        Self {
            arm_push_pop_aliases: true,
        }
    }
}

/// Decode up to `max_instructions` instructions from `bytes`.
///
/// Native instructions carry `Address::Virtual`; managed bytecode (CLR/JVM)
/// carries `Address::MethodOffset` when given a method address.
pub fn disassemble(
    arch: DecoderArch,
    bytes: &[u8],
    address: inst_model::Address,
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

/// Decode with explicit rendering options. The common-model instructions,
/// control flow and flags are identical to [`disassemble`]; options only
/// change the rendered syntax extension.
pub fn disassemble_with_options(
    arch: DecoderArch,
    bytes: &[u8],
    address: inst_model::Address,
    max_instructions: usize,
    options: DisasmOptions,
) -> Result<Vec<Instruction>, String> {
    if max_instructions == 0 {
        return Ok(Vec::new());
    }
    match arch {
        DecoderArch::X86_16 => x86::disassemble(x86::X86Mode::Bits16, bytes, address, max_instructions),
        DecoderArch::X86_32 => x86::disassemble(x86::X86Mode::Bits32, bytes, address, max_instructions),
        DecoderArch::X86_64 => x86::disassemble(x86::X86Mode::Bits64, bytes, address, max_instructions),
        DecoderArch::Arm => arm::disassemble_with_options(
            arm::ArmMode::A32,
            bytes,
            address,
            max_instructions,
            options,
        ),
        DecoderArch::Thumb => arm::disassemble_with_options(
            arm::ArmMode::T32,
            bytes,
            address,
            max_instructions,
            options,
        ),
        DecoderArch::Arm64 => arm64::disassemble(bytes, address, max_instructions),
        DecoderArch::RiscV32 => riscv::disassemble(false, bytes, address, max_instructions),
        DecoderArch::RiscV64 => riscv::disassemble(true, bytes, address, max_instructions),
        DecoderArch::Clr => clr::disassemble(bytes, address, max_instructions),
        DecoderArch::Jvm => jvm::disassemble(bytes, address, max_instructions),
        DecoderArch::Dex => dex::disassemble(bytes, address, max_instructions),
        DecoderArch::Wasm => wasm::disassemble(bytes, address, max_instructions),
    }
}

/// Decode up to `max_instructions` instructions linearly, starting in an
/// explicit execution state. For ARM/Thumb the requested state selects the
/// instruction set; the decoder threads IT state across Thumb instructions.
/// Other architectures ignore the state fields and decode normally.
pub fn disassemble_with_state(
    arch: DecoderArch,
    bytes: &[u8],
    address: inst_model::Address,
    execution_state: inst_model::ExecutionState,
    max_instructions: usize,
    options: DisasmOptions,
) -> Result<Vec<Instruction>, String> {
    if max_instructions == 0 {
        return Ok(Vec::new());
    }
    match arch {
        DecoderArch::Arm | DecoderArch::Thumb => {
            let mode = match execution_state {
                inst_model::ExecutionState::Arm => arm::ArmMode::A32,
                inst_model::ExecutionState::Thumb => arm::ArmMode::T32,
                inst_model::ExecutionState::Unknown => {
                    if arch == DecoderArch::Arm {
                        arm::ArmMode::A32
                    } else {
                        arm::ArmMode::T32
                    }
                }
            };
            Ok(arm::disassemble_with_state(
                mode,
                bytes,
                address,
                max_instructions,
                options,
                None,
            ))
        }
        _ => disassemble_with_options(arch, bytes, address, max_instructions, options),
    }
}

/// Decode one instruction in an explicit execution and IT state, where the
/// architecture supports them. The returned instruction carries the effective
/// state and IT-set information as common-model facts.
pub fn decode_with_state(
    arch: DecoderArch,
    bytes: &[u8],
    address: inst_model::Address,
    execution_state: inst_model::ExecutionState,
    it_state: Option<inst_model::ItState>,
    options: DisasmOptions,
) -> Option<Instruction> {
    match arch {
        DecoderArch::Arm | DecoderArch::Thumb => {
            let mode = if arch == DecoderArch::Arm {
                arm::ArmMode::A32
            } else {
                arm::ArmMode::T32
            };
            arm::decode_with_state(mode, bytes, address, execution_state, it_state, options)
        }
        _ => disassemble_with_options(arch, bytes, address, 1, options)
            .ok()
            .and_then(|mut instructions| instructions.pop()),
    }
}

/// Store exact rendered syntax (`"mnemonic operands"`) on an instruction,
/// replacing any syntax already present.
pub fn set_syntax(insn: &mut Instruction, text: String) {
    insn.extensions.retain(|ext| {
        !matches!(
            ext,
            ArchExtension::Custom {
                namespace,
                tag,
                ..
            } if namespace.as_ref() == "decoder" && tag.as_ref() == "syntax"
        )
    });
    insn.extensions.push(ArchExtension::Custom {
        namespace: Arc::from("decoder"),
        tag: Arc::from("syntax"),
        payload: Arc::from(text.as_bytes()),
    });
}

/// Read the decoder syntax extension, if present.
pub fn syntax(insn: &Instruction) -> Option<&str> {
    insn.extensions.iter().find_map(|ext| match ext {
        ArchExtension::Custom {
            namespace,
            tag,
            payload,
        } if namespace.as_ref() == "decoder" && tag.as_ref() == "syntax" => {
            std::str::from_utf8(payload).ok()
        }
        _ => None,
    })
}

pub(crate) fn native_address(address: inst_model::Address) -> u64 {
    match address {
        inst_model::Address::Virtual(v) | inst_model::Address::FileOffset(v) => v,
        inst_model::Address::MethodOffset(v) => v as u64,
    }
}

/// Convert tabs/extra spacing from upstream renderers into single spaces.
pub(crate) fn normalize_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for (ix, part) in text.split_whitespace().enumerate() {
        if ix > 0 {
            out.push(' ');
        }
        out.push_str(part);
    }
    out
}

/// Normalize ARM upstream rendering: tabs to spaces, and small hex immediates
/// like `#0x1` to their decimal spelling used by the shared listing.
pub(crate) fn normalize_arm_text(text: &str) -> String {
    let text = normalize_text(text);
    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while let Some(pos) = rest.find("#0x") {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos + 3..];
        let hex_len = tail
            .bytes()
            .take_while(|b| b.is_ascii_hexdigit())
            .count();
        let hex = &tail[..hex_len];
        let converted = u64::from_str_radix(hex, 16)
            .ok()
            .filter(|v| *v < 10)
            .map(|v| v.to_string());
        match converted {
            Some(decimal) => {
                out.push('#');
                out.push_str(&decimal);
                rest = &tail[hex_len..];
            }
            None => {
                out.push_str("#0x");
                rest = tail;
            }
        }
    }
    out.push_str(rest);
    out
}
