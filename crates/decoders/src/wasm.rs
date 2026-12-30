//! Hand-written WebAssembly bytecode decoder.
//!
//! Decodes the core MVP instruction set plus the standard `0xFC` (misc /
//! saturating / bulk-memory), `0xFD` (SIMD), `0xFE` (threads / atomics) and
//! `0xFB` (GC) prefixed families into `inst-model` instructions. Addresses are
//! file offsets inside the module or function body.

use inst_model::*;

use crate::{native_address, set_syntax};

mod builder;
mod decode;
mod reader;
mod tables;
#[cfg(test)]
mod tests;

use decode::decode;

/// Decode a WebAssembly instruction stream starting at `address`.
pub fn disassemble(
    bytes: &[u8],
    address: Address,
    max_instructions: usize,
) -> Result<Vec<Instruction>, String> {
    let base = native_address(address);
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() && out.len() < max_instructions {
        match decode(bytes, pos, base) {
            Ok(instruction) => {
                let size = instruction.size.max(1) as usize;
                out.push(instruction);
                pos = pos.saturating_add(size);
            }
            Err(_) => {
                out.push(illegal(bytes, pos, base));
                pos += 1;
            }
        }
    }
    Ok(out)
}

fn illegal(bytes: &[u8], pos: usize, base: u64) -> Instruction {
    let byte = bytes.get(pos).copied().unwrap_or(0);
    let mut instruction = Instruction::new(
        Address::FileOffset(base.wrapping_add(pos as u64)),
        1,
        InstructionSet::Wasm,
        ".byte",
        pos as u64,
    );
    instruction.flags = InstructionFlags::ILLEGAL;
    instruction.control_flow = ControlFlow::Trap;
    instruction.extensions.push(ArchExtension::Wasm(WasmExtension {
        opcode: byte,
        prefix: None,
        sub_opcode: None,
    }));
    set_syntax(&mut instruction, format!(".byte 0x{byte:02X}"));
    instruction
}
