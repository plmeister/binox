//! JVM bytecode decoding via `jcdc-classfile`.

use inst_model::*;
use jcdc_classfile::instruction::decode_at;

use crate::{native_address, set_syntax};

mod classify;
mod convert;
mod render;

pub fn disassemble(
    bytes: &[u8],
    address: Address,
    max_instructions: usize,
) -> Result<Vec<Instruction>, String> {
    let base = native_address(address);
    let managed = matches!(address, Address::MethodOffset(_));
    let mut out = Vec::new();
    let mut pc: usize = 0;
    while pc < bytes.len() && out.len() < max_instructions {
        if pc > u16::MAX as usize {
            break;
        }
        match decode_at(bytes, pc as u16) {
            Some(ins) => {
                let size = ins.size.max(1) as usize;
                let model = convert::convert(&ins, bytes, pc, base, managed);
                out.push(model);
                pc += size;
            }
            None => {
                let byte = bytes[pc];
                let mut model = Instruction::new(
                    map_addr(base.wrapping_add(pc as u64), managed),
                    1,
                    InstructionSet::Jvm,
                    ".byte",
                    pc as u64,
                );
                model.flags = model.flags.union(InstructionFlags::ILLEGAL);
                model.control_flow = ControlFlow::Trap;
                model.extensions.push(ArchExtension::Jvm(JvmExtension {
                    opcode: byte,
                    wide: byte == 0xC4,
                    wide_branch: false,
                    constant_tag: None,
                }));
                set_syntax(&mut model, format!(".byte 0x{byte:02X}"));
                out.push(model);
                pc += 1;
            }
        }
    }
    Ok(out)
}

fn map_addr(address: u64, managed: bool) -> Address {
    if managed {
        Address::MethodOffset(address as u32)
    } else {
        Address::Virtual(address)
    }
}
