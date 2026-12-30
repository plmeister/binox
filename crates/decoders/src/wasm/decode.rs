//! WebAssembly instruction decoding for core and prefixed opcode families.

use super::*;
use super::builder::Builder;
use super::reader::Reader;
use super::tables::{CORE_NAMES, FC_NAMES, FD_NAMES, FE_NAMES};

pub(super) fn decode(bytes: &[u8], pos: usize, base: u64) -> Result<Instruction, String> {
    let mut r = Reader::new(bytes, pos);
    let opcode = r.u8()?;
    match opcode {
        0xFB | 0xFC | 0xFD | 0xFE => decode_prefixed(&mut r, opcode, pos, base),
        _ => decode_core(&mut r, opcode, pos, base),
    }
}

fn decode_core(
    r: &mut Reader<'_>,
    opcode: u8,
    pos: usize,
    base: u64,
) -> Result<Instruction, String> {
    let mnemonic = CORE_NAMES[opcode as usize];
    if mnemonic.is_empty() {
        return Err(format!("unknown wasm opcode 0x{opcode:02x}"));
    }
    let mut b = Builder::new(mnemonic);

    match opcode {
        0x00 => {
            b = b.flow(ControlFlow::Trap).flag(InstructionFlags::TRAP);
        }
        0x01 | 0x05 | 0x0b | 0x19 => {}
        0x02 | 0x03 | 0x06 => {
            b = blocktype(b, r)?;
        }
        0x04 => {
            b = blocktype(b, r)?
                .flow(ControlFlow::Branch {
                    target: Target::Unknown,
                    condition: Condition::Conditional,
                })
                .flag(InstructionFlags::BRANCH.union(InstructionFlags::CONDITIONAL));
        }
        0x1f => {
            b = blocktype(b, r)?;
            let count = r.vec_len()?;
            for _ in 0..count {
                let kind = r.u8()?;
                match kind {
                    0x00 | 0x01 => {
                        let _tag = r.u32()?;
                        let _label = r.u32()?;
                    }
                    0x02 | 0x03 => {
                        let _label = r.u32()?;
                    }
                    other => return Err(format!("unknown wasm catch kind 0x{other:02x}")),
                }
            }
        }
        0x07 => {
            b = b.index(r.u32()?);
        }
        0x08 => {
            b = b
                .index(r.u32()?)
                .flow(ControlFlow::Trap)
                .flag(InstructionFlags::TRAP);
        }
        0x09 => {
            b = b
                .index(r.u32()?)
                .flow(ControlFlow::Trap)
                .flag(InstructionFlags::TRAP);
        }
        0x0a => {
            b = b.flow(ControlFlow::Trap).flag(InstructionFlags::TRAP);
        }
        0x0c => {
            b = b
                .index(r.u32()?)
                .flow(ControlFlow::Branch {
                    target: Target::Unknown,
                    condition: Condition::Always,
                })
                .flag(InstructionFlags::BRANCH);
        }
        0x0d => {
            b = b
                .index(r.u32()?)
                .flow(ControlFlow::Branch {
                    target: Target::Unknown,
                    condition: Condition::Conditional,
                })
                .flag(InstructionFlags::BRANCH.union(InstructionFlags::CONDITIONAL));
        }
        0x0e => {
            let count = r.vec_len()?;
            for _ in 0..count {
                b = b.index(r.u32()?);
            }
            b = b.index(r.u32()?);
            b = b
                .flow(ControlFlow::IndirectBranch {
                    target: Target::Unknown,
                })
                .flag(InstructionFlags::BRANCH);
        }
        0x0f => {
            b = b.flow(ControlFlow::Return).flag(InstructionFlags::RETURN);
        }
        0x10 | 0x12 => {
            let index = r.u32()?;
            b = b
                .metadata(MetadataKind::Method, index)
                .flow(ControlFlow::Call {
                    target: Target::Unknown,
                })
                .flag(
                    InstructionFlags::CALL
                        .union(InstructionFlags::STACK_OPERATION)
                        .union(if opcode == 0x12 {
                            InstructionFlags::RETURN
                        } else {
                            InstructionFlags::NONE
                        }),
                );
        }
        0x11 | 0x13 => {
            let type_index = r.u32()?;
            let table_index = r.u32()?;
            b = b.index(type_index).index(table_index);
            b = b
                .flow(ControlFlow::Call {
                    target: Target::Indirect,
                })
                .flag(InstructionFlags::CALL.union(InstructionFlags::STACK_OPERATION));
        }
        0x14 | 0x15 => {
            let type_index = r.u32()?;
            b = b.index(type_index);
            b = b
                .flow(ControlFlow::Call {
                    target: Target::Indirect,
                })
                .flag(InstructionFlags::CALL.union(InstructionFlags::STACK_OPERATION));
        }
        0x18 => {
            b = b
                .index(r.u32()?)
                .flow(ControlFlow::Branch {
                    target: Target::Unknown,
                    condition: Condition::Always,
                })
                .flag(InstructionFlags::BRANCH);
        }
        0x1a => {
            b = b.flag(InstructionFlags::STACK_OPERATION);
        }
        0x1b => {
            b = b.flag(InstructionFlags::STACK_OPERATION);
        }
        0x1c => {
            let count = r.vec_len()?;
            for _ in 0..count {
                let code = r.u8()?;
                b = b.push(
                    Operand::Immediate(Immediate::new(code as i128, 8, false)),
                    OperandAccess::READ,
                    valtype_name(code)
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("0x{code:02x}")),
                );
            }
            b = b.flag(InstructionFlags::STACK_OPERATION);
        }
        0x20 | 0x21 | 0x22 => {
            let access = match opcode {
                0x20 => OperandAccess::READ,
                0x21 => OperandAccess::WRITE,
                _ => OperandAccess::READ_WRITE,
            };
            b = b
                .local(r.u32()?, access)
                .flag(InstructionFlags::STACK_OPERATION);
        }
        0x23 | 0x24 => {
            let access = if opcode == 0x23 {
                OperandAccess::READ
            } else {
                OperandAccess::WRITE
            };
            let index = r.u32()?;
            b = b
                .push(
                    Operand::Immediate(Immediate::new(index as i128, 32, false)),
                    access,
                    index.to_string(),
                )
                .flag(InstructionFlags::STACK_OPERATION);
        }
        0x25 | 0x26 => {
            b = b
                .index(r.u32()?)
                .flag(InstructionFlags::STACK_OPERATION);
        }
        0x28..=0x3e => {
            let (align, offset) = memarg(r)?;
            let write = opcode >= 0x36;
            b = b.memory(offset, align, write).flag(InstructionFlags::STACK_OPERATION);
        }
        0x3f | 0x40 => {
            b = b
                .index(r.u32()?)
                .flag(InstructionFlags::STACK_OPERATION);
        }
        0x41 => {
            b = b.signed(r.s32()?, 32).flag(InstructionFlags::STACK_OPERATION);
        }
        0x42 => {
            b = b.signed(r.s64()?, 64).flag(InstructionFlags::STACK_OPERATION);
        }
        0x43 => {
            let raw = r.bytes(4)?;
            let bits = u32::from_le_bytes(raw.try_into().unwrap_or([0; 4]));
            b = b
                .raw_bytes(raw, format!("0x{bits:08X}"))
                .flag(InstructionFlags::STACK_OPERATION.union(InstructionFlags::FLOATING_POINT));
        }
        0x44 => {
            let raw = r.bytes(8)?;
            let bits = u64::from_le_bytes(raw.try_into().unwrap_or([0; 8]));
            b = b
                .raw_bytes(raw, format!("0x{bits:016X}"))
                .flag(InstructionFlags::STACK_OPERATION.union(InstructionFlags::FLOATING_POINT));
        }
        0x45..=0xc4 => {
            b = b.flag(InstructionFlags::STACK_OPERATION);
            if is_float_opcode(opcode) {
                b = b.flag(InstructionFlags::FLOATING_POINT);
            }
        }
        0xd0 => {
            let heap = r.s33()?;
            b = b
                .signed(heap, 33)
                .flag(InstructionFlags::STACK_OPERATION);
            if let Some(last) = b.parts.last_mut() {
                *last = heaptype_name(heap);
            }
        }
        0xd1 | 0xd3 | 0xd4 => {
            b = b.flag(InstructionFlags::STACK_OPERATION);
        }
        0xd2 => {
            let index = r.u32()?;
            b = b
                .metadata(MetadataKind::Method, index)
                .flag(InstructionFlags::STACK_OPERATION);
        }
        0xd5 | 0xd6 => {
            b = b
                .index(r.u32()?)
                .flow(ControlFlow::Branch {
                    target: Target::Unknown,
                    condition: Condition::Conditional,
                })
                .flag(
                    InstructionFlags::BRANCH
                        .union(InstructionFlags::CONDITIONAL)
                        .union(InstructionFlags::STACK_OPERATION),
                );
        }
        _ => return Err(format!("unsupported wasm opcode 0x{opcode:02x}")),
    }
    let size = r.pos - pos;
    Ok(b.finish(opcode, None, None, pos, size, base))
}

fn decode_prefixed(
    r: &mut Reader<'_>,
    prefix: u8,
    pos: usize,
    base: u64,
) -> Result<Instruction, String> {
    let sub = r.u32()?;
    let mnemonic = match prefix {
        0xFB => gc_name(sub),
        0xFC => FC_NAMES.get(sub as usize).copied().filter(|name| !name.is_empty()),
        0xFD => FD_NAMES.get(sub as usize).copied().filter(|name| !name.is_empty()),
        0xFE => FE_NAMES.get(sub as usize).copied().filter(|name| !name.is_empty()),
        _ => None,
    }
    .ok_or_else(|| format!("unknown wasm opcode 0x{prefix:02X} 0x{sub:x}"))?;
    let mut b = Builder::new(mnemonic);

    match prefix {
        0xFB => b = decode_gc(b, sub, r)?,
        0xFC => b = decode_fc(b, sub, r)?,
        0xFD => b = decode_simd(b, sub, r)?,
        0xFE => b = decode_atomic(b, sub, r)?,
        _ => {}
    }

    let size = r.pos - pos;
    Ok(b.finish(prefix, Some(prefix), Some(sub), pos, size, base))
}

fn decode_fc(mut b: Builder, sub: u32, r: &mut Reader<'_>) -> Result<Builder, String> {
    match sub {
        0..=7 => {
            b = b
                .flag(InstructionFlags::STACK_OPERATION.union(InstructionFlags::FLOATING_POINT));
        }
        8 => {
            let data = r.u32()?;
            let memory = r.u32()?;
            b = b
                .index(data)
                .index(memory)
                .flag(InstructionFlags::MEMORY_ACCESS.union(InstructionFlags::STACK_OPERATION));
        }
        9 => {
            b = b.index(r.u32()?);
        }
        10 => {
            let dst = r.u32()?;
            let src = r.u32()?;
            b = b
                .index(dst)
                .index(src)
                .flag(InstructionFlags::MEMORY_ACCESS.union(InstructionFlags::STACK_OPERATION));
        }
        11 => {
            b = b
                .index(r.u32()?)
                .flag(InstructionFlags::MEMORY_ACCESS.union(InstructionFlags::STACK_OPERATION));
        }
        12 => {
            let elem = r.u32()?;
            let table = r.u32()?;
            b = b.index(elem).index(table).flag(InstructionFlags::STACK_OPERATION);
        }
        13 => {
            b = b.index(r.u32()?);
        }
        14 => {
            let dst = r.u32()?;
            let src = r.u32()?;
            b = b.index(dst).index(src).flag(InstructionFlags::STACK_OPERATION);
        }
        15..=17 | 19..=22 => {
            if let Some(index) = (15..=17).contains(&sub).then(|| r.u32()).transpose()? {
                b = b.index(index);
            }
            b = b.flag(InstructionFlags::STACK_OPERATION);
        }
        _ => {}
    }
    Ok(b)
}

fn decode_simd(mut b: Builder, sub: u32, r: &mut Reader<'_>) -> Result<Builder, String> {
    b = b.flag(InstructionFlags::SIMD.union(InstructionFlags::STACK_OPERATION));
    match sub {
        0x00..=0x0b | 0x5c | 0x5d => {
            let (align, offset) = memarg(r)?;
            let write = sub == 0x0b;
            b = b.memory(offset, align, write);
        }
        0x0c => {
            let raw = r.bytes(16)?;
            let text = raw
                .iter()
                .map(|byte| format!("{byte:02X}"))
                .collect::<String>();
            b = b.raw_bytes(raw, format!("0x{text}"));
        }
        0x0d => {
            let lanes = r.bytes(16)?;
            let text = lanes
                .iter()
                .map(|lane| lane.to_string())
                .collect::<Vec<_>>()
                .join(" ");
            b = b.raw_bytes(lanes, text);
        }
        0x15..=0x22 => {
            let lane = r.u8()?;
            b = b.push(
                Operand::Immediate(Immediate::new(lane as i128, 8, false)),
                OperandAccess::READ,
                lane.to_string(),
            );
        }
        0x54..=0x5b => {
            let (align, offset) = memarg(r)?;
            let lane = r.u8()?;
            let write = sub >= 0x58;
            b = b.memory(offset, align, write);
            b = b.push(
                Operand::Immediate(Immediate::new(lane as i128, 8, false)),
                OperandAccess::READ,
                lane.to_string(),
            );
        }
        _ => {}
    }
    Ok(b)
}

fn decode_atomic(mut b: Builder, sub: u32, r: &mut Reader<'_>) -> Result<Builder, String> {
    b = b.flag(InstructionFlags::ATOMIC.union(InstructionFlags::STACK_OPERATION));
    match sub {
        0x03 => {
            let flags = r.u8()?;
            b = b.push(
                Operand::Immediate(Immediate::new(flags as i128, 8, false)),
                OperandAccess::READ,
                flags.to_string(),
            );
        }
        0x00..=0x02 | 0x10..=0x4e => {
            let (align, offset) = memarg(r)?;
            let access = if (0x17..=0x1d).contains(&sub) {
                OperandAccess::WRITE
            } else if sub >= 0x1e {
                OperandAccess::READ_WRITE
            } else {
                OperandAccess::READ
            };
            let memory = Memory::new(AddressingMode::BaseDisplacement).displacement(offset as i64);
            b.operands.push(OperandEntry::explicit(Operand::Memory(memory), access));
            let alignment = 1u64.checked_shl(align.min(63)).unwrap_or(u64::MAX);
            b.parts.push(format!("offset={offset} align={alignment}"));
            b.flags = b.flags.union(InstructionFlags::MEMORY_ACCESS);
        }
        _ => {}
    }
    Ok(b)
}

fn decode_gc(mut b: Builder, sub: u32, r: &mut Reader<'_>) -> Result<Builder, String> {
    b = b.flag(InstructionFlags::STACK_OPERATION);
    match sub {
        0x00 | 0x01 | 0x06 | 0x07 | 0x0b..=0x0e | 0x10 => {
            b = b.index(r.u32()?);
        }
        0x02..=0x05 | 0x08 | 0x09 | 0x0a | 0x11..=0x13 => {
            let type_index = r.u32()?;
            let second = r.u32()?;
            b = b.index(type_index).index(second);
        }
        0x0f => {}
        0x14..=0x17 => {
            let heap = r.s33()?;
            b = b.signed(heap, 33);
            if let Some(last) = b.parts.last_mut() {
                *last = heaptype_name(heap);
            }
        }
        0x18 | 0x19 => {
            let flags = r.u8()?;
            let label = r.u32()?;
            let first = r.s33()?;
            let second = r.s33()?;
            b = b
                .push(
                    Operand::Immediate(Immediate::new(flags as i128, 8, false)),
                    OperandAccess::READ,
                    flags.to_string(),
                )
                .index(label)
                .signed(first, 33)
                .signed(second, 33);
        }
        0x1a | 0x1b | 0x1c | 0x1d | 0x1e => {}
        _ => return Err(format!("unsupported wasm GC opcode 0xfb 0x{sub:x}")),
    }
    Ok(b)
}

fn gc_name(sub: u32) -> Option<&'static str> {
    Some(match sub {
        0x00 => "struct.new",
        0x01 => "struct.new_default",
        0x02 => "struct.get",
        0x03 => "struct.get_s",
        0x04 => "struct.get_u",
        0x05 => "struct.set",
        0x06 => "array.new",
        0x07 => "array.new_default",
        0x08 => "array.new_fixed",
        0x09 => "array.new_data",
        0x0a => "array.new_elem",
        0x0b => "array.get",
        0x0c => "array.get_s",
        0x0d => "array.get_u",
        0x0e => "array.set",
        0x0f => "array.len",
        0x10 => "array.fill",
        0x11 => "array.copy",
        0x12 => "array.init_data",
        0x13 => "array.init_elem",
        0x14 => "ref.test",
        0x15 => "ref.test_null",
        0x16 => "ref.cast",
        0x17 => "ref.cast_null",
        0x18 => "br_on_cast",
        0x19 => "br_on_cast_fail",
        0x1a => "any.convert_extern",
        0x1b => "extern.convert_any",
        0x1c => "ref.i31",
        0x1d => "i31.get_s",
        0x1e => "i31.get_u",
        _ => return None,
    })
}

fn blocktype(b: Builder, r: &mut Reader<'_>) -> Result<Builder, String> {
    let value = r.s33()?;
    if value == -64 {
        return Ok(b);
    }
    let text = match value {
        -1 | -2 | -3 | -4 | -5 | -16 | -17 => valtype_name((value & 0x7F) as u8)
            .map(str::to_string)
            .unwrap_or_else(|| value.to_string()),
        _ if value >= 0 => value.to_string(),
        _ => format!("type({value})"),
    };
    Ok(b.signed(value, 33))
        .map(|b| {
            let last = b.parts.len().saturating_sub(1);
            let mut b = b;
            if let Some(part) = b.parts.get_mut(last) {
                *part = text;
            }
            b
        })
}

fn memarg(r: &mut Reader<'_>) -> Result<(u32, u32), String> {
    let align = r.u32()?;
    let offset = r.u32()?;
    Ok((align, offset))
}

fn valtype_name(code: u8) -> Option<&'static str> {
    Some(match code {
        0x7F => "i32",
        0x7E => "i64",
        0x7D => "f32",
        0x7C => "f64",
        0x7B => "v128",
        0x70 => "funcref",
        0x6F => "externref",
        0x6E => "anyref",
        0x6D => "eqref",
        0x6C => "i31ref",
        0x6B => "structref",
        0x6A => "arrayref",
        0x69 => "exnref",
        _ => return None,
    })
}

fn heaptype_name(value: i64) -> String {
    match value {
        0x7F => "i32".into(),
        0x7E => "i64".into(),
        0x7D => "f32".into(),
        0x7C => "f64".into(),
        0x7B => "v128".into(),
        0x70 => "funcref".into(),
        0x6F => "externref".into(),
        0x6E => "anyref".into(),
        0x6D => "eqref".into(),
        0x6C => "i31ref".into(),
        0x6B => "structref".into(),
        0x6A => "arrayref".into(),
        0x69 => "exnref".into(),
        0x68 => "nofuncref".into(),
        0x67 => "noexternref".into(),
        0x66 => "none".into(),
        0x65 => "noexn".into(),
        other if other >= 0 => other.to_string(),
        other => format!("heaptype({other})"),
    }
}

fn is_float_opcode(opcode: u8) -> bool {
    matches!(
        opcode,
        0x43 | 0x44 | 0x5b..=0x66 | 0x8b..=0xbf
    )
}
