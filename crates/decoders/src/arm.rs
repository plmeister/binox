//! ARM (A32) and Thumb / Thumb-2 (T32) decoding via `exarmo-aarch32`.

use exarmo_aarch32 as ex;
use ex::{a32, t32, ItState};
use inst_model::*;

use crate::{native_address, set_syntax, DisasmOptions};

mod convert;
mod mapping;
#[cfg(test)]
mod tests;

use mapping::cond_map;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArmMode {
    A32,
    T32,
}

pub fn disassemble(
    mode: ArmMode,
    bytes: &[u8],
    address: Address,
    max_instructions: usize,
) -> Result<Vec<Instruction>, String> {
    disassemble_with_options(
        mode,
        bytes,
        address,
        max_instructions,
        DisasmOptions::default(),
    )
}

pub fn disassemble_with_options(
    mode: ArmMode,
    bytes: &[u8],
    address: Address,
    max_instructions: usize,
    options: DisasmOptions,
) -> Result<Vec<Instruction>, String> {
    Ok(disassemble_with_state(
        mode,
        bytes,
        address,
        max_instructions,
        options,
        None,
    ))
}

/// Decode a byte sequence with an optional initial ARM/Thumb IT state.
pub fn disassemble_with_state(
    mode: ArmMode,
    bytes: &[u8],
    address: Address,
    max_instructions: usize,
    options: DisasmOptions,
    initial_it: Option<inst_model::ItState>,
) -> Vec<Instruction> {
    let base = native_address(address);
    let iset = match mode {
        ArmMode::A32 => InstructionSet::Arm,
        ArmMode::T32 => InstructionSet::Thumb,
    };
    let mut out = Vec::new();
    let mut offset = 0usize;
    let mut ex_state = match (mode, initial_it) {
        (ArmMode::T32, Some(state)) => it_state_to_ex(state),
        (ArmMode::T32, None) => ItState::Outside,
        (ArmMode::A32, _) => ItState::Outside,
    };
    while offset < bytes.len() && out.len() < max_instructions {
        let addr = base.saturating_add(offset as u64);
        let slice = &bytes[offset..];
        let result = match mode {
            ArmMode::A32 => a32::decode_bytes(slice),
            ArmMode::T32 => t32::decode_bytes(slice, ex_state),
        };
        let len = match mode {
            ArmMode::A32 => 4usize,
            ArmMode::T32 => t32_len(bytes, offset),
        };
        let step = len.min(slice.len()).max(1);
        let it_state_common = match mode {
            ArmMode::T32 => it_state_from_ex(ex_state),
            ArmMode::A32 => None,
        };
        let mut model = Instruction::new(
            Address::Virtual(addr),
            len.min(u8::MAX as usize) as u8,
            iset,
            "???",
            offset as u64,
        )
        .with_execution_state(ExecutionState::from_iset(iset));
        match result {
            Ok(inst) => {
                model = convert::convert(
                    inst.clone(),
                    addr,
                    offset,
                    iset,
                    options,
                    len.min(u8::MAX as usize) as u8,
                    it_state_common,
                );
                // Advance for the next iteration (convert records it_state_set
                // only on the IT instruction itself).
                if mode == ArmMode::T32 {
                    ex_state = ex_state.after(&inst);
                }
            }
            Err(_) => {
                model.flags = model.flags.union(InstructionFlags::ILLEGAL);
                model.control_flow = ControlFlow::Trap;
                let text = ".inst.byte 0x??".to_string();
                set_syntax(&mut model, text);
                if mode == ArmMode::T32 {
                    ex_state = advance_ex_state(ex_state);
                }
            }
        }
        let _ = result;
        offset = offset.saturating_add(step);
        out.push(model);
    }
    out
}

pub(super) fn it_state_from_ex(state: ItState) -> Option<inst_model::ItState> {
    match state {
        ItState::Inside { cond, mask } => {
            Some(inst_model::ItState::new(cond_map(cond), mask))
        }
        ItState::Unknown | ItState::Outside => None,
    }
}

fn it_state_to_ex(state: inst_model::ItState) -> ItState {
    ItState::from_bits(state.bits())
}

fn advance_ex_state(state: ItState) -> ItState {
    match it_state_from_ex(state) {
        Some(common) => match common.advance() {
            Some(next) => it_state_to_ex(next),
            None => ItState::Outside,
        },
        None => ItState::Outside,
    }
}

/// Decode exactly one instruction at `address` in the given execution and IT
/// state. Returns `None` when no bytes are available or the instruction does
/// not fit in `bytes`.
pub fn decode_with_state(
    mode: ArmMode,
    bytes: &[u8],
    address: Address,
    execution_state: ExecutionState,
    it_state: Option<inst_model::ItState>,
    options: DisasmOptions,
) -> Option<Instruction> {
    if bytes.is_empty() {
        return None;
    }
    let effective_mode = match execution_state {
        ExecutionState::Arm => ArmMode::A32,
        ExecutionState::Thumb => ArmMode::T32,
        ExecutionState::Unknown => mode,
    };
    let iset = match effective_mode {
        ArmMode::A32 => InstructionSet::Arm,
        ArmMode::T32 => InstructionSet::Thumb,
    };
    let addr = native_address(address);
    let ex_state = match (effective_mode, it_state) {
        (ArmMode::T32, Some(state)) => it_state_to_ex(state),
        _ => ItState::Outside,
    };
    let result = match effective_mode {
        ArmMode::A32 => {
            if bytes.len() < 4 {
                return None;
            }
            a32::decode_bytes(bytes)
        }
        ArmMode::T32 => {
            let len = t32_len(bytes, 0);
            if bytes.len() < len {
                return None;
            }
            t32::decode_bytes(bytes, ex_state)
        }
    };
    let len = match effective_mode {
        ArmMode::A32 => 4,
        ArmMode::T32 => t32_len(bytes, 0),
    };
    let it_state_common = match effective_mode {
        ArmMode::T32 => it_state_from_ex(ex_state),
        ArmMode::A32 => None,
    };
    let mut model = Instruction::new(
        Address::Virtual(addr),
        len.min(u8::MAX as usize) as u8,
        iset,
        "???",
        0,
    )
    .with_execution_state(ExecutionState::from_iset(iset));
    match result {
        Ok(inst) => {
            let next_state = if effective_mode == ArmMode::T32 {
                ex_state.after(&inst)
            } else {
                ItState::Outside
            };
            model = convert::convert(
                inst,
                addr,
                0,
                iset,
                options,
                len.min(u8::MAX as usize) as u8,
                it_state_common,
            );
            let _ = next_state;
        }
        Err(_) => {
            model.flags = model.flags.union(InstructionFlags::ILLEGAL);
            model.control_flow = ControlFlow::Trap;
            set_syntax(&mut model, ".inst.byte 0x??".to_string());
        }
    }
    Some(model)
}

fn t32_len(bytes: &[u8], offset: usize) -> usize {
    match bytes.get(offset..offset + 2) {
        Some([a, b]) => {
            let h = u16::from_le_bytes([*a, *b]);
            if matches!(h >> 11, 0b11101 | 0b11110 | 0b11111) {
                4
            } else {
                2
            }
        }
        _ => bytes.len().saturating_sub(offset).min(2),
    }
}
