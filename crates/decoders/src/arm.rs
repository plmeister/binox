//! ARM (A32) and Thumb / Thumb-2 (T32) decoding via `exarmo-aarch32`.

use std::sync::Arc;

use exarmo_aarch32 as ex;
use ex::{
    a32, t32, BranchKind, Cond, Instruction as ExInsn, ItState, Lane, Operand as ExOperand, Reg,
    Writeback,
};
use inst_model::*;

use crate::{native_address, normalize_arm_text, set_syntax, DisasmOptions};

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
                model = convert(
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

fn it_state_from_ex(state: ItState) -> Option<inst_model::ItState> {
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
            model = convert(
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

fn convert(
    inst: ExInsn,
    addr: u64,
    offset: usize,
    iset: InstructionSet,
    options: DisasmOptions,
    size: u8,
    it_state: Option<inst_model::ItState>,
) -> Instruction {
    let mnemonic = inst.mnemonic().name().to_string();
    let mut text = normalize_arm_text(&inst.at(addr).to_string());
    if !options.arm_push_pop_aliases
        && let Some(original) = stack_multiple_form(&inst, &text)
    {
        text = original;
    }
    let mut out = Instruction::new(
        Address::Virtual(addr),
        size,
        iset,
        mnemonic.clone(),
        offset as u64,
    )
    .with_execution_state(ExecutionState::from_iset(iset))
    .with_it_state(it_state);
    let mut flags = InstructionFlags::NONE;
    let mut cond_operand = None;
    let mut shift = None;
    let ops = inst.operands();
    for (ix, op) in ops.iter().enumerate() {
        // Condition and modifier operands are rendered as prefixes/suffixes,
        // not positional operands; they must not shift destination detection.
        let positional = ops[..ix]
            .iter()
            .filter(|previous| {
                !matches!(
                    previous,
                    ExOperand::Cond(_) | ExOperand::Modifier(_) | ExOperand::Symbol(_)
                )
            })
            .count();
        let access = operand_access(positional, op, &mnemonic);
        let mut mapped = None;
        match op {
            ExOperand::Reg(reg_op) => {
                let mut reg = map_reg(iset, reg_op.reg);
                if reg_op.writeback {
                    flags = flags.union(InstructionFlags::STACK_OPERATION);
                }
                if let Some(index) = reg_op.index {
                    reg.extension = Some(index.min(u16::MAX as u32) as u16);
                }
                if matches!(
                    reg.class,
                    RegisterClass::Simd | RegisterClass::Predicate | RegisterClass::VectorMask
                ) {
                    flags = flags.union(InstructionFlags::SIMD);
                }
                if shift.is_none() {
                    shift = reg_op.modifier.and_then(|m| modifier_extend(&m));
                }
                mapped = Some(Operand::Register(reg));
            }
            ExOperand::Imm { value, modifier } => {
                if shift.is_none() {
                    shift = modifier.and_then(|m| modifier_extend(&m));
                }
                mapped = Some(Operand::Immediate(Immediate::new(
                    *value as i128,
                    32,
                    *value < 0,
                )));
            }
            ExOperand::FpImm { value, width, .. } => {
                let mut imm = Immediate::bytes(Arc::<[u8]>::from(value.to_le_bytes()));
                imm.width = *width as u16;
                mapped = Some(Operand::Immediate(imm));
            }
            ExOperand::Label { offset, pc } => {
                let target = pc.target(addr, *offset, 32);
                mapped = Some(Operand::BranchTarget(Target::Direct(Address::Virtual(target))));
            }
            ExOperand::Mem(mem) => {
                if mem.writeback != Writeback::None {
                    flags = flags.union(InstructionFlags::STACK_OPERATION);
                }
                mapped = Some(map_memory(iset, mem));
            }
            ExOperand::List(list) => {
                let access = if is_load_mnemonic(&mnemonic) {
                    OperandAccess::WRITE
                } else {
                    OperandAccess::READ
                };
                for reg in list.regs() {
                    let mut mapped_reg = map_reg(iset, reg);
                    if let Lane::Index(index) = list.lane {
                        mapped_reg.extension = Some(index.min(u16::MAX as u32) as u16);
                    }
                    if mapped_reg.class == RegisterClass::Simd {
                        flags = flags.union(InstructionFlags::SIMD);
                    }
                    out.operands
                        .push(OperandEntry::explicit(Operand::Register(mapped_reg), access));
                }
                let _ = list.file;
                continue;
            }
            ExOperand::Cond(cond) => {
                cond_operand = Some(cond_map(*cond));
                mapped = Some(Operand::Custom(CustomOperand {
                    tag: Arc::from("arm.cond"),
                    payload: Arc::from(cond.name().as_bytes()),
                }));
            }
            ExOperand::Symbol(sym) => {
                mapped = Some(Operand::Custom(CustomOperand {
                    tag: Arc::from("arm.symbol"),
                    payload: Arc::from(sym.name.as_bytes()),
                }));
            }
            ExOperand::Modifier(m) => {
                mapped = Some(Operand::Custom(CustomOperand {
                    tag: Arc::from("arm.modifier"),
                    payload: Arc::from(format!("{m:?}").as_bytes()),
                }));
            }
            _ => {}
        }
        if let Some(operand) = mapped {
            if matches!(operand, Operand::Memory(_)) {
                flags = flags.union(InstructionFlags::MEMORY_ACCESS);
            }
            out.operands.push(OperandEntry::explicit(operand, access));
        }
    }

    out.operation = classify_operation(&mnemonic);
    let flag_effect = inst.flags();
    if !flag_effect.writes.is_empty() {
        flags = flags.union(InstructionFlags::SET_FLAGS);
    }
    let branch = inst.at(addr).branch();
    let (flow, flow_flag) = map_branch(branch.kind, branch.conditional, branch.target);
    flags = flags.union(flow_flag);
    if branch.conditional {
        flags = flags.union(InstructionFlags::CONDITIONAL);
    }
    if cond_operand.is_some() && !matches!(cond_operand, Some(ArmCondition::Al)) {
        flags = flags.union(InstructionFlags::CONDITIONAL);
    }

    let first_sp = out
        .operands
        .iter()
        .find(|e| !e.implicit)
        .is_some_and(|e| {
            matches!(&e.operand, Operand::Register(r) if r.class == RegisterClass::StackPointer)
        });
    if mnemonic == "push" {
        flags = flags
            .union(InstructionFlags::STACK_PUSH)
            .union(InstructionFlags::STACK_OPERATION);
    } else if mnemonic == "pop" {
        flags = flags
            .union(InstructionFlags::STACK_POP)
            .union(InstructionFlags::STACK_OPERATION);
    } else if first_sp && (mnemonic == "sub" || mnemonic == "subs") {
        flags = flags
            .union(InstructionFlags::STACK_POINTER_DECREMENT)
            .union(InstructionFlags::STACK_OPERATION);
    } else if first_sp && mnemonic == "add" {
        flags = flags
            .union(InstructionFlags::STACK_POINTER_INCREMENT)
            .union(InstructionFlags::STACK_OPERATION);
    }
    if mnemonic.starts_with('v') || mnemonic.starts_with('q') {
        flags = flags.union(InstructionFlags::SIMD);
    }
    if mnemonic.starts_with('v') || mnemonic.starts_with('f') {
        flags = flags.union(InstructionFlags::FLOATING_POINT);
    }
    if mnemonic.starts_with("aes") || mnemonic.starts_with("sha") {
        flags = flags.union(InstructionFlags::CRYPTO);
    }
    if mnemonic == "svc" || mnemonic == "swi" || mnemonic == "smc" || mnemonic == "hvc" {
        flags = flags.union(InstructionFlags::SYSTEM);
    }
    if out.operands.iter().all(|e| e.implicit) {
        flags = flags.union(InstructionFlags::NO_OPERANDS);
    }

    if let Some(it) = it_state
        && it.condition != ArmCondition::Al
    {
        if cond_operand.is_none() {
            cond_operand = Some(it.condition);
        }
        flags = flags.union(InstructionFlags::CONDITIONAL);
    }
    let condition = cond_operand.or(if branch.conditional {
        Some(ArmCondition::Custom(0))
    } else {
        None
    });
    out.flags = out.flags.union(flags);
    out.control_flow = flow;
    out.state_transition = state_transition_for(&inst, branch.kind);
    if let Some(next) = inst.it_state_set() {
        out.it_state_set = it_state_from_ex(next);
    }
    out.extensions.push(ArchExtension::Arm(ArmExtension {
        condition,
        set_flags: !flag_effect.writes.is_empty(),
        simd: None,
        encoding_qualifiers: 0,
        shift,
    }));
    set_syntax(&mut out, text);
    out
}

fn state_transition_for(inst: &ExInsn, kind: BranchKind) -> inst_model::ExecutionStateTransition {
    use ex::Encoding;
    use inst_model::ExecutionStateTransition as Transition;
    match inst.encoding() {
        Encoding::BlIA2 => Transition::SwitchTo(ExecutionState::Thumb),
        Encoding::BlIT2 => Transition::SwitchTo(ExecutionState::Arm),
        Encoding::BxA1
        | Encoding::BxT1
        | Encoding::BlxRA1
        | Encoding::BlxRT1
        | Encoding::BxjA1
        | Encoding::BxjT1 => Transition::Interworking,
        Encoding::TbbT1 | Encoding::TbhT1 => Transition::SwitchTo(ExecutionState::Thumb),
        _ => match kind {
            BranchKind::Indirect | BranchKind::IndirectCall => Transition::Interworking,
            _ => Transition::None,
        },
    }
}

/// Turn an ARM/Thumb `push`/`pop` alias back into its stack-multiple
/// mnemonic (`stmfd`/`ldmfd` with `sp!`) while keeping condition and width
/// qualifiers from the rendered alias.
fn stack_multiple_form(inst: &ExInsn, text: &str) -> Option<String> {
    // Thumb-1 push/pop have no direct 16-bit stm/ldm form; only transform the
    // 32-bit encodings and A32 instructions that are aliases by definition.
    let canonical = match inst.encoding() {
        ex::Encoding::PushStmdbA1 | ex::Encoding::PushStmdbT1 => "stmfd",
        ex::Encoding::PopLdmA1 | ex::Encoding::PopLdmT2 => "ldmfd",
        _ => return None,
    };
    let rest = text
        .strip_prefix("push")
        .or_else(|| text.strip_prefix("pop"))?;
    let (qualifiers, operands) = rest.split_once(' ')?;
    Some(format!("{canonical}{qualifiers} sp!, {operands}"))
}

fn map_branch(
    kind: BranchKind,
    conditional: bool,
    target: Option<u64>,
) -> (ControlFlow, InstructionFlags) {
    let direct = target
        .map(|v| Target::Direct(Address::Virtual(v)))
        .unwrap_or(Target::Unknown);
    match kind {
        BranchKind::None => (ControlFlow::Sequential, InstructionFlags::NONE),
        BranchKind::Direct => (
            ControlFlow::Branch {
                target: direct,
                condition: if conditional {
                    Condition::Conditional
                } else {
                    Condition::Always
                },
            },
            InstructionFlags::BRANCH,
        ),
        BranchKind::Indirect => (
            ControlFlow::IndirectBranch {
                target: Target::Indirect,
            },
            InstructionFlags::BRANCH,
        ),
        BranchKind::DirectCall => (
            ControlFlow::Call { target: direct },
            InstructionFlags::CALL,
        ),
        BranchKind::IndirectCall => (
            ControlFlow::Call {
                target: Target::Indirect,
            },
            InstructionFlags::CALL,
        ),
        BranchKind::Return | BranchKind::ExceptionReturn => {
            (ControlFlow::Return, InstructionFlags::RETURN)
        }
        BranchKind::SystemCall => (ControlFlow::Syscall, InstructionFlags::TRAP),
        BranchKind::Exception | BranchKind::Halt => (ControlFlow::Trap, InstructionFlags::TRAP),
    }
}

fn map_memory(iset: InstructionSet, mem: &ex::Mem) -> Operand {
    let base = map_reg(iset, mem.base);
    let mode = if base.class == RegisterClass::InstructionPointer {
        AddressingMode::PcRelative
    } else if mem.writeback == Writeback::Pre {
        AddressingMode::PreIndexed
    } else if mem.writeback == Writeback::Post {
        AddressingMode::PostIndexed
    } else if base.class == RegisterClass::StackPointer {
        AddressingMode::StackRelative
    } else {
        AddressingMode::BaseDisplacement
    };
    let mut out = Memory::new(mode).base(base);
    match &mem.offset {
        ex::Offset::None => {}
        ex::Offset::Imm { value, subtract } => {
            out.displacement = if *subtract { -*value } else { *value };
        }
        ex::Offset::Reg { reg, subtract, modifier } => {
            out.mode = AddressingMode::RegisterOffset;
            out = out.index(map_reg(iset, *reg), 1);
            out.index_extend = modifier.and_then(|m| modifier_extend(&m));
            if *subtract {
                out.extension = Some(1);
            }
        }
    }
    Operand::Memory(out)
}

fn map_reg(iset: InstructionSet, reg: Reg) -> Register {
    let name = reg.to_string();
    let num = reg.num() as u16;
    match reg {
        Reg::Core(gp) => {
            let position = gp.num();
            let (class, width) = match position {
                13 => (RegisterClass::StackPointer, 32),
                14 => (RegisterClass::GeneralPurpose, 32),
                15 => (RegisterClass::InstructionPointer, 32),
                _ => (RegisterClass::GeneralPurpose, 32),
            };
            Register::new(iset, class, num, width).named(name)
        }
        Reg::Single(_) => Register::new(iset, RegisterClass::FloatingPoint, num, 32).named(name),
        Reg::Double(_) => Register::new(iset, RegisterClass::Simd, num, 64).named(name),
        Reg::Quad(_) => Register::new(iset, RegisterClass::Simd, num, 128).named(name),
    }
}

fn modifier_extend(m: &ex::Modifier) -> Option<IndexExtend> {
    let amount = m.amount.unwrap_or(0) as u8;
    Some(match m.kind {
        ex::ModifierKind::Asr => IndexExtend::Asr(amount),
        ex::ModifierKind::Lsl => IndexExtend::Lsl(amount),
        ex::ModifierKind::Lsr => IndexExtend::Lsr(amount),
        ex::ModifierKind::Ror => IndexExtend::Ror(amount),
        _ => return None,
    })
}

fn classify_operation(mnemonic: &str) -> DataOperation {
    let base = mnemonic.trim_end_matches('s');
    if mnemonic == "mov" || mnemonic == "movs" || mnemonic.starts_with("movw")
        || mnemonic.starts_with("movt") || mnemonic == "mvn" || mnemonic == "mvns"
    {
        return DataOperation::Move;
    }
    if mnemonic == "adr" || mnemonic == "adrl" {
        return DataOperation::AddressOf;
    }
    match base {
        "add" | "adc" | "addw" => DataOperation::Add,
        "sub" | "sbc" | "subw" => DataOperation::Subtract,
        "mul" | "mla" | "mls" => DataOperation::Multiply,
        "and" | "orr" | "eor" | "bic" | "orn" => DataOperation::Bitwise,
        "lsl" | "lsr" | "asr" | "ror" => DataOperation::Shift,
        _ => DataOperation::Unknown,
    }
}

fn cond_map(cond: Cond) -> ArmCondition {
    use Cond::*;
    match cond {
        Eq => ArmCondition::Eq,
        Ne => ArmCondition::Ne,
        Cs => ArmCondition::Cs,
        Cc => ArmCondition::Cc,
        Mi => ArmCondition::Mi,
        Pl => ArmCondition::Pl,
        Vs => ArmCondition::Vs,
        Vc => ArmCondition::Vc,
        Hi => ArmCondition::Hi,
        Ls => ArmCondition::Ls,
        Ge => ArmCondition::Ge,
        Lt => ArmCondition::Lt,
        Gt => ArmCondition::Gt,
        Le => ArmCondition::Le,
        Al => ArmCondition::Al,
    }
}

fn is_load_mnemonic(mnemonic: &str) -> bool {
    mnemonic.starts_with("ldr")
        || mnemonic.starts_with("ldm")
        || mnemonic.starts_with("ld")
        || mnemonic == "pop"
        || mnemonic.starts_with("vld")
        || mnemonic.starts_with("vpop")
}

fn is_store_mnemonic(mnemonic: &str) -> bool {
    mnemonic.starts_with("str")
        || mnemonic.starts_with("stm")
        || mnemonic.starts_with("st")
        || mnemonic == "push"
        || mnemonic.starts_with("vst")
        || mnemonic.starts_with("vpush")
}

fn operand_access(ix: usize, op: &ExOperand, mnemonic: &str) -> OperandAccess {
    let is_load = is_load_mnemonic(mnemonic);
    let is_store = is_store_mnemonic(mnemonic);
    let is_read_only = matches!(
        mnemonic,
        "cmp" | "cmn" | "tst" | "teq" | "cbz" | "cbnz" | "b" | "bl" | "bx" | "blx"
            | "ret" | "svc" | "swi" | "push" | "vpush" | "stm"
    ) || mnemonic.starts_with("b") && mnemonic.len() <= 4;
    match op {
        ExOperand::Mem(_) | ExOperand::List(_) => {
            if is_store {
                OperandAccess::WRITE
            } else {
                OperandAccess::READ
            }
        }
        ExOperand::Label { .. } => OperandAccess::READ,
        _ => {
            if is_read_only {
                OperandAccess::READ
            } else if is_load {
                if ix == 0 {
                    OperandAccess::WRITE
                } else {
                    OperandAccess::READ
                }
            } else if is_store {
                OperandAccess::READ
            } else if ix == 0 {
                OperandAccess::WRITE
            } else {
                OperandAccess::READ
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use inst_model::ExecutionStateTransition;

    fn decode(mode: ArmMode, bytes: &[u8], address: u64) -> Vec<Instruction> {
        disassemble(mode, bytes, Address::Virtual(address), 16).expect("decode")
    }

    #[test]
    fn tracks_it_state_and_conditions_across_thumb_instructions() {
        // it eq ; movs r0, #1 ; movs r0, #2
        let bytes = [0x08, 0xBF, 0x01, 0x20, 0x02, 0x20];
        let instructions = decode(ArmMode::T32, &bytes, 0x1000);
        assert_eq!(instructions.len(), 3);
        assert_eq!(instructions[0].execution_state, ExecutionState::Thumb);
        assert_eq!(instructions[0].it_state, None);
        let block = instructions[0].it_state_set.expect("IT establishes state");
        assert_eq!(block.condition, ArmCondition::Eq);
        assert_eq!(block.mask, 0b1000);

        assert_eq!(instructions[1].it_state, Some(block));
        assert!(instructions[1].flags.contains(InstructionFlags::CONDITIONAL));
        assert_eq!(instructions[1].it_state_after(), None);

        assert_eq!(instructions[2].it_state, None);
        assert!(!instructions[2].flags.contains(InstructionFlags::CONDITIONAL));
    }

    #[test]
    fn decode_with_explicit_it_state_applies_condition() {
        // movs r0, #1 decoded as the last instruction of an IT EQ block.
        let block = inst_model::ItState::new(ArmCondition::Eq, 0b1000);
        let instruction = decode_with_state(
            ArmMode::T32,
            &[0x01, 0x20],
            Address::Virtual(0x1000),
            ExecutionState::Thumb,
            Some(block),
            DisasmOptions::default(),
        )
        .expect("decode");
        assert_eq!(instruction.it_state, Some(block));
        assert!(instruction.flags.contains(InstructionFlags::CONDITIONAL));
    }

    #[test]
    fn condition_prefix_does_not_hide_destination_register_access() {
        // ARM: movw r0, #0x2001; r0 is a destination, the immediate is read.
        let instructions = decode(ArmMode::A32, &[0x01, 0x00, 0x02, 0xE3], 0x1000);
        let instruction = &instructions[0];
        let r0 = instruction
            .operands
            .iter()
            .find(|entry| matches!(&entry.operand, inst_model::Operand::Register(r) if r.index == 0))
            .expect("r0 operand");
        assert!(r0.access.writes());
        assert!(!r0.access.reads());
        let immediate = instruction
            .operands
            .iter()
            .find(|entry| matches!(entry.operand, inst_model::Operand::Immediate(_)))
            .expect("immediate operand");
        assert!(immediate.access.reads());
    }

    #[test]
    fn records_blx_and_bx_state_transitions() {
        // ARM blx +8 (to Thumb at 0x1008) and bx r3.
        let arm = decode(ArmMode::A32, &[0x00, 0x00, 0x00, 0xFA], 0x1000);
        assert_eq!(arm[0].execution_state, ExecutionState::Arm);
        assert_eq!(
            arm[0].state_transition,
            ExecutionStateTransition::SwitchTo(ExecutionState::Thumb)
        );
        let arm_bx = decode(ArmMode::A32, &[0x13, 0xFF, 0x2F, 0xE1], 0x1000);
        assert_eq!(
            arm_bx[0].state_transition,
            ExecutionStateTransition::Interworking
        );

        // Thumb blx immediate switches to ARM; Thumb bx stays interworking.
        let thumb = decode(ArmMode::T32, &[0x00, 0xF0, 0x00, 0xE8], 0x1000);
        assert_eq!(thumb[0].execution_state, ExecutionState::Thumb);
        assert_eq!(
            thumb[0].state_transition,
            ExecutionStateTransition::SwitchTo(ExecutionState::Arm)
        );
        let thumb_bx = decode(ArmMode::T32, &[0x13, 0x47], 0x1000);
        assert_eq!(
            thumb_bx[0].state_transition,
            ExecutionStateTransition::Interworking
        );
    }

    #[test]
    fn decode_with_state_honours_requested_execution_state() {
        let thumb = decode_with_state(
            ArmMode::A32,
            &[0x01, 0x20],
            Address::Virtual(0x2000),
            ExecutionState::Thumb,
            None,
            DisasmOptions::default(),
        )
        .expect("thumb decode");
        assert_eq!(thumb.execution_state, ExecutionState::Thumb);
        assert_eq!(thumb.iset, InstructionSet::Thumb);
        assert_eq!(thumb.size, 2);

        let arm = decode_with_state(
            ArmMode::T32,
            &[0x1E, 0xFF, 0x2F, 0xE1],
            Address::Virtual(0x2000),
            ExecutionState::Arm,
            None,
            DisasmOptions::default(),
        )
        .expect("arm decode");
        assert_eq!(arm.execution_state, ExecutionState::Arm);
        assert_eq!(arm.iset, InstructionSet::Arm);
        assert_eq!(arm.size, 4);
    }
}
