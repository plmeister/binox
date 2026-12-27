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
    let base = native_address(address);
    let iset = match mode {
        ArmMode::A32 => InstructionSet::Arm,
        ArmMode::T32 => InstructionSet::Thumb,
    };
    let items: Vec<(u64, Result<ExInsn, ex::DecodeError>)> = match mode {
        ArmMode::A32 => a32::disassemble(bytes, base).collect(),
        ArmMode::T32 => t32::disassemble(bytes, base, ItState::Outside).collect(),
    };
    let mut out = Vec::new();
    for (idx, (addr, result)) in items.into_iter().enumerate() {
        if out.len() >= max_instructions {
            break;
        }
        let offset = addr.saturating_sub(base) as usize;
        let len = match mode {
            ArmMode::A32 => 4,
            ArmMode::T32 => t32_len(bytes, offset),
        };
        let mut model = Instruction::new(
            Address::Virtual(addr),
            len.min(u8::MAX as usize) as u8,
            iset,
            "???",
            offset as u64,
        );
        match result {
            Ok(inst) => model = convert(inst, addr, offset, iset, mode, options),
            Err(_) => {
                model.flags = model.flags.union(InstructionFlags::ILLEGAL);
                model.control_flow = ControlFlow::Trap;
                let text = format!("{}.byte 0x??", ".inst");
                set_syntax(&mut model, text);
            }
        }
        let _ = idx;
        out.push(model);
    }
    Ok(out)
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
    mode: ArmMode,
    options: DisasmOptions,
) -> Instruction {
    let mnemonic = inst.mnemonic().name().to_string();
    let mut text = normalize_arm_text(&inst.at(addr).to_string());
    if !options.arm_push_pop_aliases
        && let Some(original) = stack_multiple_form(&inst, &text)
    {
        text = original;
    }
    let len = match mode {
        ArmMode::A32 => 4,
        ArmMode::T32 => 2,
    };
    let mut out = Instruction::new(
        Address::Virtual(addr),
        len,
        iset,
        mnemonic.clone(),
        offset as u64,
    );
    let mut flags = InstructionFlags::NONE;
    let mut cond_operand = None;
    let mut shift = None;
    let ops = inst.operands();
    for (ix, op) in ops.iter().enumerate() {
        let access = operand_access(ix, op, &mnemonic);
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

    let condition = cond_operand.or(if branch.conditional {
        Some(ArmCondition::Custom(0))
    } else {
        None
    });
    out.flags = out.flags.union(flags);
    out.control_flow = flow;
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
