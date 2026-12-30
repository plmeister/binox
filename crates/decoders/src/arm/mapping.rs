//! Operand, register and control-flow mapping for ARM/Thumb instructions.

use exarmo_aarch32 as ex;
use ex::{BranchKind, Cond, Operand as ExOperand, Reg, Writeback};
use inst_model::*;

pub(super) fn map_branch(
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

pub(super) fn map_memory(iset: InstructionSet, mem: &ex::Mem) -> Operand {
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

pub(super) fn map_reg(iset: InstructionSet, reg: Reg) -> Register {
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

pub(super) fn modifier_extend(m: &ex::Modifier) -> Option<IndexExtend> {
    let amount = m.amount.unwrap_or(0) as u8;
    Some(match m.kind {
        ex::ModifierKind::Asr => IndexExtend::Asr(amount),
        ex::ModifierKind::Lsl => IndexExtend::Lsl(amount),
        ex::ModifierKind::Lsr => IndexExtend::Lsr(amount),
        ex::ModifierKind::Ror => IndexExtend::Ror(amount),
        _ => return None,
    })
}

pub(super) fn classify_operation(mnemonic: &str) -> DataOperation {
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

pub(super) fn cond_map(cond: Cond) -> ArmCondition {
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

pub(super) fn is_load_mnemonic(mnemonic: &str) -> bool {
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

pub(super) fn operand_access(ix: usize, op: &ExOperand, mnemonic: &str) -> OperandAccess {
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

