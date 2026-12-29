//! AArch64 decoding via `exarmo-aarch64`.

use std::sync::Arc;

use exarmo_aarch64 as ex;
use ex::{
    Arrangement, BranchKind, Instruction as ExInsn, Modifier, ModifierKind, Operand as ExOperand,
    Operands, Reg, Writeback,
};
use inst_model::*;

use crate::{native_address, normalize_arm_text, set_syntax};

pub fn disassemble(
    bytes: &[u8],
    address: Address,
    max_instructions: usize,
) -> Result<Vec<Instruction>, String> {
    let base = native_address(address);
    let mut out = Vec::new();
    for (offset, (addr, result)) in ex::disassemble(bytes, base).enumerate() {
        if out.len() >= max_instructions {
            break;
        }
        let word_offset = offset * 4;
        let mut model = Instruction::new(
            Address::Virtual(addr),
            4,
            InstructionSet::AArch64,
            "???",
            word_offset as u64,
        );
        match result {
            Ok(inst) => model = convert(inst, addr, word_offset),
            Err(_) => {
                model.flags = model.flags.union(InstructionFlags::ILLEGAL);
                model.control_flow = ControlFlow::Trap;
                let raw = bytes.get(word_offset..word_offset + 4).unwrap_or(&[]);
                let text = if raw.len() == 4 {
                    format!("{}.word 0x{:08X}", ".inst", u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
                } else {
                    ".byte 0x??".to_string()
                };
                set_syntax(&mut model, text);
            }
        }
        out.push(model);
    }
    Ok(out)
}

fn convert(inst: ExInsn, addr: u64, offset: usize) -> Instruction {
    let mnemonic = inst.mnemonic().name().to_string();
    let text = normalize_arm_text(&inst.at(addr).to_string());
    let mut out = Instruction::new(
        Address::Virtual(addr),
        inst.encoding().length(),
        InstructionSet::AArch64,
        mnemonic.clone(),
        offset as u64,
    );

    let mut cond_operand = None;
    let mut simd: Option<SimdInfo> = None;
    let mut shift = None;
    let mut flags = InstructionFlags::NONE;
    let ops = inst.operands();
    for (ix, op) in ops.iter().enumerate() {
        let access = operand_access(ix, op, &mnemonic, &ops);
        let mut mapped = None;
        match op {
            ExOperand::Reg(reg_op) => {
                if cond_operand.is_none() {
                    cond_operand = None;
                }
                let reg = map_reg(reg_op.reg);
                if matches!(
                    reg.class,
                    RegisterClass::Simd | RegisterClass::Predicate | RegisterClass::VectorMask
                ) {
                    flags = flags.union(InstructionFlags::SIMD);
                }
                if simd.is_none() {
                    if let Some(arr) = reg_op.arrangement {
                        simd = Some(arrangement_info(arr));
                    }
                }
                if shift.is_none() {
                    shift = reg_op.modifier.and_then(modifier_extend);
                }
                let mut reg = reg;
                if let Some(index) = reg_op.index {
                    reg.extension = Some(index.min(u16::MAX as u32) as u16);
                }
                mapped = Some(Operand::Register(reg));
            }
            ExOperand::Imm { value, modifier } => {
                let mut value = *value;
                if let Some(m) = modifier {
                    if shift.is_none() {
                        shift = modifier_extend(*m);
                    }
                    if let Some(amount) = m.amount {
                        if matches!(m.kind, ModifierKind::Lsl) {
                            value = value.wrapping_shl(amount as u32);
                        }
                    }
                }
                mapped = Some(Operand::Immediate(Immediate::new(
                    value as i128,
                    64,
                    value < 0,
                )));
            }
            ExOperand::FpImm { value, width, .. } => {
                let bytes: Arc<[u8]> = Arc::from(value.to_le_bytes());
                let mut imm = Immediate::bytes(bytes);
                imm.width = *width as u16;
                mapped = Some(Operand::Immediate(imm));
            }
            ExOperand::Label { offset, pc } => {
                let target = pc.target(addr, *offset, 64);
                mapped = Some(Operand::BranchTarget(Target::Direct(Address::Virtual(target))));
            }
            ExOperand::Mem(mem) => {
                if mem.writeback != Writeback::None {
                    flags = flags.union(InstructionFlags::STACK_OPERATION);
                }
                mapped = Some(map_memory(mem));
            }
            ExOperand::List(list) => {
                for reg in list.regs() {
                    let mapped_reg = map_reg(*reg);
                    if matches!(mapped_reg.class, RegisterClass::Simd) {
                        flags = flags.union(InstructionFlags::SIMD);
                    }
                    out.operands.push(OperandEntry::explicit(
                        Operand::Register(mapped_reg),
                        access,
                    ));
                }
                if let Some(arr) = list.arrangement {
                    if simd.is_none() {
                        simd = Some(arrangement_info(arr));
                    }
                }
                continue;
            }
            ExOperand::Cond(cond) => {
                cond_operand = Some(cond_map(*cond));
                mapped = Some(Operand::Custom(CustomOperand {
                    tag: Arc::from("arm64.cond"),
                    payload: Arc::from(cond.name().as_bytes()),
                }));
            }
            ExOperand::SysReg(reg) => {
                mapped = Some(Operand::Custom(CustomOperand {
                    tag: Arc::from("arm64.sysreg"),
                    payload: Arc::from(reg.to_string().as_bytes()),
                }));
            }
            ExOperand::SysOp(op) => {
                mapped = Some(Operand::Custom(CustomOperand {
                    tag: Arc::from("arm64.sysop"),
                    payload: Arc::from(op.def().name.as_bytes()),
                }));
            }
            ExOperand::Symbol(sym) => {
                mapped = Some(Operand::Custom(CustomOperand {
                    tag: Arc::from("arm64.symbol"),
                    payload: Arc::from(sym.name.as_bytes()),
                }));
            }
            ExOperand::Modifier(m) => {
                if shift.is_none() {
                    shift = modifier_extend(*m);
                }
                mapped = Some(Operand::Custom(CustomOperand {
                    tag: Arc::from("arm64.modifier"),
                    payload: Arc::from(m.kind.name().as_bytes()),
                }));
            }
            ExOperand::ZaSlice(slice) => {
                mapped = Some(Operand::Custom(CustomOperand {
                    tag: Arc::from("arm64.za_slice"),
                    payload: Arc::from(format!("{slice:?}").as_bytes()),
                }));
            }
            ExOperand::TileMask(mask) => {
                mapped = Some(Operand::Custom(CustomOperand {
                    tag: Arc::from("arm64.tile_mask"),
                    payload: Arc::from(format!("{mask:?}").as_bytes()),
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
    if !flag_effect.reads.is_empty() {
        flags = flags.union(InstructionFlags::CONDITIONAL);
    }
    let branch = inst.at(addr).branch();
    let (flow, flow_flag) = map_branch(branch.kind, branch.conditional, branch.target);
    flags = flags.union(flow_flag);
    if branch.conditional {
        flags = flags.union(InstructionFlags::CONDITIONAL);
    }

    // Stack work.
    let first_sp = out
        .operands
        .iter()
        .find(|e| !e.implicit)
        .is_some_and(|e| {
            matches!(&e.operand, Operand::Register(r) if r.class == RegisterClass::StackPointer)
        });
    if first_sp && mnemonic == "sub" {
        flags = flags
            .union(InstructionFlags::STACK_POINTER_DECREMENT)
            .union(InstructionFlags::STACK_OPERATION);
    } else if first_sp && mnemonic == "add" {
        flags = flags
            .union(InstructionFlags::STACK_POINTER_INCREMENT)
            .union(InstructionFlags::STACK_OPERATION);
    }

    if out.operands.empty_or_implicit() {
        flags = flags.union(InstructionFlags::NO_OPERANDS);
    }
    if mnemonic.starts_with('f') {
        flags = flags.union(InstructionFlags::FLOATING_POINT);
    }
    if mnemonic.starts_with("aes")
        || mnemonic.starts_with("sha")
        || mnemonic.starts_with("sm3")
        || mnemonic.starts_with("sm4")
    {
        flags = flags.union(InstructionFlags::CRYPTO);
    }
    if mnemonic.starts_with("svc") || mnemonic.starts_with("hvc") || mnemonic.starts_with("smc") {
        flags = flags.union(InstructionFlags::SYSTEM);
    }

    let condition = if branch.conditional {
        cond_operand
    } else {
        cond_operand
    };
    let mut arm_ext = ArmExtension {
        condition,
        set_flags: !flag_effect.writes.is_empty(),
        simd,
        encoding_qualifiers: 0,
        shift,
    };
    if arm_ext.condition.is_none() && branch.conditional {
        arm_ext.condition = Some(ArmCondition::Custom(0));
    }
    out.flags = out.flags.union(flags);
    out.control_flow = flow;
    out.extensions.push(ArchExtension::Arm(arm_ext));
    set_syntax(&mut out, text);
    out
}

trait ImplicitEmpty {
    fn empty_or_implicit(&self) -> bool;
}
impl ImplicitEmpty for Vec<OperandEntry> {
    fn empty_or_implicit(&self) -> bool {
        self.iter().all(|e| e.implicit)
    }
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

fn map_memory(mem: &ex::Mem) -> Operand {
    let base = map_reg(mem.base);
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
        ex::Offset::Imm { value, mul_vl } => {
            out.displacement = *value;
            if *mul_vl {
                out.extension = Some(1);
            }
        }
        ex::Offset::Reg { reg, modifier } => {
            out.mode = AddressingMode::RegisterOffset;
            out = out.index(map_reg(*reg), 1);
            out.index_extend = modifier.and_then(modifier_extend);
        }
        ex::Offset::Vector { reg, modifier, .. } => {
            out.mode = AddressingMode::RegisterOffset;
            out = out.index(map_reg(*reg), 1);
            out.index_extend = modifier.and_then(modifier_extend);
        }
    }
    Operand::Memory(out)
}

fn map_reg(reg: Reg) -> Register {
    let name = reg.to_string();
    let num = reg.num() as u16;
    match reg {
        Reg::W(_) => reg_named(InstructionSet::AArch64, &name, RegisterClass::GeneralPurpose, num, 32, Some((0, num))),
        Reg::WSp(r) => {
            let class = if r.is_sp() { RegisterClass::StackPointer } else { RegisterClass::GeneralPurpose };
            reg_named(InstructionSet::AArch64, &name, class, num, 32, Some((0, num)))
        }
        Reg::X(_) => reg_named(InstructionSet::AArch64, &name, RegisterClass::GeneralPurpose, num, 64, None),
        Reg::XSp(r) => {
            let class = if r.is_sp() { RegisterClass::StackPointer } else { RegisterClass::GeneralPurpose };
            reg_named(InstructionSet::AArch64, &name, class, num, 64, None)
        }
        Reg::Gp(_) => reg_named(InstructionSet::AArch64, &name, RegisterClass::GeneralPurpose, num, 64, None),
        Reg::WX(r) => reg_width_by_name(InstructionSet::AArch64, &name, num, r.is_64()),
        Reg::WXSp(r) => {
            let width = if r.is_64() { 64 } else { 32 };
            let class = if r.is_sp() { RegisterClass::StackPointer } else { RegisterClass::GeneralPurpose };
            reg_named(InstructionSet::AArch64, &name, class, num, width, (width == 32).then_some((0, num)))
        }
        Reg::B(_) => reg_named(InstructionSet::AArch64, &name, RegisterClass::FloatingPoint, num, 8, None),
        Reg::H(_) => reg_named(InstructionSet::AArch64, &name, RegisterClass::FloatingPoint, num, 16, None),
        Reg::S(_) => reg_named(InstructionSet::AArch64, &name, RegisterClass::Simd, num, 32, None),
        Reg::D(_) => reg_named(InstructionSet::AArch64, &name, RegisterClass::Simd, num, 64, None),
        Reg::Q(_) => reg_named(InstructionSet::AArch64, &name, RegisterClass::Simd, num, 128, None),
        Reg::Scalar(r) => {
            let width = match r {
                ex::DynScalarSimd::B(_) => 8,
                ex::DynScalarSimd::H(_) => 16,
                ex::DynScalarSimd::S(_) => 32,
                ex::DynScalarSimd::D(_) => 64,
                ex::DynScalarSimd::Q(_) => 128,
            };
            reg_named(InstructionSet::AArch64, &name, RegisterClass::Simd, num, width, None)
        }
        Reg::V(_) => reg_named(InstructionSet::AArch64, &name, RegisterClass::Simd, num, 128, None),
        Reg::Z(_) => reg_named(InstructionSet::AArch64, &name, RegisterClass::Simd, num, 0, None),
        Reg::P(_) | Reg::PN(_) => reg_named(InstructionSet::AArch64, &name, RegisterClass::Predicate, num, 0, None),
        Reg::ZA(_) => reg_named(InstructionSet::AArch64, &name, RegisterClass::Simd, num, 0, None),
        Reg::ZT0 => reg_named(InstructionSet::AArch64, &name, RegisterClass::Other(2), 0, 0, None),
    }
}

fn reg_width_by_name(iset: InstructionSet, name: &str, num: u16, is64: bool) -> Register {
    let width = if is64 { 64 } else { 32 };
    reg_named(iset, name, RegisterClass::GeneralPurpose, num, width, (!is64).then_some((0, num)))
}

fn reg_named(
    iset: InstructionSet,
    name: &str,
    class: RegisterClass,
    index: u16,
    width: u16,
    alias: Option<(u16, u16)>,
) -> Register {
    let _ = iset;
    match alias {
        Some((off, canonical)) => Register::new(iset, class, index, width)
            .partial(off, width, canonical)
            .named(name),
        None => Register::new(iset, class, index, width).named(name),
    }
}

fn arrangement_info(arr: Arrangement) -> SimdInfo {
    SimdInfo {
        width: arr.bits().unwrap_or(0),
        element_bits: arr.element_width().bits() as u8,
        lanes: arr.lanes(),
        arrangement: Some(arr.to_string().bytes().fold(0u16, |acc, b| acc.wrapping_mul(31).wrapping_add(b as u16))),
    }
}

fn modifier_extend(m: Modifier) -> Option<IndexExtend> {
    let amount = m.amount.unwrap_or(0) as u8;
    Some(match m.kind {
        ModifierKind::Asr => IndexExtend::Asr(amount),
        ModifierKind::Lsl | ModifierKind::Msl => IndexExtend::Lsl(amount),
        ModifierKind::Lsr => IndexExtend::Lsr(amount),
        ModifierKind::Ror => IndexExtend::Ror(amount),
        ModifierKind::Sxtb => IndexExtend::SignExtend(8),
        ModifierKind::Sxth => IndexExtend::SignExtend(16),
        ModifierKind::Sxtw => IndexExtend::SignExtend(32),
        ModifierKind::Sxtx => IndexExtend::SignExtend(64),
        ModifierKind::Uxtb => IndexExtend::ZeroExtend(8),
        ModifierKind::Uxth => IndexExtend::ZeroExtend(16),
        ModifierKind::Uxtw => IndexExtend::ZeroExtend(32),
        ModifierKind::Uxtx => IndexExtend::ZeroExtend(64),
        ModifierKind::Mul | ModifierKind::Reserved => return None,
    })
}

fn cond_map(cond: ex::Cond) -> ArmCondition {
    use ex::Cond::*;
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
        Nv => ArmCondition::Nv,
    }
}

fn classify_operation(mnemonic: &str) -> DataOperation {
    match mnemonic {
        "mov" | "movz" | "movn" | "movk" | "mvn" | "csel" | "csinc" | "csinv" | "csneg" => {
            DataOperation::Move
        }
        "adr" | "adrp" => DataOperation::AddressOf,
        "add" | "adds" | "adc" | "adcs" => DataOperation::Add,
        "sub" | "subs" | "sbc" | "sbcs" => DataOperation::Subtract,
        "mul" | "madd" | "msub" | "smull" | "umull" | "smulh" | "umulh" => {
            DataOperation::Multiply
        }
        "and" | "ands" | "orr" | "eor" | "bic" | "bics" | "orn" | "eon" | "tst" => {
            DataOperation::Bitwise
        }
        "lsl" | "lslv" | "lsr" | "lsrv" | "asr" | "asrv" | "ror" | "rorv" => {
            DataOperation::Shift
        }
        _ => DataOperation::Unknown,
    }
}

fn operand_access(ix: usize, op: &ExOperand, mnemonic: &str, _ops: &Operands) -> OperandAccess {
    let is_load = mnemonic.starts_with("ldr")
        || mnemonic.starts_with("ldp")
        || mnemonic.starts_with("ldur")
        || mnemonic.starts_with("ldar")
        || mnemonic.starts_with("ldx")
        || mnemonic.starts_with("ld1")
        || mnemonic == "ldr";
    let is_store = mnemonic.starts_with("str")
        || mnemonic.starts_with("stp")
        || mnemonic.starts_with("stur")
        || mnemonic.starts_with("stlr")
        || mnemonic.starts_with("stx")
        || mnemonic.starts_with("st1");
    let is_read_only = matches!(
        mnemonic,
        "cmp" | "cmn" | "tst" | "ccmp" | "ccmn" | "cbz" | "cbnz" | "tbz" | "tbnz"
            | "b" | "bl" | "br" | "blr" | "ret" | "svc" | "hvc" | "smc" | "brk"
    ) || mnemonic.starts_with("b.")
        || mnemonic.starts_with("csel");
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
