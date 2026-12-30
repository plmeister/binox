//! Mapping decoded `exarmo-aarch32` instructions into `inst-model` facts.

use std::sync::Arc;

use exarmo_aarch32 as ex;
use ex::{BranchKind, Instruction as ExInsn, Lane, Operand as ExOperand, Writeback};
use inst_model::*;

use crate::{normalize_arm_text, set_syntax, DisasmOptions};
use super::it_state_from_ex;

use super::mapping::{
    classify_operation, cond_map, is_load_mnemonic, map_branch, map_memory, map_reg,
    modifier_extend, operand_access,
};

pub(super) fn convert(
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

