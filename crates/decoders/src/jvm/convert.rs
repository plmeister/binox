//! Mapping upstream JVM instructions into `inst-model` instructions.

use inst_model::*;
use jcdc_classfile::instruction::{Instruction as JvmInsn, Opcode, SwitchData};
use crate::set_syntax;

use super::classify::{
    classify_flow, classify_operation, implicit_local_index, is_float_op, is_invoke,
    jvm_stack_effect, local_width,
};
use super::map_addr;
use super::render::{jvm_mnemonic, render_instruction};

pub(super) fn convert(
    ins: &JvmInsn,
    code: &[u8],
    pc: usize,
    base: u64,
    managed: bool,
) -> Instruction {
    let mnemonic = jvm_mnemonic(ins.op);
    let size = ins.size.min(u8::MAX as u16) as u8;
    let raw_byte = code.get(pc).copied().unwrap_or(0);
    let wide = raw_byte == 0xC4;
    let mut model = Instruction::new(
        map_addr(base.wrapping_add(ins.pc as u64), managed),
        size,
        InstructionSet::Jvm,
        mnemonic.clone(),
        pc as u64,
    );
    let mut flags = InstructionFlags::NONE;
    if wide {
        flags = flags.union(InstructionFlags::WIDE_ENCODING);
    }
    if ins.op == Opcode::Invalid {
        flags = flags.union(InstructionFlags::ILLEGAL);
        model.flags = model.flags.union(flags);
        model.extensions.push(ArchExtension::Jvm(JvmExtension {
            opcode: raw_byte,
            wide,
            wide_branch: false,
            constant_tag: None,
        }));
        set_syntax(&mut model, format!(".byte 0x{raw_byte:02X}"));
        return model;
    }

    let target_addr = |target_pc: i64| -> Address {
        let t = base.wrapping_add(target_pc as u64);
        map_addr(t, managed)
    };

    // Operands.
    match ins.op {
        Opcode::Bipush | Opcode::Sipush => {
            let width = if ins.op == Opcode::Bipush { 8 } else { 16 };
            model.operands.push(OperandEntry::explicit(
                Operand::Immediate(Immediate::new(ins.a as i128, width, true)),
                OperandAccess::READ,
            ));
        }
        Opcode::Ldc | Opcode::LdcW | Opcode::Ldc2W => {
            model.operands.push(OperandEntry::explicit(
                Operand::MetadataRef(MetadataRef {
                    kind: MetadataKind::Constant,
                    token: ins.a as u32,
                    name: None,
                    owner: None,
                }),
                OperandAccess::READ,
            ));
            if ins.op == Opcode::Ldc2W {
                flags = flags.union(InstructionFlags::WIDE_ENCODING);
            }
        }
        Opcode::Iload
        | Opcode::Lload
        | Opcode::Fload
        | Opcode::Dload
        | Opcode::Aload
        | Opcode::Istore
        | Opcode::Lstore
        | Opcode::Fstore
        | Opcode::Dstore
        | Opcode::Astore => {
            let is_store = matches!(
                ins.op,
                Opcode::Istore
                    | Opcode::Lstore
                    | Opcode::Fstore
                    | Opcode::Dstore
                    | Opcode::Astore
            );
            model.operands.push(OperandEntry::explicit(
                Operand::LocalVariable(LocalVariable {
                    index: ins.a,
                    width: local_width(ins.op),
                    name: None,
                }),
                if is_store {
                    OperandAccess::WRITE
                } else {
                    OperandAccess::READ
                },
            ));
        }
        Opcode::Iload0
        | Opcode::Iload1
        | Opcode::Iload2
        | Opcode::Iload3
        | Opcode::Lload0
        | Opcode::Lload1
        | Opcode::Lload2
        | Opcode::Lload3
        | Opcode::Fload0
        | Opcode::Fload1
        | Opcode::Fload2
        | Opcode::Fload3
        | Opcode::Dload0
        | Opcode::Dload1
        | Opcode::Dload2
        | Opcode::Dload3
        | Opcode::Aload0
        | Opcode::Aload1
        | Opcode::Aload2
        | Opcode::Aload3
        | Opcode::Istore0
        | Opcode::Istore1
        | Opcode::Istore2
        | Opcode::Istore3
        | Opcode::Lstore0
        | Opcode::Lstore1
        | Opcode::Lstore2
        | Opcode::Lstore3
        | Opcode::Fstore0
        | Opcode::Fstore1
        | Opcode::Fstore2
        | Opcode::Fstore3
        | Opcode::Dstore0
        | Opcode::Dstore1
        | Opcode::Dstore2
        | Opcode::Dstore3
        | Opcode::Astore0
        | Opcode::Astore1
        | Opcode::Astore2
        | Opcode::Astore3 => {
            let index = implicit_local_index(ins.op);
            let is_store = matches!(
                ins.op,
                Opcode::Istore0
                    | Opcode::Istore1
                    | Opcode::Istore2
                    | Opcode::Istore3
                    | Opcode::Lstore0
                    | Opcode::Lstore1
                    | Opcode::Lstore2
                    | Opcode::Lstore3
                    | Opcode::Fstore0
                    | Opcode::Fstore1
                    | Opcode::Fstore2
                    | Opcode::Fstore3
                    | Opcode::Dstore0
                    | Opcode::Dstore1
                    | Opcode::Dstore2
                    | Opcode::Dstore3
                    | Opcode::Astore0
                    | Opcode::Astore1
                    | Opcode::Astore2
                    | Opcode::Astore3
            );
            model.operands.push(OperandEntry::implicit(
                Operand::LocalVariable(LocalVariable {
                    index,
                    width: local_width(ins.op),
                    name: None,
                }),
                if is_store {
                    OperandAccess::WRITE
                } else {
                    OperandAccess::READ
                },
            ));
        }
        Opcode::Iinc => {
            model.operands.push(OperandEntry::explicit(
                Operand::LocalVariable(LocalVariable {
                    index: ins.a,
                    width: Some(32),
                    name: None,
                }),
                OperandAccess::READ_WRITE,
            ));
            model.operands.push(OperandEntry::implicit(
                Operand::Immediate(Immediate::new(ins.b as i128, 16, true)),
                OperandAccess::READ,
            ));
        }
        Opcode::Ifeq
        | Opcode::IfNe
        | Opcode::IfLt
        | Opcode::IfGe
        | Opcode::IfGt
        | Opcode::IfLe
        | Opcode::IfIcmpEq
        | Opcode::IfIcmpNe
        | Opcode::IfIcmpLt
        | Opcode::IfIcmpGe
        | Opcode::IfIcmpGt
        | Opcode::IfIcmpLe
        | Opcode::IfAcmpeq
        | Opcode::IfAcmpne
        | Opcode::IfNull
        | Opcode::IfNonnull
        | Opcode::Goto
        | Opcode::Jsr
        | Opcode::GotoW
        | Opcode::JsrW => {
            model.operands.push(OperandEntry::explicit(
                Operand::BranchTarget(Target::Direct(target_addr(ins.a as i64))),
                OperandAccess::READ,
            ));
        }
        Opcode::Tableswitch | Opcode::Lookupswitch => {
            // Default target as explicit branch target; cases are additional.
            model.operands.push(OperandEntry::explicit(
                Operand::BranchTarget(Target::Direct(target_addr(ins.a as i64))),
                OperandAccess::READ,
            ));
            match ins.switch_data.as_deref() {
                Some(SwitchData::Table { default, targets, .. }) => {
                    push_switch_targets(&mut model, default, targets, &target_addr);
                }
                Some(SwitchData::Lookup { default, pairs }) => {
                    for (_, target) in pairs {
                        model.operands.push(OperandEntry::explicit(
                            Operand::BranchTarget(Target::Direct(target_addr(*target as i64))),
                            OperandAccess::READ,
                        ));
                    }
                    if !pairs.iter().any(|(_, t)| t == default) {
                        // Default already pushed above.
                    }
                }
                None => {}
            }
        }
        Opcode::Getstatic
        | Opcode::Putstatic
        | Opcode::Getfield
        | Opcode::Putfield => {
            model.operands.push(OperandEntry::explicit(
                Operand::MetadataRef(MetadataRef {
                    kind: MetadataKind::Field,
                    token: ins.a as u32,
                    name: None,
                    owner: None,
                }),
                OperandAccess::READ,
            ));
            flags = flags.union(InstructionFlags::MEMORY_ACCESS);
        }
        Opcode::Invokevirtual
        | Opcode::Invokespecial
        | Opcode::Invokestatic
        | Opcode::Invokeinterface
        | Opcode::Invokedynamic => {
            model.operands.push(OperandEntry::explicit(
                Operand::MetadataRef(MetadataRef {
                    kind: MetadataKind::Method,
                    token: ins.a as u32,
                    name: None,
                    owner: None,
                }),
                OperandAccess::READ,
            ));
            if matches!(ins.op, Opcode::Invokeinterface | Opcode::Invokedynamic) {
                model.operands.push(OperandEntry::implicit(
                    Operand::Immediate(Immediate::new(ins.b as i128, 8, false)),
                    OperandAccess::READ,
                ));
            }
        }
        Opcode::New | Opcode::Anewarray | Opcode::Checkcast | Opcode::Instanceof => {
            model.operands.push(OperandEntry::explicit(
                Operand::MetadataRef(MetadataRef {
                    kind: MetadataKind::Type,
                    token: ins.a as u32,
                    name: None,
                    owner: None,
                }),
                OperandAccess::READ,
            ));
        }
        Opcode::Newarray => {
            model.operands.push(OperandEntry::explicit(
                Operand::Immediate(Immediate::new(ins.a as i128, 8, false)),
                OperandAccess::READ,
            ));
        }
        Opcode::Multianewarray => {
            model.operands.push(OperandEntry::explicit(
                Operand::MetadataRef(MetadataRef {
                    kind: MetadataKind::Type,
                    token: ins.a as u32,
                    name: None,
                    owner: None,
                }),
                OperandAccess::READ,
            ));
            model.operands.push(OperandEntry::implicit(
                Operand::Immediate(Immediate::new(ins.b as i128, 8, false)),
                OperandAccess::READ,
            ));
        }
        _ => {}
    }

    // Stack effects: implicit StackValue operands plus stack-operation flag.
    let (pops, pushes) = jvm_stack_effect(ins.op);
    if pops > 0 || pushes > 0 {
        flags = flags.union(InstructionFlags::STACK_OPERATION);
        for slot in 0..pops {
            model.operands.push(OperandEntry::implicit(
                Operand::StackValue(StackValue {
                    slot: slot as i16,
                    width: None,
                }),
                OperandAccess::READ,
            ));
        }
        for slot in 0..pushes {
            model.operands.push(OperandEntry::implicit(
                Operand::StackValue(StackValue {
                    slot: slot as i16,
                    width: None,
                }),
                OperandAccess::WRITE,
            ));
        }
    } else if is_invoke(ins.op) {
        flags = flags.union(InstructionFlags::STACK_OPERATION);
    }

    if is_float_op(ins.op) {
        flags = flags.union(InstructionFlags::FLOATING_POINT);
    }
    if matches!(ins.op, Opcode::Monitorenter | Opcode::Monitorexit) {
        flags = flags.union(InstructionFlags::ATOMIC).union(InstructionFlags::MEMORY_ACCESS);
    }
    if matches!(
        ins.op,
        Opcode::Iaload
            | Opcode::Laload
            | Opcode::Faload
            | Opcode::Daload
            | Opcode::Aaload
            | Opcode::Baload
            | Opcode::Caload
            | Opcode::Saload
            | Opcode::Iastore
            | Opcode::Lastore
            | Opcode::Fastore
            | Opcode::Dastore
            | Opcode::Aastore
            | Opcode::Bastore
            | Opcode::Castore
            | Opcode::Sastore
    ) {
        flags = flags.union(InstructionFlags::MEMORY_ACCESS);
    }

    // Control flow.
    let (flow, flow_flag) = classify_flow(ins, &target_addr);
    flags = flags.union(flow_flag);
    model.control_flow = flow;
    if matches!(
        model.control_flow,
        ControlFlow::Branch {
            condition: Condition::Conditional,
            ..
        }
    ) {
        flags = flags.union(InstructionFlags::CONDITIONAL);
    }
    if model.operands.iter().all(|e| e.implicit) {
        flags = flags.union(InstructionFlags::NO_OPERANDS);
    }
    model.flags = model.flags.union(flags);

    model.operation = classify_operation(&mnemonic);
    model.extensions.push(ArchExtension::Jvm(JvmExtension {
        opcode: raw_byte,
        wide,
        wide_branch: matches!(ins.op, Opcode::GotoW | Opcode::JsrW),
        constant_tag: None,
    }));

    let text = render_instruction(ins, &mnemonic);
    set_syntax(&mut model, text);
    model
}

fn push_switch_targets(
    model: &mut Instruction,
    default: &u16,
    targets: &[u16],
    target_addr: &impl Fn(i64) -> Address,
) {
    let _ = default;
    for target in targets {
        model.operands.push(OperandEntry::explicit(
            Operand::BranchTarget(Target::Direct(target_addr(*target as i64))),
            OperandAccess::READ,
        ));
    }
}
