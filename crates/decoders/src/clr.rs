//! CLR (CIL / MSIL) decoding via `dotscope`.

use std::sync::Arc;

use dotscope::Parser;
use dotscope::assembly::{
    decode_instruction, FlowType, Immediate as DotImmediate, Instruction as DotInsn,
    InstructionCategory, Operand as DotOperand,
};
use inst_model::*;

use crate::{native_address, normalize_text, set_syntax};

pub fn disassemble(
    bytes: &[u8],
    address: Address,
    max_instructions: usize,
) -> Result<Vec<Instruction>, String> {
    let base = native_address(address);
    let managed = matches!(address, Address::MethodOffset(_));
    let mut parser = Parser::new(bytes);
    let mut out = Vec::new();
    while parser.has_more_data() && out.len() < max_instructions {
        let offset = parser.pos() as u64;
        let rva = base.wrapping_add(offset);
        match decode_instruction(&mut parser, rva) {
            Ok(ins) => {
                let model = convert(ins, offset, base, managed);
                out.push(model);
            }
            Err(_) => {
                // Skip one byte on decode error and emit an illegal marker.
                let pos = parser.pos();
                if pos <= offset as usize {
                    let next = offset as usize + 1;
                    let _ = parser.seek(next.min(bytes.len()));
                }
                let mut model = Instruction::new(
                    map_address(rva, managed),
                    1,
                    InstructionSet::Clr,
                    ".byte",
                    offset,
                );
                model.flags = model.flags.union(InstructionFlags::ILLEGAL);
                model.control_flow = ControlFlow::Trap;
                let byte = bytes.get(offset as usize).copied().unwrap_or(0);
                set_syntax(&mut model, format!(".byte 0x{byte:02X}"));
                out.push(model);
            }
        }
    }
    Ok(out)
}

fn map_address(rva: u64, managed: bool) -> Address {
    if managed {
        Address::MethodOffset(rva as u32)
    } else {
        Address::Virtual(rva)
    }
}

fn convert(ins: DotInsn, offset: u64, base: u64, managed: bool) -> Instruction {
    let size = ins.size.min(u8::MAX as u64) as u8;
    let mnemonic = normalize_text(ins.mnemonic);
    let mut model = Instruction::new(
        map_address(ins.rva, managed),
        size,
        InstructionSet::Clr,
        mnemonic.clone(),
        offset,
    );
    let mut flags = InstructionFlags::NONE;

    // Operand mapping.
    let indirect_switch_targets = ins.branch_targets.clone();
    match &ins.operand {
        DotOperand::None => {}
        DotOperand::Immediate(imm) => {
            let (value, width, signed) = map_immediate(imm);
            model.operands.push(OperandEntry::explicit(
                Operand::Immediate(Immediate::new(value, width, signed)),
                OperandAccess::READ,
            ));
        }
        DotOperand::Target(target) => {
            model.operands.push(OperandEntry::explicit(
                Operand::BranchTarget(Target::Direct(map_address(*target, managed))),
                OperandAccess::READ,
            ));
        }
        DotOperand::Token(token) => {
            let value = token.value();
            model.operands.push(OperandEntry::explicit(
                Operand::MetadataRef(MetadataRef {
                    kind: metadata_kind(value, &mnemonic),
                    token: value,
                    name: None,
                    owner: None,
                }),
                OperandAccess::READ,
            ));
        }
        DotOperand::Local(index) => {
            let access = if mnemonic.starts_with("st") || mnemonic.starts_with("stloc") || mnemonic.contains(".st") {
                OperandAccess::WRITE
            } else {
                OperandAccess::READ
            };
            model.operands.push(OperandEntry::explicit(
                Operand::LocalVariable(LocalVariable {
                    index: *index as i32,
                    width: None,
                    name: None,
                }),
                access,
            ));
        }
        DotOperand::Argument(index) => {
            let access = if mnemonic.starts_with("starg") || mnemonic.starts_with("st.s") {
                OperandAccess::WRITE
            } else {
                OperandAccess::READ
            };
            model.operands.push(OperandEntry::explicit(
                Operand::LocalVariable(LocalVariable {
                    index: -(*index as i32) - 1,
                    width: None,
                    name: Some(Arc::from(format!("A_{index}"))),
                }),
                access,
            ));
        }
        DotOperand::Switch(_targets) => {
            // All resolved switch targets are exposed as branch-target operands.
            for target in &indirect_switch_targets {
                model.operands.push(OperandEntry::explicit(
                    Operand::BranchTarget(Target::Direct(map_address(*target, managed))),
                    OperandAccess::READ,
                ));
            }
        }
    }

    // Stack effects become implicit StackValue operands and a stack operation flag.
    let behavior = ins.stack_behavior;
    if behavior.pops > 0 || behavior.pushes > 0 {
        flags = flags.union(InstructionFlags::STACK_OPERATION);
        for slot in 0..behavior.pops {
            model.operands.push(OperandEntry::implicit(
                Operand::StackValue(StackValue {
                    slot: slot as i16,
                    width: None,
                }),
                OperandAccess::READ,
            ));
        }
        for slot in 0..behavior.pushes {
            model.operands.push(OperandEntry::implicit(
                Operand::StackValue(StackValue {
                    slot: slot as i16,
                    width: None,
                }),
                OperandAccess::WRITE,
            ));
        }
    }

    // Category flags.
    flags = flags.union(match ins.category {
        InstructionCategory::LoadStore => InstructionFlags::MEMORY_ACCESS,
        InstructionCategory::ControlFlow => InstructionFlags::NONE,
        InstructionCategory::Arithmetic
        | InstructionCategory::BitwiseLogical
        | InstructionCategory::Comparison
        | InstructionCategory::Conversion
        | InstructionCategory::ObjectModel
        | InstructionCategory::Prefix
        | InstructionCategory::Misc => InstructionFlags::NONE,
    });
    if mnemonic.contains("conv.r") || mnemonic.starts_with("conv.r") || mnemonic.starts_with("ckfinite") {
        flags = flags.union(InstructionFlags::FLOATING_POINT);
    }
    if mnemonic.starts_with("volatile")
        || mnemonic.starts_with("unaligned")
        || mnemonic.starts_with("atomic")
    {
        flags = flags.union(InstructionFlags::PREFIX);
    }
    if matches!(ins.category, InstructionCategory::ObjectModel) {
        flags = flags.union(InstructionFlags::MEMORY_ACCESS);
    }

    // Control flow classification from upstream flow type.
    let target_from_operand = || -> Target {
        if let DotOperand::Target(t) = &ins.operand {
            Target::Direct(map_address(*t, managed))
        } else {
            Target::Unknown
        }
    };
    let (flow, flow_flag) = match ins.flow_type {
        FlowType::Sequential => (ControlFlow::Sequential, InstructionFlags::NONE),
        FlowType::ConditionalBranch => (
            ControlFlow::Branch {
                target: target_from_operand(),
                condition: Condition::Conditional,
            },
            InstructionFlags::BRANCH.union(InstructionFlags::CONDITIONAL),
        ),
        FlowType::UnconditionalBranch => (
            ControlFlow::Branch {
                target: target_from_operand(),
                condition: Condition::Always,
            },
            InstructionFlags::BRANCH,
        ),
        FlowType::Call => (
            ControlFlow::Call {
                target: if matches!(ins.operand, DotOperand::Target(_)) {
                    target_from_operand()
                } else {
                    Target::Unknown
                },
            },
            InstructionFlags::CALL,
        ),
        FlowType::CallIndirect => (
            ControlFlow::Call {
                target: Target::Indirect,
            },
            InstructionFlags::CALL,
        ),
        FlowType::MethodJump => (
            ControlFlow::Branch {
                target: target_from_operand(),
                condition: Condition::Always,
            },
            InstructionFlags::BRANCH,
        ),
        FlowType::Return => (ControlFlow::Return, InstructionFlags::RETURN),
        FlowType::Switch => {
            let first = ins
                .branch_targets
                .first()
                .map(|t| Target::Direct(map_address(*t, managed)))
                .unwrap_or(Target::Unknown);
            (
                ControlFlow::Branch {
                    target: first,
                    condition: Condition::Conditional,
                },
                InstructionFlags::BRANCH.union(InstructionFlags::CONDITIONAL),
            )
        }
        FlowType::Throw => (ControlFlow::Trap, InstructionFlags::TRAP),
        FlowType::EndFinally => (
            ControlFlow::Return,
            InstructionFlags::RETURN,
        ),
        FlowType::Leave => (
            ControlFlow::Branch {
                target: target_from_operand(),
                condition: Condition::Always,
            },
            InstructionFlags::BRANCH,
        ),
    };
    flags = flags.union(flow_flag);
    model.control_flow = flow;
    model.operation = classify_operation(&mnemonic);
    if model.operands.iter().all(|e| e.implicit) {
        flags = flags.union(InstructionFlags::NO_OPERANDS);
    }
    model.flags = model.flags.union(flags);

    // CLR extension.
    let opcode = if ins.prefix == 0xFE {
        vec![0xFE, ins.opcode]
    } else {
        vec![ins.opcode]
    };
    model.extensions.push(ArchExtension::Clr(ClrExtension {
        opcode,
        two_byte: ins.prefix == 0xFE,
        region: None,
    }));
    model.extensions.push(ArchExtension::Custom {
        namespace: Arc::from("clr"),
        tag: Arc::from("rva"),
        payload: Arc::from(format!("{:#x}", ins.rva - base).as_bytes()),
    });

    let mut text = mnemonic;
    if let Some(rendered) = render_operand(&ins, base) {
        text.push(' ');
        text.push_str(&rendered);
    }
    set_syntax(&mut model, text);
    model
}

fn classify_operation(mnemonic: &str) -> DataOperation {
    let m = mnemonic.strip_prefix("volatile.").unwrap_or(mnemonic);
    let m = m.strip_prefix("unaligned.").unwrap_or(m);
    if m.starts_with("ldloca")
        || m.starts_with("ldarga")
        || m.starts_with("ldsflda")
        || m.starts_with("ldflda")
        || m.starts_with("ldelema")
    {
        return DataOperation::AddressOf;
    }
    if m.starts_with("ld")
        || m.starts_with("st")
        || m.starts_with("mov")
        || m.starts_with("dup")
        || m.starts_with("newobj")
        || m.starts_with("conv")
        || m.starts_with("castclass")
    {
        return DataOperation::Move;
    }
    if m == "add" || m.starts_with("add.") {
        return DataOperation::Add;
    }
    if m == "sub" || m.starts_with("sub.") || m == "neg" {
        return DataOperation::Subtract;
    }
    if m == "mul" || m.starts_with("mul.") {
        return DataOperation::Multiply;
    }
    if m == "and" || m == "or" || m == "xor" || m == "not" {
        return DataOperation::Bitwise;
    }
    if m == "shl" || m == "shr" || m == "shr.un" {
        return DataOperation::Shift;
    }
    DataOperation::Unknown
}

fn render_operand(ins: &DotInsn, base: u64) -> Option<String> {
    let text = match &ins.operand {
        DotOperand::None => None,
        DotOperand::Immediate(imm) => Some(imm.to_string()),
        DotOperand::Target(target) => {
            let rel = target.wrapping_sub(base);
            Some(format!("IL_{rel:04X}"))
        }
        DotOperand::Token(token) => Some(format!("0x{:08X}", token.value())),
        DotOperand::Local(index) => Some(format!("V_{index}")),
        DotOperand::Argument(index) => Some(format!("A_{index}")),
        DotOperand::Switch(targets) => Some(format!("switch({})", targets.len())),
    }?;
    Some(text)
}

fn map_immediate(imm: &DotImmediate) -> (i128, u16, bool) {
    match imm {
        DotImmediate::Int8(v) => (*v as i128, 8, true),
        DotImmediate::UInt8(v) => (*v as i128, 8, false),
        DotImmediate::Int16(v) => (*v as i128, 16, true),
        DotImmediate::UInt16(v) => (*v as i128, 16, false),
        DotImmediate::Int32(v) => (*v as i128, 32, true),
        DotImmediate::UInt32(v) => (*v as i128, 32, false),
        DotImmediate::Int64(v) => (*v as i128, 64, true),
        DotImmediate::UInt64(v) => (*v as i128, 64, false),
        DotImmediate::Float32(v) => (
            v.to_bits() as i128,
            32,
            false,
        ),
        DotImmediate::Float64(v) => (v.to_bits() as i128, 64, false),
    }
}

fn metadata_kind(token: u32, mnemonic: &str) -> MetadataKind {
    match (token >> 24) as u8 {
        0x01 | 0x02 | 0x1B => MetadataKind::Type,
        0x04 => MetadataKind::Field,
        0x06 | 0x2B => MetadataKind::Method,
        0x0A => {
            if mnemonic.starts_with("ldfld")
                || mnemonic.starts_with("stfld")
                || mnemonic.starts_with("ldsfld")
                || mnemonic.starts_with("stsfld")
            {
                MetadataKind::Field
            } else {
                MetadataKind::Method
            }
        }
        0x11 => MetadataKind::LocalSignature,
        0x1F => MetadataKind::Type,
        0x70 => MetadataKind::String,
        0x2A => MetadataKind::CallSite,
        other => MetadataKind::Other(other as u16),
    }
}
