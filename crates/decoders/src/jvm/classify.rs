//! Opcode classification, stack effects and control-flow facts for JVM bytecode.

use inst_model::*;
use jcdc_classfile::instruction::{Instruction as JvmInsn, Opcode};

pub(super) fn classify_operation(mnemonic: &str) -> DataOperation {
    if mnemonic == "iadd" || mnemonic == "ladd" || mnemonic == "fadd" || mnemonic == "dadd" {
        return DataOperation::Add;
    }
    if mnemonic == "isub"
        || mnemonic == "lsub"
        || mnemonic == "fsub"
        || mnemonic == "dsub"
        || mnemonic == "ineg"
        || mnemonic == "lneg"
        || mnemonic == "fneg"
        || mnemonic == "dneg"
    {
        return DataOperation::Subtract;
    }
    if mnemonic == "imul" || mnemonic == "lmul" || mnemonic == "fmul" || mnemonic == "dmul" {
        return DataOperation::Multiply;
    }
    if mnemonic == "iand"
        || mnemonic == "land"
        || mnemonic == "ior"
        || mnemonic == "lor"
        || mnemonic == "ixor"
        || mnemonic == "lxor"
    {
        return DataOperation::Bitwise;
    }
    if matches!(
        mnemonic,
        "ishl" | "lshl" | "ishr" | "lshr" | "iushr" | "lushr"
    ) {
        return DataOperation::Shift;
    }
    let is_load_store = mnemonic.starts_with("ldc")
        || mnemonic.starts_with("iconst")
        || mnemonic.starts_with("lconst")
        || mnemonic.starts_with("fconst")
        || mnemonic.starts_with("dconst")
        || mnemonic.starts_with("aconst")
        || mnemonic.starts_with("iload")
        || mnemonic.starts_with("lload")
        || mnemonic.starts_with("fload")
        || mnemonic.starts_with("dload")
        || mnemonic.starts_with("aload")
        || mnemonic.starts_with("istore")
        || mnemonic.starts_with("lstore")
        || mnemonic.starts_with("fstore")
        || mnemonic.starts_with("dstore")
        || mnemonic.starts_with("astore")
        || mnemonic.starts_with("getstatic")
        || mnemonic.starts_with("putstatic")
        || mnemonic.starts_with("getfield")
        || mnemonic.starts_with("putfield")
        || mnemonic.starts_with("iaload")
        || mnemonic.starts_with("laload")
        || mnemonic.starts_with("faload")
        || mnemonic.starts_with("daload")
        || mnemonic.starts_with("aaload")
        || mnemonic.starts_with("baload")
        || mnemonic.starts_with("caload")
        || mnemonic.starts_with("saload")
        || mnemonic.starts_with("iastore")
        || mnemonic.starts_with("lastore")
        || mnemonic.starts_with("fastore")
        || mnemonic.starts_with("dastore")
        || mnemonic.starts_with("aastore")
        || mnemonic.starts_with("bastore")
        || mnemonic.starts_with("castore")
        || mnemonic.starts_with("sastore")
        || matches!(
            mnemonic,
            "nop" | "pop" | "pop2" | "dup" | "dup_x1" | "dup_x2" | "dup2" | "dup2_x1"
                | "dup2_x2" | "swap" | "new" | "checkcast" | "instanceof" | "arraylength"
        )
        || (mnemonic.len() == 3
            && matches!(
                mnemonic.as_bytes()[0],
                b'i' | b'l' | b'f' | b'd'
            )
            && mnemonic.as_bytes()[1] == b'2');
    if is_load_store {
        return DataOperation::Move;
    }
    DataOperation::Unknown
}

pub(super) fn classify_flow(ins: &JvmInsn, target_addr: &impl Fn(i64) -> Address) -> (ControlFlow, InstructionFlags) {
    let target = || Target::Direct(target_addr(ins.a as i64));
    match ins.op {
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
        | Opcode::IfNonnull => (
            ControlFlow::Branch {
                target: target(),
                condition: Condition::Conditional,
            },
            InstructionFlags::BRANCH.union(InstructionFlags::CONDITIONAL),
        ),
        Opcode::Goto | Opcode::GotoW => (
            ControlFlow::Branch {
                target: target(),
                condition: Condition::Always,
            },
            InstructionFlags::BRANCH,
        ),
        Opcode::Jsr | Opcode::JsrW => (
            ControlFlow::Call { target: target() },
            InstructionFlags::CALL,
        ),
        Opcode::Ret => (ControlFlow::Return, InstructionFlags::RETURN),
        Opcode::Ireturn
        | Opcode::Lreturn
        | Opcode::Freturn
        | Opcode::Dreturn
        | Opcode::Areturn
        | Opcode::Return => (ControlFlow::Return, InstructionFlags::RETURN),
        Opcode::Athrow => (ControlFlow::Trap, InstructionFlags::TRAP),
        Opcode::Tableswitch | Opcode::Lookupswitch => (
            ControlFlow::Branch {
                target: target(),
                condition: Condition::Conditional,
            },
            InstructionFlags::BRANCH.union(InstructionFlags::CONDITIONAL),
        ),
        Opcode::Invokevirtual
        | Opcode::Invokespecial
        | Opcode::Invokestatic
        | Opcode::Invokeinterface
        | Opcode::Invokedynamic => (
            ControlFlow::Call {
                target: Target::Unknown,
            },
            InstructionFlags::CALL,
        ),
        _ => (ControlFlow::Sequential, InstructionFlags::NONE),
    }
}

pub(super) fn is_invoke(op: Opcode) -> bool {
    matches!(
        op,
        Opcode::Invokevirtual
            | Opcode::Invokespecial
            | Opcode::Invokestatic
            | Opcode::Invokeinterface
            | Opcode::Invokedynamic
    )
}

pub(super) fn is_float_op(op: Opcode) -> bool {
    matches!(
        op,
        Opcode::Fconst0
            | Opcode::Fconst1
            | Opcode::Fconst2
            | Opcode::Dconst0
            | Opcode::Dconst1
            | Opcode::Fload
            | Opcode::Dload
            | Opcode::Fload0
            | Opcode::Fload1
            | Opcode::Fload2
            | Opcode::Fload3
            | Opcode::Dload0
            | Opcode::Dload1
            | Opcode::Dload2
            | Opcode::Dload3
            | Opcode::Faload
            | Opcode::Daload
            | Opcode::Fstore
            | Opcode::Dstore
            | Opcode::Fstore0
            | Opcode::Fstore1
            | Opcode::Fstore2
            | Opcode::Fstore3
            | Opcode::Dstore0
            | Opcode::Dstore1
            | Opcode::Dstore2
            | Opcode::Dstore3
            | Opcode::Fastore
            | Opcode::Dastore
            | Opcode::Fadd
            | Opcode::Dadd
            | Opcode::Fsub
            | Opcode::Dsub
            | Opcode::Fmul
            | Opcode::Dmul
            | Opcode::Fdiv
            | Opcode::Ddiv
            | Opcode::Frem
            | Opcode::Drem
            | Opcode::Fneg
            | Opcode::Dneg
            | Opcode::I2f
            | Opcode::I2d
            | Opcode::L2f
            | Opcode::L2d
            | Opcode::F2i
            | Opcode::F2l
            | Opcode::F2d
            | Opcode::D2i
            | Opcode::D2l
            | Opcode::D2f
            | Opcode::Fcmpl
            | Opcode::Fcmpg
            | Opcode::Dcmpl
            | Opcode::Dcmpg
            | Opcode::Freturn
            | Opcode::Dreturn
    )
}

pub(super) fn local_width(op: Opcode) -> Option<u16> {
    match op {
        Opcode::Lload | Opcode::Dload | Opcode::Lstore | Opcode::Dstore => Some(64),
        Opcode::Iload | Opcode::Fload | Opcode::Istore | Opcode::Fstore | Opcode::Ret => {
            Some(32)
        }
        Opcode::Aload | Opcode::Astore => Some(64),
        Opcode::Lload0
        | Opcode::Lload1
        | Opcode::Lload2
        | Opcode::Lload3
        | Opcode::Dload0
        | Opcode::Dload1
        | Opcode::Dload2
        | Opcode::Dload3
        | Opcode::Lstore0
        | Opcode::Lstore1
        | Opcode::Lstore2
        | Opcode::Lstore3
        | Opcode::Dstore0
        | Opcode::Dstore1
        | Opcode::Dstore2
        | Opcode::Dstore3 => Some(64),
        Opcode::Iload0
        | Opcode::Iload1
        | Opcode::Iload2
        | Opcode::Iload3
        | Opcode::Fload0
        | Opcode::Fload1
        | Opcode::Fload2
        | Opcode::Fload3
        | Opcode::Istore0
        | Opcode::Istore1
        | Opcode::Istore2
        | Opcode::Istore3
        | Opcode::Fstore0
        | Opcode::Fstore1
        | Opcode::Fstore2
        | Opcode::Fstore3 => Some(32),
        Opcode::Aload0
        | Opcode::Aload1
        | Opcode::Aload2
        | Opcode::Aload3
        | Opcode::Astore0
        | Opcode::Astore1
        | Opcode::Astore2
        | Opcode::Astore3 => Some(64),
        _ => None,
    }
}

pub(super) fn implicit_local_index(op: Opcode) -> i32 {
    use Opcode::*;
    match op {
        Iload0 | Lload0 | Fload0 | Dload0 | Aload0 | Istore0 | Lstore0 | Fstore0 | Dstore0
        | Astore0 => 0,
        Iload1 | Lload1 | Fload1 | Dload1 | Aload1 | Istore1 | Lstore1 | Fstore1 | Dstore1
        | Astore1 => 1,
        Iload2 | Lload2 | Fload2 | Dload2 | Aload2 | Istore2 | Lstore2 | Fstore2 | Dstore2
        | Astore2 => 2,
        Iload3 | Lload3 | Fload3 | Dload3 | Aload3 | Istore3 | Lstore3 | Fstore3 | Dstore3
        | Astore3 => 3,
        _ => 0,
    }
}

pub(super) fn jvm_stack_effect(op: Opcode) -> (u8, u8) {
    use Opcode::*;
    match op {
        Nop | Iinc | Goto | GotoW | Jsr | JsrW | Ret | Return => (0, 0),
        Ifeq | IfNe | IfLt | IfGe | IfGt | IfLe | IfNull | IfNonnull => (1, 0),
        IfIcmpEq | IfIcmpNe | IfIcmpLt | IfIcmpGe | IfIcmpGt | IfIcmpLe | IfAcmpeq
        | IfAcmpne => (2, 0),
        AconstNull | IconstM1 | Iconst0 | Iconst1 | Iconst2 | Iconst3 | Iconst4 | Iconst5
        | Fconst0 | Fconst1 | Fconst2 | Bipush | Sipush | Ldc | LdcW => (0, 1),
        Lconst0 | Lconst1 | Dconst0 | Dconst1 | Ldc2W => (0, 2),
        Iload | Fload | Aload | Iload0 | Iload1 | Iload2 | Iload3 | Fload0 | Fload1
        | Fload2 | Fload3 | Aload0 | Aload1 | Aload2 | Aload3 => (0, 1),
        Lload | Dload | Lload0 | Lload1 | Lload2 | Lload3 | Dload0 | Dload1 | Dload2
        | Dload3 => (0, 2),
        Istore | Fstore | Astore | Istore0 | Istore1 | Istore2 | Istore3 | Fstore0 | Fstore1
        | Fstore2 | Fstore3 | Astore0 | Astore1 | Astore2 | Astore3 => (1, 0),
        Lstore | Dstore | Lstore0 | Lstore1 | Lstore2 | Lstore3 | Dstore0 | Dstore1 | Dstore2
        | Dstore3 => (2, 0),
        Iaload | Faload | Aaload | Baload | Caload | Saload => (2, 1),
        Laload | Daload => (2, 2),
        Iastore | Fastore | Aastore | Bastore | Castore | Sastore => (3, 0),
        Lastore | Dastore => (4, 0),
        Pop => (1, 0),
        Pop2 => (2, 0),
        Dup => (1, 2),
        DupX1 => (2, 3),
        DupX2 => (3, 4),
        Dup2 => (2, 4),
        Dup2X1 => (3, 5),
        Dup2X2 => (4, 6),
        Swap => (2, 2),
        Iadd | Isub | Imul | Idiv | Irem | Ishl | Ishr | Iushr | Iand | Ior | Ixor | Fadd
        | Fsub | Fmul | Fdiv | Frem => (2, 1),
        Ladd | Lsub | Lmul | Ldiv | Lrem | Lshl | Lshr | Lushr | Land | Lor | Lxor | Dadd
        | Dsub | Dmul | Ddiv | Drem => (4, 2),
        Ineg | Fneg | I2f | I2d | L2f | L2d | F2i | F2l | F2d | D2i | D2l | D2f | I2b | I2c
        | I2s | Checkcast | Instanceof | Arraylength | Newarray | Anewarray | New => {
            if matches!(op, Checkcast | Instanceof | Arraylength | Newarray | Anewarray | New) {
                if matches!(op, Checkcast | Instanceof | Arraylength) {
                    (1, 1)
                } else {
                    if matches!(op, Newarray | Anewarray) {
                        (1, 1)
                    } else {
                        (0, 1)
                    }
                }
            } else {
                (1, 1)
            }
        }
        Lcmp | Dcmpl | Dcmpg => (4, 1),
        Fcmpl | Fcmpg => (2, 1),
        Tableswitch | Lookupswitch => (1, 0),
        Ireturn | Freturn | Areturn => (1, 0),
        Lreturn | Dreturn => (2, 0),
        Getstatic => (0, 1),
        Putstatic => (1, 0),
        Getfield => (1, 1),
        Putfield => (2, 0),
        Monitorenter | Monitorexit => (1, 0),
        Athrow => (1, 0),
        Invokevirtual | Invokespecial | Invokestatic | Invokeinterface | Invokedynamic
        | Multianewarray => (0, 0),
        _ => (0, 0),
    }
}
