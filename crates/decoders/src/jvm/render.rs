//! JVM mnemonic naming and operand rendering.

use jcdc_classfile::instruction::{Instruction as JvmInsn, Opcode};

pub(super) fn jvm_mnemonic(op: Opcode) -> String {
    let debug = format!("{op:?}");
    match debug.as_str() {
        "IconstM1" => return "iconst_m1".to_string(),
        "LdcW" => return "ldc_w".to_string(),
        "Ldc2W" => return "ldc2_w".to_string(),
        "GotoW" => return "goto_w".to_string(),
        "Ret" | "Return" => return "return".to_string(),
        "JsrW" => return "jsr_w".to_string(),
        _ => {}
    }
    let mut out = String::with_capacity(debug.len() + 4);
    let chars: Vec<char> = debug.chars().collect();
    for (ix, &ch) in chars.iter().enumerate() {
        if ch.is_ascii_uppercase() {
            if ix > 0 {
                let prev = chars[ix - 1];
                let next_is_lower = chars.get(ix + 1).is_some_and(|c| c.is_ascii_lowercase());
                if prev.is_ascii_lowercase() || prev.is_ascii_digit() || (prev.is_ascii_uppercase() && next_is_lower) {
                    out.push('_');
                }
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    // Special compound JVM spellings.
    let out = out
        .replace("if_icmp", "if_icmp")
        .replace("if_acmp", "if_acmp");
    // Trailing implicit-index digits: aload0 -> aload_0, iconst0 -> iconst_0.
    let last = out.chars().last();
    if last.is_some_and(|c| c.is_ascii_digit()) {
        let last_seg = out.rsplit('_').next().unwrap_or("");
        if last_seg.len() > 1
            && last_seg.chars().all(|c| c.is_ascii_alphanumeric())
            && last_seg[..last_seg.len() - 1]
                .chars()
                .all(|c| c.is_ascii_alphabetic())
        {
            let pos = out.len() - 1;
            let mut s = out;
            s.insert(pos, '_');
            return s;
        }
    }
    out
}

pub(super) fn render_instruction(ins: &JvmInsn, mnemonic: &str) -> String {
    let operand_text = match ins.op {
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
        | Opcode::JsrW => Some(format!("{}", ins.a)),
        Opcode::Tableswitch => Some(format!("{}", ins.a)),
        Opcode::Lookupswitch => Some(format!("{}", ins.a)),
        Opcode::Bipush
        | Opcode::Sipush
        | Opcode::Newarray => Some(format!("{}", ins.a)),
        Opcode::Iload
        | Opcode::Lload
        | Opcode::Fload
        | Opcode::Dload
        | Opcode::Aload
        | Opcode::Istore
        | Opcode::Lstore
        | Opcode::Fstore
        | Opcode::Dstore
        | Opcode::Astore => Some(format!("{}", ins.a)),
        Opcode::Iinc => Some(format!("{}, {}", ins.a, ins.b)),
        Opcode::Ldc
        | Opcode::LdcW
        | Opcode::Ldc2W
        | Opcode::Getstatic
        | Opcode::Putstatic
        | Opcode::Getfield
        | Opcode::Putfield
        | Opcode::Invokevirtual
        | Opcode::Invokespecial
        | Opcode::Invokestatic
        | Opcode::Invokeinterface
        | Opcode::Invokedynamic
        | Opcode::New
        | Opcode::Anewarray
        | Opcode::Checkcast
        | Opcode::Instanceof => Some(format!("#{}", ins.a)),
        Opcode::Multianewarray => Some(format!("#{}, {}", ins.a, ins.b)),
        _ => None,
    };
    match operand_text {
        Some(text) => format!("{mnemonic} {text}"),
        None => mnemonic.to_string(),
    }
}
