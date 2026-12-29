//! RISC-V decoding via `disc-v`.
//!
//! `disc-v` exposes a rendered operand string rather than structured operand
//! fields, so this module preserves the full rendered text and encoding detail
//! and derives structured registers, memory operands, branch targets and
//! control flow from the encoding word and operand text.

use std::sync::Arc;

use disc_v::{Isa, disassemble as rv_disassemble};
use inst_model::*;

use crate::{native_address, normalize_text, set_syntax};

const INT_NAMES: [&str; 32] = [
    "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3",
    "a4", "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11",
    "t3", "t4", "t5", "t6",
];

const FP_NAMES: [&str; 32] = [
    "ft0", "ft1", "ft2", "ft3", "ft4", "ft5", "ft6", "ft7", "fs0", "fs1", "fa0", "fa1", "fa2",
    "fa3", "fa4", "fa5", "fa6", "fa7", "fs2", "fs3", "fs4", "fs5", "fs6", "fs7", "fs8", "fs9",
    "fs10", "fs11", "ft8", "ft9", "ft10", "ft11",
];

pub fn disassemble(
    rv64: bool,
    bytes: &[u8],
    address: Address,
    max_instructions: usize,
) -> Result<Vec<Instruction>, String> {
    let isa = if rv64 { Isa::Rv64 } else { Isa::Rv32 };
    let iset = if rv64 {
        InstructionSet::RiscV64
    } else {
        InstructionSet::RiscV32
    };
    let xlen: u16 = if rv64 { 64 } else { 32 };
    let base = native_address(address);
    let mut out = Vec::new();
    for ins in rv_disassemble(isa, base, bytes) {
        if out.len() >= max_instructions {
            break;
        }
        let pc = ins.pc();
        let offset = pc.saturating_sub(base).min(bytes.len() as u64) as u64;
        let raw = ins.raw();
        let raw32 = raw as u32;
        let major = (raw32 & 0x7f) as u8;
        let text = normalize_riscv_text(&ins.to_string());
        let mnemonic = text
            .split(' ')
            .next()
            .unwrap_or(ins.mnemonic())
            .to_string();
        let mut model = Instruction::new(
            Address::Virtual(pc),
            ins.length().min(u8::MAX as usize) as u8,
            iset,
            mnemonic.clone(),
            offset,
        );
        let illegal = ins.is_illegal();
        if illegal {
            model.flags = model.flags.union(InstructionFlags::ILLEGAL);
        }

        let (is_branch_mnemonic, is_call_mnemonic, is_return_mnemonic) = control_hint(raw32, major);
        let operand_text = normalize_text(&ins.operands().to_string());
        let parts = split_operands(&operand_text);
        let mut flags = InstructionFlags::NONE;
        let is_direct_control = matches!(major, 0x63 | 0x6f)
            || (major == 0x67 && false)
            || is_branch_mnemonic
            || is_call_mnemonic;
        let is_memory_load = matches!(major, 0x03 | 0x07);
        let is_memory_store = matches!(major, 0x23 | 0x27);
        let is_atomic = major == 0x2f || mnemonic.contains(".aq") || mnemonic.contains(".rl");
        let is_system = major == 0x73;

        for (ix, part) in parts.iter().enumerate() {
            let access = if is_memory_load {
                if ix == 0 { OperandAccess::WRITE } else { OperandAccess::READ }
            } else if is_memory_store {
                OperandAccess::READ
            } else if is_direct_control
                && part.parse::<i64>().is_ok()
                || is_direct_control && parse_int(part).is_some()
            {
                OperandAccess::READ
            } else if is_return_mnemonic || is_branch_mnemonic && ix > 0 {
                OperandAccess::READ
            } else if is_branch_mnemonic || is_call_mnemonic {
                if ix == 0 && register_by_name(part, iset, xlen).is_some() {
                    // Link register destination for jal/jalr.
                    OperandAccess::WRITE
                } else {
                    OperandAccess::READ
                }
            } else if is_memory_load || is_memory_store {
                OperandAccess::READ
            } else if ix == 0 && register_by_name(part, iset, xlen).is_some() {
                OperandAccess::WRITE
            } else {
                OperandAccess::READ
            };

            let operand = if let Some(target) = direct_target(part, is_direct_control) {
                Some(Operand::BranchTarget(Target::Direct(Address::Virtual(target))))
            } else if let Some(reg) = register_by_name(part, iset, xlen) {
                if matches!(reg.class, RegisterClass::Simd | RegisterClass::Predicate) {
                    flags = flags.union(InstructionFlags::SIMD);
                }
                if matches!(reg.class, RegisterClass::FloatingPoint | RegisterClass::Simd) {
                    flags = flags.union(InstructionFlags::FLOATING_POINT);
                }
                Some(Operand::Register(reg))
            } else if let Some(mem) = parse_memory(part, iset, xlen) {
                flags = flags.union(InstructionFlags::MEMORY_ACCESS);
                if is_memory_store {
                    flags = flags.union(InstructionFlags::MEMORY_ACCESS);
                }
                Some(Operand::Memory(mem))
            } else if let Some(value) = parse_int(part) {
                Some(Operand::Immediate(Immediate::new(
                    value as i128,
                    if value >= i32::MIN as i64 && value <= i32::MAX as i64 { 32 } else { 64 },
                    value < 0,
                )))
            } else {
                Some(Operand::Custom(CustomOperand {
                    tag: Arc::from("riscv.operand"),
                    payload: Arc::from(part.as_bytes()),
                }))
            };

            if let Some(operand) = operand {
                let access = if is_memory_load && ix == 0 {
                    OperandAccess::WRITE
                } else if is_memory_store {
                    if matches!(operand, Operand::Memory(_)) {
                        OperandAccess::WRITE
                    } else {
                        OperandAccess::READ
                    }
                } else {
                    access
                };
                model.operands.push(OperandEntry::explicit(operand, access));
            }
        }
        if is_memory_load {
            flags = flags.union(InstructionFlags::MEMORY_ACCESS);
        }

        if mnemonic.starts_with('v') || mnemonic.starts_with("c.v") || parts.iter().any(|p| p.starts_with('v') && p[1..].bytes().all(|b| b.is_ascii_digit())) {
            flags = flags.union(InstructionFlags::SIMD);
        }
        if mnemonic.starts_with('f')
            || mnemonic.starts_with("fcvt")
            || mnemonic.starts_with("fmv")
            || mnemonic.starts_with("fl")
            || mnemonic.starts_with("fs")
            || model.operands.iter().any(|e| matches!(&e.operand, Operand::Register(r) if r.class == RegisterClass::FloatingPoint))
        {
            flags = flags.union(InstructionFlags::FLOATING_POINT);
        }
        if is_atomic {
            flags = flags.union(InstructionFlags::ATOMIC);
        }
        if is_system {
            flags = flags.union(InstructionFlags::SYSTEM);
        }
        if mnemonic.starts_with("aes") || mnemonic.starts_with("sha") || mnemonic.starts_with("sm3") || mnemonic.starts_with("sm4") {
            flags = flags.union(InstructionFlags::CRYPTO);
        }

        // Stack pointer adjustments: `addi sp, sp, imm` / `c.addi16sp`.
        let first_sp = model.operands.iter().find(|e| !e.implicit).is_some_and(|e| {
            matches!(&e.operand, Operand::Register(r) if r.class == RegisterClass::StackPointer)
        });
        if first_sp && matches!(major, 0x13 | 0x17) && (mnemonic == "addi" || mnemonic.starts_with("c.addi")) {
            if let Some(imm) = model.operands.iter().find_map(|e| match &e.operand {
                Operand::Immediate(i) if i.bytes.is_none() => Some(i.value),
                _ => None,
            }) {
                flags = flags.union(InstructionFlags::STACK_OPERATION);
                if imm < 0 {
                    flags = flags.union(InstructionFlags::STACK_POINTER_DECREMENT);
                } else if imm > 0 {
                    flags = flags.union(InstructionFlags::STACK_POINTER_INCREMENT);
                }
            }
        } else if first_sp && mnemonic == "add" {
            if let Some(imm) = model.operands.iter().find_map(|e| match &e.operand {
                Operand::Immediate(i) if i.bytes.is_none() => Some(i.value),
                _ => None,
            }) {
                flags = flags.union(InstructionFlags::STACK_OPERATION);
                if imm < 0 {
                    flags = flags.union(InstructionFlags::STACK_POINTER_DECREMENT);
                } else if imm > 0 {
                    flags = flags.union(InstructionFlags::STACK_POINTER_INCREMENT);
                }
            }
        }

        let (flow, flow_flag) = classify_flow(raw32, major, iset, mnemonic.as_str(), is_branch_mnemonic, is_call_mnemonic, is_return_mnemonic, illegal, &model.operands);
        flags = flags.union(flow_flag);
        model.control_flow = flow;
        if matches!(model.control_flow, ControlFlow::Branch { condition: Condition::Conditional, .. }) {
            flags = flags.union(InstructionFlags::CONDITIONAL);
        }
        if model.operands.iter().all(|e| e.implicit) {
            flags = flags.union(InstructionFlags::NO_OPERANDS);
        }
        model.flags = model.flags.union(flags);
        model.operation = classify_operation(&mnemonic);
        model.extensions.push(ArchExtension::RiscV(RiscVExtension {
            compressed: ins.length() < 4,
            rounding_mode: None,
            vector_lmul: None,
            predicate_mask: None,
            raw_prefix: None,
        }));
        model.extensions.push(ArchExtension::Custom {
            namespace: Arc::from("riscv"),
            tag: Arc::from("encoding"),
            payload: Arc::from(format!("{raw32:08X}").as_bytes()),
        });
        set_syntax(&mut model, text);
        out.push(model);
    }
    Ok(out)
}

fn classify_operation(mnemonic: &str) -> DataOperation {
    let m = mnemonic.strip_prefix("c.").unwrap_or(mnemonic);
    match m {
        "mv" | "li" | "lui" | "sext.b" | "sext.h" | "zext.b" | "zext.h" => {
            DataOperation::Move
        }
        "auipc" => DataOperation::AddressOf,
        "add" | "addi" | "addw" | "addiw" | "add.uw" => DataOperation::Add,
        "sub" | "subw" => DataOperation::Subtract,
        "mul" | "mulh" | "mulhsu" | "mulhu" | "mulw" => DataOperation::Multiply,
        "and" | "andi" | "or" | "ori" | "xor" | "xori" => DataOperation::Bitwise,
        "sll" | "slli" | "srl" | "srli" | "sra" | "srai" | "sllw" | "slliw" | "srlw"
        | "srliw" | "sraw" | "sraiw" | "rol" | "ror" => DataOperation::Shift,
        _ => DataOperation::Unknown,
    }
}

fn normalize_riscv_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    let mut prev_comma = false;
    for ch in text.trim().chars() {
        if ch.is_whitespace() {
            if !out.ends_with(' ') && !out.is_empty() {
                out.push(' ');
            }
            prev_comma = false;
        } else if ch == ',' {
            out.push(',');
            prev_comma = true;
        } else {
            if prev_comma {
                out.push(' ');
                prev_comma = false;
            }
            out.push(ch);
        }
    }
    out
}

fn split_operands(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    for ch in text.chars() {
        match ch {
            '(' | '{' | '[' => {
                depth += 1;
                cur.push(ch);
            }
            ')' | '}' | ']' => {
                depth -= 1;
                cur.push(ch);
            }
            ',' if depth == 0 => {
                let part = cur.trim();
                if !part.is_empty() {
                    out.push(part.to_string());
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let part = cur.trim();
    if !part.is_empty() {
        out.push(part.to_string());
    }
    out
}

fn parse_int(text: &str) -> Option<i64> {
    let text = text.trim().trim_start_matches('#');
    if text.is_empty() {
        return None;
    }
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok().map(|v| v as i64)
    } else if let Some(neg) = text.strip_prefix('-') {
        let rest = neg.strip_prefix("0x").unwrap_or(neg);
        if neg.starts_with("0x") {
            i64::from_str_radix(rest, 16).ok().map(|v| -v)
        } else {
            text.parse::<i64>().ok()
        }
    } else {
        text.parse::<i64>().ok()
    }
}

fn direct_target(part: &str, direct_control: bool) -> Option<u64> {
    if !direct_control {
        return None;
    }
    let trimmed = part.trim();
    if trimmed.starts_with("0x") || trimmed.starts_with("0X") || trimmed.parse::<u64>().is_ok() {
        let v = parse_int(trimmed)?;
        Some(v as u64)
    } else {
        None
    }
}

fn register_by_name(name: &str, iset: InstructionSet, xlen: u16) -> Option<Register> {
    let name = name.trim();
    if let Some(rest) = name.strip_prefix('x') {
        if let Ok(index) = rest.parse::<usize>() {
            if index < 32 {
                return Some(int_reg(index, iset, xlen));
            }
        }
    }
    if let Some(index) = INT_NAMES.iter().position(|&n| n == name) {
        return Some(int_reg(index, iset, xlen));
    }
    if let Some(rest) = name.strip_prefix('f') {
        if let Ok(index) = rest.parse::<usize>() {
            if index < 32 {
                return Some(Register::new(iset, RegisterClass::FloatingPoint, index as u16, 64).named(name));
            }
        }
    }
    if let Some(index) = FP_NAMES.iter().position(|&n| n == name) {
        return Some(
            Register::new(iset, RegisterClass::FloatingPoint, index as u16, 64).named(name),
        );
    }
    if let Some(rest) = name.strip_prefix('v') {
        if let Ok(index) = rest.parse::<usize>() {
            if index < 32 {
                return Some(Register::new(iset, RegisterClass::Simd, index as u16, 0).named(name));
            }
        }
    }
    None
}

fn int_reg(index: usize, iset: InstructionSet, xlen: u16) -> Register {
    let name = INT_NAMES.get(index).copied().unwrap_or("zero");
    let class = if index == 2 {
        RegisterClass::StackPointer
    } else if index == 0 {
        RegisterClass::GeneralPurpose
    } else {
        RegisterClass::GeneralPurpose
    };
    Register::new(iset, class, index as u16, xlen).named(name)
}

fn parse_memory(part: &str, iset: InstructionSet, xlen: u16) -> Option<Memory> {
    let part = part.trim();
    let open = part.rfind('(')?;
    if !part.ends_with(')') {
        return None;
    }
    let base_name = part[open + 1..part.len() - 1].trim();
    let base = register_by_name(base_name, iset, xlen)?;
    let disp_text = part[..open].trim();
    let disp = if disp_text.is_empty() {
        0
    } else {
        parse_int(disp_text)?
    };
    let mode = if base.class == RegisterClass::StackPointer {
        AddressingMode::StackRelative
    } else {
        AddressingMode::BaseDisplacement
    };
    let mut mem = Memory::new(mode).base(base).displacement(disp);
    if disp < 0 {
        mem.displacement = disp;
    }
    Some(mem)
}

fn control_hint(raw: u32, major: u8) -> (bool, bool, bool) {
    // Branch / jump / return hints derived from encoding bits, with pseudo-op
    // aliases for `ret`, `jr`, `call` resolved by their raw fields where
    // possible.
    let rd = (raw >> 7) & 0x1f;
    let rs1 = (raw >> 15) & 0x1f;
    let is_branch = major == 0x63;
    let is_jal = major == 0x6f;
    let is_jalr = major == 0x67;
    let is_ret = is_jalr && rd == 0 && rs1 == 1;
    let is_call = (is_jal || is_jalr) && rd == 1;
    let is_jr = is_jalr && rd == 0 && rs1 != 1;
    (is_branch || is_jr, is_call, is_ret)
}

#[allow(clippy::too_many_arguments)]
fn classify_flow(
    raw: u32,
    major: u8,
    iset: InstructionSet,
    mnemonic: &str,
    is_branch: bool,
    is_call: bool,
    is_return: bool,
    illegal: bool,
    operands: &[OperandEntry],
) -> (ControlFlow, InstructionFlags) {
    let _ = iset;
    if illegal {
        return (ControlFlow::Trap, InstructionFlags::ILLEGAL.union(InstructionFlags::TRAP));
    }
    let direct_target = operands.iter().find_map(|e| match &e.operand {
        Operand::BranchTarget(Target::Direct(addr)) => match addr {
            Address::Virtual(_) | Address::FileOffset(_) => Some(*addr),
            Address::MethodOffset(_) => Some(*addr),
        },
        _ => None,
    });
    let rd = (raw >> 7) & 0x1f;
    let rs1 = (raw >> 15) & 0x1f;
    match major {
        0x63 => (
            ControlFlow::Branch {
                target: direct_target.map_or(Target::Unknown, Target::Direct),
                condition: Condition::Conditional,
            },
            InstructionFlags::BRANCH.union(InstructionFlags::CONDITIONAL),
        ),
        0x6f => {
            if rd == 1 || is_call {
                (
                    ControlFlow::Call {
                        target: direct_target.map_or(Target::Unknown, Target::Direct),
                    },
                    InstructionFlags::CALL,
                )
            } else {
                (
                    ControlFlow::Branch {
                        target: direct_target.map_or(Target::Unknown, Target::Direct),
                        condition: Condition::Always,
                    },
                    InstructionFlags::BRANCH,
                )
            }
        }
        0x67 => {
            if is_return || (rd == 0 && rs1 == 1) {
                (ControlFlow::Return, InstructionFlags::RETURN)
            } else if rd == 1 || is_call {
                (
                    ControlFlow::Call { target: Target::Indirect },
                    InstructionFlags::CALL,
                )
            } else {
                (
                    ControlFlow::IndirectBranch { target: Target::Indirect },
                    InstructionFlags::BRANCH,
                )
            }
        }
        0x73 => match mnemonic {
            "ecall" | "ecall_break" | "scall" | "sbreak" | "sret" | "mret" | "wfi" => {
                if mnemonic == "ecall" || mnemonic == "sbreak" || mnemonic == "scall" {
                    (ControlFlow::Syscall, InstructionFlags::TRAP)
                } else {
                    (ControlFlow::Syscall, InstructionFlags::TRAP)
                }
            }
            "ebreak" | "unimp" | "c.unimp" | "c.ebreak" => {
                (ControlFlow::Trap, InstructionFlags::TRAP)
            }
            _ => (ControlFlow::Sequential, InstructionFlags::NONE),
        },
        _ => {
            if is_return {
                return (ControlFlow::Return, InstructionFlags::RETURN);
            }
            if is_call {
                return (
                    ControlFlow::Call { target: Target::Indirect },
                    InstructionFlags::CALL,
                );
            }
            if is_branch {
                return (
                    ControlFlow::Branch {
                        target: direct_target.map_or(Target::Unknown, Target::Direct),
                        condition: Condition::Conditional,
                    },
                    InstructionFlags::BRANCH.union(InstructionFlags::CONDITIONAL),
                );
            }
            (ControlFlow::Sequential, InstructionFlags::NONE)
        }
    }
}
