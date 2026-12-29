//! x86 / x86-64 decoding via `iced-x86`.

use std::fmt::Write as _;
use std::sync::Arc;

use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Formatter, InstructionInfoFactory, IntelFormatter,
    OpAccess, OpKind, Register as IReg,
};
use inst_model::*;

use crate::{normalize_text, set_syntax};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum X86Mode {
    Bits16,
    Bits32,
    Bits64,
}

pub fn disassemble(
    mode: X86Mode,
    bytes: &[u8],
    address: Address,
    max_instructions: usize,
) -> Result<Vec<Instruction>, String> {
    let bits = match mode {
        X86Mode::Bits16 => 16,
        X86Mode::Bits32 => 32,
        X86Mode::Bits64 => 64,
    };
    let iset = if bits == 64 {
        InstructionSet::X86_64
    } else {
        InstructionSet::X86
    };
    let base = crate::native_address(address);
    let mut decoder = Decoder::with_ip(bits, bytes, base, DecoderOptions::NONE);
    let mut formatter = IntelFormatter::new();
    {
        let opts = formatter.options_mut();
        opts.set_space_after_operand_separator(true);
        opts.set_hex_prefix("0x");
        opts.set_uppercase_hex(true);
        opts.set_small_hex_numbers_in_decimal(true);
        opts.set_branch_leading_zeros(false);
        opts.set_show_branch_size(false);
    }
    let mut info_factory = InstructionInfoFactory::new();
    let mut out = Vec::new();
    while decoder.can_decode() && out.len() < max_instructions {
        let offset = decoder.position();
        let insn = decoder.decode();
        let len = insn.len();
        let mut text = String::new();
        formatter.format(&insn, &mut text);
        let text = normalize_text(&text);
        let mnemonic = text.split(' ').next().unwrap_or("???").to_string();
        let mut model = Instruction::new(
            Address::Virtual(insn.ip()),
            len.min(u8::MAX as usize) as u8,
            iset,
            mnemonic.clone(),
            offset as u64,
        );
        if insn.is_invalid() {
            model.flags = model.flags.union(InstructionFlags::ILLEGAL);
        }

        let info = info_factory.info(&insn);
        let mut flags = InstructionFlags::NONE;
        for i in 0..insn.op_count() {
            let access = map_access(info.op_access(i));
            let operand = match insn.op_kind(i) {
                OpKind::Register => {
                    let reg = map_register(iset, insn.op_register(i));
                    if matches!(
                        reg.class,
                        RegisterClass::Simd | RegisterClass::VectorMask | RegisterClass::Predicate
                    ) {
                        flags = flags.union(InstructionFlags::SIMD);
                    }
                    Some(Operand::Register(reg))
                }
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
                    let target = insn.near_branch_target();
                    Some(Operand::BranchTarget(Target::Direct(Address::Virtual(target))))
                }
                OpKind::FarBranch16 | OpKind::FarBranch32 => {
                    let target = insn.far_branch_selector() as u64;
                    Some(Operand::BranchTarget(Target::Direct(Address::Virtual(target))))
                }
                OpKind::Immediate8
                | OpKind::Immediate8_2nd
                | OpKind::Immediate16
                | OpKind::Immediate32
                | OpKind::Immediate64
                | OpKind::Immediate8to16
                | OpKind::Immediate8to32
                | OpKind::Immediate8to64
                | OpKind::Immediate32to64 => {
                    let width = match insn.op_kind(i) {
                        OpKind::Immediate8 | OpKind::Immediate8_2nd | OpKind::Immediate8to16
                        | OpKind::Immediate8to32 | OpKind::Immediate8to64 => 8,
                        OpKind::Immediate16 => 16,
                        OpKind::Immediate32 | OpKind::Immediate32to64 => 32,
                        _ => 64,
                    };
                    let value = insn.immediate(i) as i64;
                    Some(Operand::Immediate(Immediate::new(
                        value as i128,
                        width,
                        value < 0,
                    )))
                }
                OpKind::Memory
                | OpKind::MemorySegSI
                | OpKind::MemorySegESI
                | OpKind::MemorySegRSI
                | OpKind::MemorySegDI
                | OpKind::MemorySegEDI
                | OpKind::MemorySegRDI
                | OpKind::MemoryESDI
                | OpKind::MemoryESEDI
                | OpKind::MemoryESRDI => Some(map_memory(iset, &insn)),
            };
            if let Some(operand) = operand {
                if let Operand::Memory(_) = operand {
                    flags = flags.union(InstructionFlags::MEMORY_ACCESS);
                }
                model
                    .operands
                    .push(OperandEntry::explicit(operand, access));
            }
        }

        // Implicit registers from iced's instruction info.
        for used in info.used_registers() {
            let reg = map_register(iset, used.register());
            let access = map_access(used.access());
            if !model.operands.iter().any(|entry| {
                entry.implicit
                    && matches!(&entry.operand, Operand::Register(r) if r == &reg)
            }) {
                model
                    .operands
                    .push(OperandEntry::implicit(Operand::Register(reg), access));
            }
        }

        if insn.has_op_mask() && insn.op_mask() != IReg::None {
            flags = flags.union(InstructionFlags::SIMD);
        }
        if insn.is_privileged() {
            flags = flags.union(InstructionFlags::PRIVILEGED);
        }
        if insn.has_lock_prefix() || insn.has_xacquire_prefix() || insn.has_xrelease_prefix() {
            flags = flags.union(InstructionFlags::ATOMIC);
        }
        if mnemonic.starts_with("aes") || mnemonic.starts_with("sha") {
            flags = flags.union(InstructionFlags::CRYPTO);
        }
        if mnemonic.starts_with('f') && mnemonic != "fence" {
            flags = flags.union(InstructionFlags::FLOATING_POINT);
        }

        // Stack direction flags.
        let first_explicit_sp = model
            .operands
            .iter()
            .find(|e| !e.implicit)
            .is_some_and(|e| {
                matches!(&e.operand, Operand::Register(r) if r.class == RegisterClass::StackPointer)
            });
        if mnemonic.starts_with("push") || mnemonic == "enter" {
            flags = flags
                .union(InstructionFlags::STACK_PUSH)
                .union(InstructionFlags::STACK_OPERATION);
        } else if mnemonic.starts_with("pop") {
            flags = flags
                .union(InstructionFlags::STACK_POP)
                .union(InstructionFlags::STACK_OPERATION);
        } else if first_explicit_sp && mnemonic == "sub" {
            flags = flags
                .union(InstructionFlags::STACK_POINTER_DECREMENT)
                .union(InstructionFlags::STACK_OPERATION);
        } else if first_explicit_sp && mnemonic == "add" {
            flags = flags
                .union(InstructionFlags::STACK_POINTER_INCREMENT)
                .union(InstructionFlags::STACK_OPERATION);
        } else if insn.is_stack_instruction() {
            flags = flags.union(InstructionFlags::STACK_OPERATION);
            let inc = insn.stack_pointer_increment();
            if inc < 0 {
                flags = flags.union(InstructionFlags::STACK_PUSH);
            } else if inc > 0 {
                flags = flags.union(InstructionFlags::STACK_POP);
            }
        }

        if insn.rflags_modified() != 0 {
            flags = flags.union(InstructionFlags::SET_FLAGS);
        }
        let (flow, flow_flag) = classify_flow(&insn);
        flags = flags.union(flow_flag);
        if model.operands.iter().all(|e| e.implicit) {
            flags = flags.union(InstructionFlags::NO_OPERANDS);
        }
        if len == 0 {
            flags = flags.union(InstructionFlags::ILLEGAL);
        }
        model.flags = model.flags.union(flags);
        model.control_flow = flow;

        let mut prefixes = Vec::new();
        let push_prefix = |b: u8, v: &mut Vec<u8>| {
            if !v.contains(&b) {
                v.push(b);
            }
        };
        if insn.has_lock_prefix() {
            push_prefix(0xF0, &mut prefixes);
        }
        if insn.has_rep_prefix() {
            push_prefix(0xF3, &mut prefixes);
        }
        if insn.has_repne_prefix() {
            push_prefix(0xF2, &mut prefixes);
        }
        if insn.segment_prefix() != IReg::None {
            push_prefix(prefix_byte(insn.segment_prefix()), &mut prefixes);
        }
        let rex = None; // exposed via encoding bytes below when iced decodes REX
        let raw = insn_bytes(&insn, bytes, offset);
        let (rex_byte, vex) = encoding_extras(raw);
        let mask = if insn.has_op_mask() {
            reg_number(insn.op_mask()).map(|n| n as u8)
        } else {
            None
        };
        model.extensions.push(ArchExtension::X86(X86Extension {
            prefixes,
            rex: rex.or(rex_byte),
            vex,
            mask_register: mask,
            zeroing: insn.zeroing_masking(),
            operand_size: Some((insn.code_size() as u16).max(1)),
            address_size: Some(match insn.code_size() {
                iced_x86::CodeSize::Code16 => 16,
                iced_x86::CodeSize::Code32 => 32,
                iced_x86::CodeSize::Code64 => 64,
                _ => 0,
            }),
            lock: insn.has_lock_prefix(),
            rep: insn.has_rep_prefix(),
            repne: insn.has_repne_prefix(),
        }));
        model.operation = classify_operation(&mnemonic);
        set_syntax(&mut model, text);
        out.push(model);
    }
    Ok(out)
}

fn classify_operation(mnemonic: &str) -> DataOperation {
    match mnemonic {
        "mov" | "movabs" | "movzx" | "movsx" | "movsxd" | "bswap" => DataOperation::Move,
        "lea" => DataOperation::AddressOf,
        "add" | "adc" | "inc" | "xadd" => DataOperation::Add,
        "sub" | "sbb" | "dec" => DataOperation::Subtract,
        "mul" | "imul" => DataOperation::Multiply,
        "and" | "or" | "xor" | "not" | "neg" | "bt" | "bts" | "btr" | "btc" => {
            DataOperation::Bitwise
        }
        "shl" | "sal" | "shr" | "sar" | "rol" | "ror" | "rcl" | "rcr" | "shld" | "shrd" => {
            DataOperation::Shift
        }
        _ => DataOperation::Unknown,
    }
}

fn insn_bytes<'a>(insn: &iced_x86::Instruction, source: &'a [u8], offset: usize) -> &'a [u8] {
    let len = insn.len();
    if offset + len <= source.len() {
        &source[offset..offset + len]
    } else {
        &[]
    }
}

fn encoding_extras(raw: &[u8]) -> (Option<u8>, Option<Arc<[u8]>>) {
    if raw.is_empty() {
        return (None, None);
    }
    // Locate REX / VEX / EVEX / XOP after legacy prefixes.
    for (i, &b) in raw.iter().enumerate() {
        if matches!(b, 0xC4 | 0xC5 | 0x62 | 0x8F) {
            let end = (i + 4).min(raw.len());
            return (None, Some(Arc::from(&raw[i..end])));
        }
        if (0x40..=0x4F).contains(&b) {
            return (Some(b), None);
        }
        if !matches!(b, 0x26 | 0x2E | 0x36 | 0x3E | 0x64 | 0x65 | 0x66 | 0x67 | 0xF0 | 0xF2 | 0xF3)
        {
            break;
        }
    }
    (None, None)
}

fn prefix_byte(reg: IReg) -> u8 {
    match reg {
        IReg::ES => 0x26,
        IReg::CS => 0x2E,
        IReg::SS => 0x36,
        IReg::DS => 0x3E,
        IReg::FS => 0x64,
        IReg::GS => 0x65,
        _ => 0,
    }
}

fn map_access(access: OpAccess) -> OperandAccess {
    match access {
        OpAccess::None => OperandAccess::NONE,
        OpAccess::Read | OpAccess::CondRead => OperandAccess::READ,
        OpAccess::Write | OpAccess::CondWrite => OperandAccess::WRITE,
        OpAccess::ReadWrite | OpAccess::ReadCondWrite => OperandAccess::READ_WRITE,
        OpAccess::NoMemAccess => OperandAccess::ADDRESS_ONLY,
    }
}

fn map_memory(iset: InstructionSet, insn: &iced_x86::Instruction) -> Operand {
    let base = reg_option(iset, insn.memory_base());
    let index = reg_option(iset, insn.memory_index());
    let segment = reg_option(iset, insn.memory_segment());
    let is_pc = insn.is_ip_rel_memory_operand()
        || base
            .as_ref()
            .is_some_and(|r| r.class == RegisterClass::InstructionPointer);
    let displacement = if is_pc {
        insn.ip_rel_memory_address() as i64 - insn.next_ip() as i64
    } else {
        insn.memory_displacement64() as i64
    };
    let mode = if is_pc {
        AddressingMode::PcRelative
    } else if base.is_none() && index.is_none() {
        AddressingMode::Absolute
    } else if base
        .as_ref()
        .is_some_and(|r| r.class == RegisterClass::StackPointer)
    {
        AddressingMode::StackRelative
    } else if index.is_some() {
        AddressingMode::ScaledIndex
    } else {
        AddressingMode::BaseDisplacement
    };
    let mut mem = Memory::new(mode).displacement(displacement);
    if let Some(reg) = base {
        mem = mem.base(reg);
    }
    if let Some(reg) = index {
        mem = mem.index(reg, insn.memory_index_scale().clamp(1, 255) as u8);
    }
    if let Some(reg) = segment {
        mem = mem.segment(reg);
    }
    Operand::Memory(mem)
}

fn reg_option(iset: InstructionSet, reg: IReg) -> Option<Register> {
    (reg != IReg::None).then(|| map_register(iset, reg))
}

fn reg_number(reg: IReg) -> Option<u16> {
    match reg {
        IReg::K0 => Some(0),
        IReg::K1 => Some(1),
        IReg::K2 => Some(2),
        IReg::K3 => Some(3),
        IReg::K4 => Some(4),
        IReg::K5 => Some(5),
        IReg::K6 => Some(6),
        IReg::K7 => Some(7),
        _ => None,
    }
}

fn map_register(iset: InstructionSet, reg: IReg) -> Register {
    if reg == IReg::None {
        return Register::new(iset, RegisterClass::Other(0), 0, 0).named("none");
    }
    let name = format!("{reg:?}").to_ascii_lowercase();
    let width = (reg.size() * 8) as u16;
    let (class, index, alias) = classify_x86_name(&name, reg);
    let mut out = match alias {
        Some((offset, canonical)) => {
            Register::new(iset, class, index, width).partial(offset, width, canonical)
        }
        None => Register::new(iset, class, index, width),
    };
    out = out.named(name);
    out
}

fn classify_x86_name(
    name: &str,
    reg: IReg,
) -> (RegisterClass, u16, Option<(u16, u16)>) {
    let canonical64 = [
        "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11",
        "r12", "r13", "r14", "r15",
    ];
    if let Some(index) = canonical64.iter().position(|&n| n == name) {
        let class = match name {
            "rsp" => RegisterClass::StackPointer,
            "rbp" => RegisterClass::FramePointer,
            _ => RegisterClass::GeneralPurpose,
        };
        return (class, index as u16, None);
    }
    let canonical32 = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"];
    if let Some(index) = canonical32.iter().position(|&n| n == name) {
        let class = match name {
            "esp" => RegisterClass::StackPointer,
            "ebp" => RegisterClass::FramePointer,
            _ => RegisterClass::GeneralPurpose,
        };
        return (class, index as u16, Some((0, index as u16)));
    }
    let canonical16 = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"];
    if let Some(index) = canonical16.iter().position(|&n| n == name) {
        let class = match name {
            "sp" => RegisterClass::StackPointer,
            "bp" => RegisterClass::FramePointer,
            _ => RegisterClass::GeneralPurpose,
        };
        return (class, index as u16, Some((0, index as u16)));
    }
    let canonical8 = ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil"];
    if let Some(index) = canonical8.iter().position(|&n| n == name) {
        let class = match name {
            "spl" => RegisterClass::StackPointer,
            "bpl" => RegisterClass::FramePointer,
            _ => RegisterClass::GeneralPurpose,
        };
        return (class, index as u16, Some((0, index as u16)));
    }
    let high8 = ["ah", "ch", "dh", "bh"];
    if let Some(index) = high8.iter().position(|&n| n == name) {
        return (
            RegisterClass::GeneralPurpose,
            index as u16,
            Some((8, index as u16)),
        );
    }
    for (suffix, _) in [("d", 32u16), ("w", 16), ("b", 8)] {
        if let Some(rest) = name.strip_prefix('r').and_then(|s| s.strip_suffix(suffix)) {
            if let Ok(index) = rest.parse::<u16>() {
                if (8..=15).contains(&index) {
                    return (
                        RegisterClass::GeneralPurpose,
                        index,
                        Some((0, index)),
                    );
                }
            }
        }
    }
    match name {
        "rip" | "eip" | "ip" => return (RegisterClass::InstructionPointer, 0, Some((0, 0))),
        "rflags" | "eflags" | "flags" => return (RegisterClass::Flags, 0, None),
        "es" | "cs" | "ss" | "ds" | "fs" | "gs" => {
            let index = match name {
                "es" => 0,
                "cs" => 1,
                "ss" => 2,
                "ds" => 3,
                "fs" => 4,
                _ => 5,
            };
            return (RegisterClass::Segment, index, None);
        }
        "riz" | "eiz" => return (RegisterClass::GeneralPurpose, 16, None),
        _ => {}
    }
    for (prefix, class) in [
        ("zmm", RegisterClass::Simd),
        ("ymm", RegisterClass::Simd),
        ("xmm", RegisterClass::Simd),
        ("mm", RegisterClass::Simd),
        ("k", RegisterClass::VectorMask),
    ] {
        if let Some(rest) = name.strip_prefix(prefix) {
            if let Ok(index) = rest.parse::<u16>() {
                return (class, index, None);
            }
        }
    }
    for (prefix, class) in [
        ("st", RegisterClass::FloatingPoint),
        ("dr", RegisterClass::Debug),
        ("cr", RegisterClass::Control),
        ("tr", RegisterClass::Debug),
    ] {
        if let Some(rest) = name.strip_prefix(prefix) {
            if let Ok(index) = rest.trim_matches('(').trim_matches(')').parse::<u16>() {
                return (class, index, None);
            }
        }
    }
    (RegisterClass::Other(0), reg as u16, None)
}

fn classify_flow(insn: &iced_x86::Instruction) -> (ControlFlow, InstructionFlags) {
    let flow = insn.flow_control();
    match flow {
        FlowControl::Next => {
            if insn.is_invalid() {
                (ControlFlow::Trap, InstructionFlags::TRAP)
            } else {
                (ControlFlow::Sequential, InstructionFlags::NONE)
            }
        }
        FlowControl::UnconditionalBranch => {
            let target = direct_or_indirect(insn, false);
            let cf = match target {
                Target::Direct(_) | Target::Relative(_) => ControlFlow::Branch {
                    target,
                    condition: Condition::Always,
                },
                _ => ControlFlow::IndirectBranch { target: Target::Indirect },
            };
            (cf, InstructionFlags::BRANCH)
        }
        FlowControl::ConditionalBranch => (
            ControlFlow::Branch {
                target: direct_or_indirect(insn, false),
                condition: Condition::Conditional,
            },
            InstructionFlags::BRANCH.union(InstructionFlags::CONDITIONAL),
        ),
        FlowControl::IndirectBranch => (
            ControlFlow::IndirectBranch {
                target: Target::Indirect,
            },
            InstructionFlags::BRANCH,
        ),
        FlowControl::Call => (
            ControlFlow::Call {
                target: direct_or_indirect(insn, true),
            },
            InstructionFlags::CALL,
        ),
        FlowControl::IndirectCall => (
            ControlFlow::Call {
                target: Target::Indirect,
            },
            InstructionFlags::CALL,
        ),
        FlowControl::Return => (ControlFlow::Return, InstructionFlags::RETURN),
        FlowControl::Interrupt => {
            let name = format!("{:?}", insn.mnemonic()).to_ascii_lowercase();
            if name.starts_with("sys") {
                (ControlFlow::Syscall, InstructionFlags::TRAP)
            } else {
                (ControlFlow::Trap, InstructionFlags::TRAP)
            }
        }
        FlowControl::Exception => (ControlFlow::Trap, InstructionFlags::TRAP),
        FlowControl::XbeginXabortXend => (
            ControlFlow::Branch {
                target: direct_or_indirect(insn, false),
                condition: Condition::Conditional,
            },
            InstructionFlags::BRANCH.union(InstructionFlags::CONDITIONAL),
        ),
    }
}

fn direct_or_indirect(insn: &iced_x86::Instruction, _call: bool) -> Target {
    if insn.op_count() > 0
        && matches!(
            insn.op_kind(0),
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
        )
    {
        Target::Direct(Address::Virtual(insn.near_branch_target()))
    } else {
        Target::Indirect
    }
}

#[allow(dead_code)]
fn _hex_write(out: &mut String, value: u64) {
    let _ = write!(out, "{value:X}");
}
