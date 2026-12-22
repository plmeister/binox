//! Capstone -> `inst-model` adapter.
//!
//! This module is the only place in the application that understands
//! Capstone's architecture-specific detail types. Everything downstream
//! (listing, UI, cross-references, analysis) consumes the common model.

use std::sync::Arc;

use capstone::arch::ArchDetail;
use capstone::arch::arm::{ArmInsn, ArmInsnDetail, ArmOperandType, ArmShift};
use capstone::arch::arm64::{Arm64Insn, Arm64InsnDetail, Arm64OperandType, Arm64Shift, Arm64Vas};
use capstone::arch::x86::{X86Insn, X86InsnDetail, X86OperandType};
use capstone::arch::{DetailsArchInsn, arm as cap_arm, arm64 as cap_arm64};
use capstone::{AccessType, Capstone, Insn, RegId};
use inst_model::*;

use super::Arch;

/// Insn group ids shared across Capstone architectures.
const GRP_JUMP: u8 = 1;
const GRP_CALL: u8 = 2;
const GRP_RET: u8 = 3;
const GRP_INT: u8 = 4;
const GRP_IRET: u8 = 5;
const GRP_PRIVILEGE: u8 = 6;

/// Convert one Capstone instruction into the common model.
///
/// `source_len` is the length of the buffer that was handed to Capstone; it is
/// used to keep the [`ByteRef`] pointing inside that source buffer without
/// copying the instruction bytes.
pub(super) fn convert(
    cs: &Capstone,
    arch_kind: Arch,
    base_address: u64,
    source_len: usize,
    insn: &Insn<'_>,
) -> Instruction {
    let iset = instruction_set(arch_kind);
    let address = insn.address();
    let raw = insn.bytes();
    let size = raw.len().min(u8::MAX as usize) as u8;
    let offset = address
        .checked_sub(base_address)
        .filter(|off| {
            usize::try_from(*off)
                .ok()
                .and_then(|off| off.checked_add(raw.len()))
                .is_some_and(|end| end <= source_len)
        })
        .unwrap_or(0);
    let mnemonic = insn.mnemonic().unwrap_or("???");
    let op_str = insn.op_str().unwrap_or("");
    let detail = cs.insn_detail(insn).ok();

    let mut out = Instruction::new(
        Address::Virtual(address),
        size,
        iset,
        mnemonic,
        offset,
    );

    let groups = detail
        .as_ref()
        .map(|detail| detail.groups().iter().map(|g| g.0).collect::<Vec<_>>())
        .unwrap_or_default();

    let mut arch_extensions = Vec::new();
    let mut flags = InstructionFlags::NONE;
    let mut extras = DetailFacts::default();

    if let Some(detail) = &detail {
        match (arch_kind, detail.arch_detail()) {
            (Arch::X86_16 | Arch::X86_32 | Arch::X86_64, ArchDetail::X86Detail(d)) => {
                map_x86_operands(cs, arch_kind, iset, &d, &mut out, &mut extras);
                let ext = x86_extension(&d, raw);
                if ext.lock {
                    flags = flags.union(InstructionFlags::ATOMIC);
                }
                arch_extensions.push(ArchExtension::X86(ext));
            }
            (Arch::Arm | Arch::Thumb, ArchDetail::ArmDetail(d)) => {
                map_arm_operands(cs, arch_kind, iset, &d, op_str, &mut out, &mut extras);
                let ext = arm_extension(&d, &out.operands);
                extras.condition = Some(match ext.condition {
                    Some(ArmCondition::Al | ArmCondition::Nv) | None => Condition::Always,
                    Some(_) => Condition::Conditional,
                });
                if ext.set_flags {
                    flags = flags.union(InstructionFlags::SET_FLAGS);
                }
                arch_extensions.push(ArchExtension::Arm(ext));
            }
            (Arch::Arm64, ArchDetail::Arm64Detail(d)) => {
                map_arm64_operands(cs, arch_kind, iset, &d, op_str, &mut out, &mut extras);
                let ext = arm64_extension(&d);
                extras.condition = Some(match ext.condition {
                    Some(ArmCondition::Al | ArmCondition::Nv) | None => Condition::Always,
                    Some(_) => Condition::Conditional,
                });
                if ext.set_flags {
                    flags = flags.union(InstructionFlags::SET_FLAGS);
                }
                arch_extensions.push(ArchExtension::Arm(ext));
            }
            _ => {}
        }

        // Capstone exposes implicit and derived register read/write sets.
        // Keep only registers not already covered by an explicit operand with
        // the same access so analysis sees the complete effects without
        // duplicating operands.
        for reg_id in detail.regs_read() {
            if !reg_id_is_valid(*reg_id) {
                continue;
            }
            let reg = map_register(cs, arch_kind, iset, *reg_id, None);
            if !out.operands.iter().any(|e| {
                e.access.reads() && matches!(&e.operand, Operand::Register(r) if r == &reg)
            }) {
                out.operands
                    .push(OperandEntry::implicit(Operand::Register(reg), OperandAccess::READ));
            }
        }
        for reg_id in detail.regs_write() {
            if !reg_id_is_valid(*reg_id) {
                continue;
            }
            let reg = map_register(cs, arch_kind, iset, *reg_id, None);
            if !out.operands.iter().any(|e| {
                e.access.writes() && matches!(&e.operand, Operand::Register(r) if r == &reg)
            }) {
                out.operands
                    .push(OperandEntry::implicit(Operand::Register(reg), OperandAccess::WRITE));
            }
        }
    }

    // Classification groups -> common flags.
    if groups.iter().any(|&g| g == GRP_PRIVILEGE) {
        flags = flags.union(InstructionFlags::PRIVILEGED);
    }
    apply_arch_groups(arch_kind, &groups, &mut flags);
    if extras.simd
        || out.operands.iter().any(|e| match &e.operand {
            Operand::Register(r) => matches!(
                r.class,
                RegisterClass::Simd | RegisterClass::VectorMask | RegisterClass::Predicate
            ),
            _ => false,
        })
    {
        flags = flags.union(InstructionFlags::SIMD);
    }
    if out.operands.iter().any(|e| matches!(&e.operand, Operand::Memory(_))) {
        flags = flags.union(InstructionFlags::MEMORY_ACCESS);
    }
    if out.operands.iter().any(|e| {
        e.access.writes()
            && matches!(
                &e.operand,
                Operand::Register(r) if r.class == RegisterClass::StackPointer
            )
    }) {
        flags = flags.union(InstructionFlags::STACK_OPERATION);
    }
    apply_stack_flags(arch_kind, insn.id().0, &out.operands, &mut flags);

    // Control flow.
    let (control_flow, cf_flag) =
        classify_flow(cs, arch_kind, iset, mnemonic, &groups, &extras, &mut out.operands);
    flags = flags.union(cf_flag);
    if out.operands.is_empty() {
        flags = flags.union(InstructionFlags::NO_OPERANDS);
    }

    // Preserve the decoder's rendered operand text. Future native decoders
    // leave the syntax extension absent and the UI formats the common operands
    // directly; Capstone's richer qualifiers stay lossless meanwhile.
    if !op_str.is_empty() {
        arch_extensions.push(ArchExtension::Custom {
            namespace: Arc::from("capstone"),
            tag: Arc::from("syntax"),
            payload: Arc::from(op_str.as_bytes()),
        });
    }

    out.flags = flags;
    out.control_flow = control_flow;
    out.extensions = arch_extensions;
    out
}

#[derive(Default)]
struct DetailFacts {
    simd: bool,
    condition: Option<Condition>,
    /// Set when the architecture detail identifies a return-like branch.
    returns: bool,
}

fn instruction_set(arch: Arch) -> InstructionSet {
    match arch {
        Arch::X86_16 | Arch::X86_32 => InstructionSet::X86,
        Arch::X86_64 => InstructionSet::X86_64,
        Arch::Arm => InstructionSet::Arm,
        Arch::Thumb => InstructionSet::Thumb,
        Arch::Arm64 => InstructionSet::AArch64,
    }
}

fn map_access(access: Option<AccessType>) -> OperandAccess {
    match access {
        Some(AccessType::ReadOnly) => OperandAccess::READ,
        Some(AccessType::WriteOnly) => OperandAccess::WRITE,
        Some(AccessType::ReadWrite) => OperandAccess::READ_WRITE,
        None => OperandAccess::NONE,
    }
}

fn reg_id_is_valid(reg: RegId) -> bool {
    reg.0 != 0
}

fn immediate(value: i64, width: u16) -> Operand {
    Operand::Immediate(Immediate::new(
        value as i128,
        width,
        value < 0,
    ))
}

fn float_operand(value: f64) -> Operand {
    let bytes: Arc<[u8]> = Arc::from(value.to_bits().to_le_bytes());
    Operand::Immediate(Immediate::bytes(bytes))
}

fn custom_operand(tag: &str, payload: impl AsRef<[u8]>) -> Operand {
    Operand::Custom(CustomOperand {
        tag: Arc::from(tag),
        payload: Arc::from(payload.as_ref()),
    })
}

// ---------------------------------------------------------------------------
// x86
// ---------------------------------------------------------------------------

fn map_x86_operands(
    cs: &Capstone,
    arch_kind: Arch,
    iset: InstructionSet,
    detail: &X86InsnDetail<'_>,
    out: &mut Instruction,
    extras: &mut DetailFacts,
) {
    for op in detail.operands() {
        if op.avx_zero_opmask {
            extras.simd = true;
        }
        let access = map_access(op.access);
        let width = (op.size as u16).saturating_mul(8);
        let operand = match op.op_type {
            X86OperandType::Reg(reg) => {
                let r = map_register(cs, arch_kind, iset, reg, None);
                if matches!(
                    r.class,
                    RegisterClass::Simd | RegisterClass::VectorMask | RegisterClass::Predicate
                ) {
                    extras.simd = true;
                }
                Operand::Register(r)
            }
            X86OperandType::Imm(value) => immediate(value, if width == 0 { 64 } else { width }),
            X86OperandType::Mem(mem) => {
                let base = if reg_id_is_valid(mem.base()) {
                    Some(map_register(cs, arch_kind, iset, mem.base(), None))
                } else {
                    None
                };
                let index = if reg_id_is_valid(mem.index()) {
                    Some(map_register(cs, arch_kind, iset, mem.index(), None))
                } else {
                    None
                };
                let segment = if reg_id_is_valid(mem.segment()) {
                    Some(map_register(cs, arch_kind, iset, mem.segment(), None))
                } else {
                    None
                };
                let mode = if base
                    .as_ref()
                    .is_some_and(|r| r.class == RegisterClass::InstructionPointer)
                {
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
                let mut m = Memory::new(mode).displacement(mem.disp());
                if let Some(reg) = base {
                    m = m.base(reg);
                }
                if let Some(reg) = index {
                    m = m.index(reg, mem.scale().clamp(1, 255) as u8);
                }
                if let Some(reg) = segment {
                    m = m.segment(reg);
                }
                Operand::Memory(m)
            }
            X86OperandType::Invalid => continue,
        };
        out.operands.push(OperandEntry::explicit(operand, access));
    }
}

fn x86_extension(detail: &X86InsnDetail<'_>, raw: &[u8]) -> X86Extension {
    let prefix = detail.prefix();
    let prefix_bytes: Vec<u8> = prefix.iter().copied().filter(|&b| b != 0).collect();
    let rex = match detail.rex() {
        0 => None,
        b => Some(b),
    };
    // VEX/EVEX/XOP starts with one of these bytes after legacy prefixes.
    let first_opcode = raw
        .iter()
        .copied()
        .find(|b| !matches!(prefix_bytes.as_slice(), p if p.contains(b)));
    let vex = first_opcode.and_then(|b| match b {
        0xC4 | 0xC5 | 0x62 | 0x8F => {
            let start = raw.iter().position(|&x| x == b).unwrap_or(0);
            Some(Arc::from(&raw[start..raw.len().min(start + 4)]))
        }
        _ => None,
    });
    let lock = prefix[0] == 0xF0;
    let rep = prefix[0] == 0xF3;
    let repne = prefix[0] == 0xF2;
    X86Extension {
        prefixes: prefix_bytes,
        rex,
        vex,
        mask_register: None,
        zeroing: false,
        operand_size: None,
        address_size: match detail.addr_size() {
            2 => Some(16),
            4 => Some(32),
            8 => Some(64),
            _ => None,
        },
        lock,
        rep,
        repne,
    }
}

// ---------------------------------------------------------------------------
// ARM / Thumb
// ---------------------------------------------------------------------------

fn map_arm_operands(
    cs: &Capstone,
    arch_kind: Arch,
    iset: InstructionSet,
    detail: &ArmInsnDetail<'_>,
    op_str: &str,
    out: &mut Instruction,
    extras: &mut DetailFacts,
) {
    if detail.vector_size() > 0 {
        extras.simd = true;
    }
    for op in detail.operands() {
        let access = map_access(op.access);
        let operand = match op.op_type {
            ArmOperandType::Reg(reg) | ArmOperandType::SysReg(reg) => {
                let r = map_register(cs, arch_kind, iset, reg, op.vector_index);
                if matches!(
                    r.class,
                    RegisterClass::Simd | RegisterClass::VectorMask | RegisterClass::Predicate
                ) {
                    extras.simd = true;
                }
                Operand::Register(r)
            }
            ArmOperandType::Imm(value) | ArmOperandType::Cimm(value) | ArmOperandType::Pimm(value) => {
                immediate(value as i64, 32)
            }
            ArmOperandType::Mem(mem) => {
                let base = if reg_id_is_valid(mem.base()) {
                    Some(map_register(cs, arch_kind, iset, mem.base(), None))
                } else {
                    None
                };
                let index = if reg_id_is_valid(mem.index()) {
                    Some(map_register(cs, arch_kind, iset, mem.index(), None))
                } else {
                    None
                };
                let writeback = detail.writeback();
                let mode = if base
                    .as_ref()
                    .is_some_and(|r| r.class == RegisterClass::InstructionPointer)
                {
                    AddressingMode::PcRelative
                } else if writeback {
                    if op_str.contains("]!") {
                        AddressingMode::PreIndexed
                    } else {
                        AddressingMode::PostIndexed
                    }
                } else if base.is_none() && index.is_none() {
                    AddressingMode::Absolute
                } else if index.is_some() {
                    AddressingMode::RegisterOffset
                } else {
                    AddressingMode::BaseDisplacement
                };
                let mut m = Memory::new(mode).displacement(mem.disp() as i64);
                if let Some(reg) = base {
                    m = m.base(reg);
                }
                if let Some(reg) = index {
                    m = m.index(reg, mem.scale().unsigned_abs().clamp(1, 255) as u8);
                }
                m.index_extend = arm_shift_extend(&op.shift);
                if op.subtracted {
                    m.extension = Some(1);
                }
                Operand::Memory(m)
            }
            ArmOperandType::Fp(value) => float_operand(value),
            ArmOperandType::Setend(v) => custom_operand("arm.setend", format!("{v:?}")),
            ArmOperandType::Invalid => continue,
        };
        out.operands.push(OperandEntry::explicit(operand, access));
    }
    extras.simd |= detail.vector_size() > 0;
}

fn arm_condition(cc: cap_arm::ArmCC) -> Option<ArmCondition> {
    use cap_arm::ArmCC::*;
    Some(match cc {
        ARM_CC_INVALID => return None,
        ARM_CC_EQ => ArmCondition::Eq,
        ARM_CC_NE => ArmCondition::Ne,
        ARM_CC_HS => ArmCondition::Cs,
        ARM_CC_LO => ArmCondition::Cc,
        ARM_CC_MI => ArmCondition::Mi,
        ARM_CC_PL => ArmCondition::Pl,
        ARM_CC_VS => ArmCondition::Vs,
        ARM_CC_VC => ArmCondition::Vc,
        ARM_CC_HI => ArmCondition::Hi,
        ARM_CC_LS => ArmCondition::Ls,
        ARM_CC_GE => ArmCondition::Ge,
        ARM_CC_LT => ArmCondition::Lt,
        ARM_CC_GT => ArmCondition::Gt,
        ARM_CC_LE => ArmCondition::Le,
        ARM_CC_AL => ArmCondition::Al,
    })
}

fn arm_shift_extend(shift: &ArmShift) -> Option<IndexExtend> {
    match shift {
        ArmShift::Invalid => None,
        ArmShift::Asr(n) => Some(IndexExtend::Asr(*n as u8)),
        ArmShift::Lsl(n) => Some(IndexExtend::Lsl(*n as u8)),
        ArmShift::Lsr(n) => Some(IndexExtend::Lsr(*n as u8)),
        ArmShift::Ror(n) => Some(IndexExtend::Ror(*n as u8)),
        ArmShift::Rrx(n) => Some(IndexExtend::Ror(*n as u8)),
        ArmShift::AsrReg(_) => Some(IndexExtend::Custom(1)),
        ArmShift::LslReg(_) => Some(IndexExtend::Custom(2)),
        ArmShift::LsrReg(_) => Some(IndexExtend::Custom(3)),
        ArmShift::RorReg(_) => Some(IndexExtend::Custom(4)),
        ArmShift::RrxReg(_) => Some(IndexExtend::Custom(5)),
    }
}

fn arm_simd_info(registers: &[OperandEntry], detail: &ArmInsnDetail<'_>) -> Option<SimdInfo> {
    let width = registers.iter().find_map(|e| match &e.operand {
        Operand::Register(r) if r.class == RegisterClass::Simd => Some(r.width),
        _ => None,
    });
    let vector_data = detail.vector_data() as u32;
    let element_bits = match detail.vector_data() {
        cap_arm::ArmVectorData::ARM_VECTORDATA_INVALID => 0,
        cap_arm::ArmVectorData::ARM_VECTORDATA_I8
        | cap_arm::ArmVectorData::ARM_VECTORDATA_S8
        | cap_arm::ArmVectorData::ARM_VECTORDATA_U8
        | cap_arm::ArmVectorData::ARM_VECTORDATA_P8 => 8,
        cap_arm::ArmVectorData::ARM_VECTORDATA_I16
        | cap_arm::ArmVectorData::ARM_VECTORDATA_S16
        | cap_arm::ArmVectorData::ARM_VECTORDATA_U16
        | cap_arm::ArmVectorData::ARM_VECTORDATA_F16 => 16,
        cap_arm::ArmVectorData::ARM_VECTORDATA_I32
        | cap_arm::ArmVectorData::ARM_VECTORDATA_S32
        | cap_arm::ArmVectorData::ARM_VECTORDATA_U32
        | cap_arm::ArmVectorData::ARM_VECTORDATA_F32 => 32,
        cap_arm::ArmVectorData::ARM_VECTORDATA_I64
        | cap_arm::ArmVectorData::ARM_VECTORDATA_S64
        | cap_arm::ArmVectorData::ARM_VECTORDATA_U64
        | cap_arm::ArmVectorData::ARM_VECTORDATA_F64 => 64,
        _ => 0,
    };
    if width.is_none() && element_bits == 0 {
        return None;
    }
    let lanes = detail.vector_size();
    Some(SimdInfo {
        width: width.unwrap_or(0),
        element_bits,
        lanes: if lanes > 0 { Some(lanes as u8) } else { None },
        arrangement: if vector_data != 0 {
            Some(vector_data as u16)
        } else {
            None
        },
    })
}

fn arm_extension(detail: &ArmInsnDetail<'_>, operands: &[OperandEntry]) -> ArmExtension {
    let condition = arm_condition(detail.cc());
    let shift = detail
        .operands()
        .find_map(|op| arm_shift_extend(&op.shift));
    ArmExtension {
        condition,
        set_flags: detail.update_flags(),
        simd: arm_simd_info(operands, detail),
        encoding_qualifiers: detail.vector_data() as u32 | ((detail.vector_size() as u32) << 16),
        shift,
    }
}

// ---------------------------------------------------------------------------
// AArch64
// ---------------------------------------------------------------------------

fn map_arm64_operands(
    cs: &Capstone,
    arch_kind: Arch,
    iset: InstructionSet,
    detail: &Arm64InsnDetail<'_>,
    op_str: &str,
    out: &mut Instruction,
    extras: &mut DetailFacts,
) {
    for op in detail.operands() {
        let access = map_access(op.access);
        let operand = match op.op_type {
            Arm64OperandType::Reg(reg) => {
                let r = map_register(cs, arch_kind, iset, reg, op.vector_index);
                if matches!(
                    r.class,
                    RegisterClass::Simd | RegisterClass::VectorMask | RegisterClass::Predicate
                ) {
                    extras.simd = true;
                }
                Operand::Register(r)
            }
            Arm64OperandType::Imm(value) | Arm64OperandType::Cimm(value) => {
                immediate(value, 64)
            }
            Arm64OperandType::Mem(mem) => {
                let base = if reg_id_is_valid(mem.base()) {
                    Some(map_register(cs, arch_kind, iset, mem.base(), None))
                } else {
                    None
                };
                let index = if reg_id_is_valid(mem.index()) {
                    Some(map_register(cs, arch_kind, iset, mem.index(), None))
                } else {
                    None
                };
                let writeback = detail.writeback();
                let mode = if base
                    .as_ref()
                    .is_some_and(|r| r.class == RegisterClass::InstructionPointer)
                {
                    AddressingMode::PcRelative
                } else if writeback {
                    // Capstone does not expose pre/post directly; `!` in the
                    // rendered operand marks pre-indexing.
                    if op_str.contains("]!") {
                        AddressingMode::PreIndexed
                    } else {
                        AddressingMode::PostIndexed
                    }
                } else if base.is_none() && index.is_none() {
                    AddressingMode::Absolute
                } else if index.is_some() {
                    AddressingMode::RegisterOffset
                } else {
                    AddressingMode::BaseDisplacement
                };
                let mut m = Memory::new(mode).displacement(mem.disp() as i64);
                if let Some(reg) = base {
                    m = m.base(reg);
                }
                if let Some(reg) = index {
                    m = m.index(reg, 1);
                }
                m.index_extend = arm64_index_extend(op.ext, &op.shift);
                Operand::Memory(m)
            }
            Arm64OperandType::Fp(value) => float_operand(value),
            Arm64OperandType::RegMrs(v) => custom_operand("arm64.sysreg.mrs", format!("{v:?}")),
            Arm64OperandType::RegMsr(v) => custom_operand("arm64.sysreg.msr", format!("{v:?}")),
            Arm64OperandType::Pstate(v) => custom_operand("arm64.pstate", format!("{v:?}")),
            Arm64OperandType::Sys(v) => custom_operand("arm64.sys", format!("{v:?}")),
            Arm64OperandType::Prefetch(v) => custom_operand("arm64.prefetch", format!("{v:?}")),
            Arm64OperandType::Barrier(v) => custom_operand("arm64.barrier", format!("{v:?}")),
            Arm64OperandType::SVCR(v) => custom_operand("arm64.svcr", format!("{v:?}")),
            Arm64OperandType::SMEIndex(v) => custom_operand("arm64.sme_index", format!("{v:?}")),
            Arm64OperandType::Invalid => continue,
        };
        out.operands.push(OperandEntry::explicit(operand, access));
    }
}

fn arm64_index_extend(ext: cap_arm64::Arm64Extender, shift: &Arm64Shift) -> Option<IndexExtend> {
    use cap_arm64::Arm64Extender::*;
    let base = match ext {
        ARM64_EXT_INVALID => None,
        ARM64_EXT_UXTB => Some(IndexExtend::ZeroExtend(8)),
        ARM64_EXT_UXTH => Some(IndexExtend::ZeroExtend(16)),
        ARM64_EXT_UXTW => Some(IndexExtend::ZeroExtend(32)),
        ARM64_EXT_UXTX => Some(IndexExtend::ZeroExtend(64)),
        ARM64_EXT_SXTB => Some(IndexExtend::SignExtend(8)),
        ARM64_EXT_SXTH => Some(IndexExtend::SignExtend(16)),
        ARM64_EXT_SXTW => Some(IndexExtend::SignExtend(32)),
        ARM64_EXT_SXTX => Some(IndexExtend::SignExtend(64)),
    };
    if base.is_some() {
        return base;
    }
    match shift {
        Arm64Shift::Invalid => None,
        Arm64Shift::Lsl(n) => Some(IndexExtend::Lsl(*n as u8)),
        Arm64Shift::Msl(n) => Some(IndexExtend::Lsl(*n as u8)),
        Arm64Shift::Lsr(n) => Some(IndexExtend::Lsr(*n as u8)),
        Arm64Shift::Asr(n) => Some(IndexExtend::Asr(*n as u8)),
        Arm64Shift::Ror(n) => Some(IndexExtend::Ror(*n as u8)),
    }
}

fn arm64_condition(cc: cap_arm64::Arm64CC) -> Option<ArmCondition> {
    use cap_arm64::Arm64CC::*;
    Some(match cc {
        ARM64_CC_INVALID => return None,
        ARM64_CC_EQ => ArmCondition::Eq,
        ARM64_CC_NE => ArmCondition::Ne,
        ARM64_CC_HS => ArmCondition::Cs,
        ARM64_CC_LO => ArmCondition::Cc,
        ARM64_CC_MI => ArmCondition::Mi,
        ARM64_CC_PL => ArmCondition::Pl,
        ARM64_CC_VS => ArmCondition::Vs,
        ARM64_CC_VC => ArmCondition::Vc,
        ARM64_CC_HI => ArmCondition::Hi,
        ARM64_CC_LS => ArmCondition::Ls,
        ARM64_CC_GE => ArmCondition::Ge,
        ARM64_CC_LT => ArmCondition::Lt,
        ARM64_CC_GT => ArmCondition::Gt,
        ARM64_CC_LE => ArmCondition::Le,
        ARM64_CC_AL => ArmCondition::Al,
        ARM64_CC_NV => ArmCondition::Nv,
    })
}

fn arm64_vas_info(vas: Arm64Vas) -> (u16, u8, Option<u8>) {
    use cap_arm64::Arm64Vas::*;
    let (width, element_bits, lanes) = match vas {
        ARM64_VAS_16B => (128, 8, Some(16)),
        ARM64_VAS_8B => (64, 8, Some(8)),
        ARM64_VAS_4B => (32, 8, Some(4)),
        ARM64_VAS_1B => (8, 8, Some(1)),
        ARM64_VAS_8H => (128, 16, Some(8)),
        ARM64_VAS_4H => (64, 16, Some(4)),
        ARM64_VAS_2H => (32, 16, Some(2)),
        ARM64_VAS_1H => (16, 16, Some(1)),
        ARM64_VAS_4S => (128, 32, Some(4)),
        ARM64_VAS_2S => (64, 32, Some(2)),
        ARM64_VAS_1S => (32, 32, Some(1)),
        ARM64_VAS_2D => (128, 64, Some(2)),
        ARM64_VAS_1D => (64, 64, Some(1)),
        ARM64_VAS_1Q => (128, 128, Some(1)),
        ARM64_VAS_INVALID => (0, 0, None),
    };
    (width, element_bits, lanes)
}

fn arm64_extension(detail: &Arm64InsnDetail<'_>) -> ArmExtension {
    let mut simd: Option<SimdInfo> = None;
    let mut shift: Option<IndexExtend> = None;
    for op in detail.operands() {
        if simd.is_none() {
            let (width, element_bits, lanes) = arm64_vas_info(op.vas);
            if width != 0 {
                simd = Some(SimdInfo {
                    width,
                    element_bits,
                    lanes,
                    arrangement: Some(op.vas as u32 as u16),
                });
            }
        }
        if shift.is_none() {
            shift = arm64_index_extend(op.ext, &op.shift);
        }
    }
    ArmExtension {
        condition: arm64_condition(detail.cc()),
        set_flags: detail.update_flags(),
        simd,
        encoding_qualifiers: 0,
        shift,
    }
}

// ---------------------------------------------------------------------------
// Register mapping
// ---------------------------------------------------------------------------

fn map_register(
    cs: &Capstone,
    arch_kind: Arch,
    iset: InstructionSet,
    reg_id: RegId,
    vector_index: Option<u32>,
) -> Register {
    let raw_name = cs
        .reg_name(reg_id)
        .unwrap_or_else(|| format!("reg{}", reg_id.0));
    let name = raw_name.to_ascii_lowercase();
    let mut reg = match arch_kind {
        Arch::X86_16 | Arch::X86_32 | Arch::X86_64 => map_x86_register(iset, &name, reg_id),
        Arch::Arm | Arch::Thumb => map_arm_register(iset, &name, reg_id),
        Arch::Arm64 => map_arm64_register(iset, &name, reg_id),
    };
    if let Some(index) = vector_index {
        reg.extension = Some(index.min(u16::MAX as u32) as u16);
    }
    reg
}

fn parsed_register(
    iset: InstructionSet,
    name: &str,
    class: RegisterClass,
    index: u16,
    width: u16,
    alias: Option<(u16, u16)>,
) -> Register {
    let reg = Register::new(iset, class, index, width).named(name);
    match alias {
        Some((bit_offset, canonical)) => reg.partial(bit_offset, width, canonical),
        None => reg,
    }
}

fn parse_suffix(name: &str, prefix: &str) -> Option<u16> {
    name.strip_prefix(prefix)?.parse::<u16>().ok()
}

fn map_x86_register(iset: InstructionSet, name: &str, reg_id: RegId) -> Register {
    // 64-bit general purpose / pointer / canonical index.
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
        return parsed_register(iset, name, class, index as u16, 64, None);
    }
    let canonical32 = [
        "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
    ];
    if let Some(index) = canonical32.iter().position(|&n| n == name) {
        let class = match name {
            "esp" => RegisterClass::StackPointer,
            "ebp" => RegisterClass::FramePointer,
            _ => RegisterClass::GeneralPurpose,
        };
        return parsed_register(iset, name, class, index as u16, 32, Some((0, index as u16)));
    }
    let canonical16 = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"];
    if let Some(index) = canonical16.iter().position(|&n| n == name) {
        let class = match name {
            "sp" => RegisterClass::StackPointer,
            "bp" => RegisterClass::FramePointer,
            _ => RegisterClass::GeneralPurpose,
        };
        return parsed_register(iset, name, class, index as u16, 16, Some((0, index as u16)));
    }
    let canonical8 = [
        "al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil",
    ];
    if let Some(index) = canonical8.iter().position(|&n| n == name) {
        let class = match name {
            "spl" => RegisterClass::StackPointer,
            "bpl" => RegisterClass::FramePointer,
            _ => RegisterClass::GeneralPurpose,
        };
        return parsed_register(iset, name, class, index as u16, 8, Some((0, index as u16)));
    }
    let high8 = ["ah", "ch", "dh", "bh"];
    if let Some(index) = high8.iter().position(|&n| n == name) {
        return parsed_register(
            iset,
            name,
            RegisterClass::GeneralPurpose,
            index as u16,
            8,
            Some((8, index as u16)),
        );
    }
    // r8d..r15d / r8w..r15w / r8b..r15b
    for (suffix, width) in [("d", 32u16), ("w", 16), ("b", 8)] {
        if let Some(rest) = name.strip_prefix('r').and_then(|s| s.strip_suffix(suffix)) {
            if let Ok(index) = rest.parse::<u16>() {
                if (8..=15).contains(&index) {
                    return parsed_register(
                        iset,
                        name,
                        RegisterClass::GeneralPurpose,
                        index,
                        width,
                        Some((0, index)),
                    );
                }
            }
        }
    }
    match name {
        "rip" | "eip" | "ip" => {
            let width = match name {
                "rip" => 64,
                "eip" => 32,
                _ => 16,
            };
            return parsed_register(
                iset,
                name,
                RegisterClass::InstructionPointer,
                0,
                width,
                Some((0, 0)),
            );
        }
        "rflags" | "eflags" | "flags" => {
            let width = match name {
                "rflags" => 64,
                "eflags" => 32,
                _ => 16,
            };
            return parsed_register(iset, name, RegisterClass::Flags, 0, width, None);
        }
        "es" | "cs" | "ss" | "ds" | "fs" | "gs" => {
            let index = match name {
                "es" => 0,
                "cs" => 1,
                "ss" => 2,
                "ds" => 3,
                "fs" => 4,
                _ => 5,
            };
            return parsed_register(iset, name, RegisterClass::Segment, index, 16, None);
        }
        "riz" | "eiz" => {
            let width = if name == "riz" { 64 } else { 32 };
            return parsed_register(
                iset,
                name,
                RegisterClass::GeneralPurpose,
                16,
                width,
                None,
            );
        }
        _ => {}
    }
    for (prefix, width, class) in [
        ("zmm", 512u16, RegisterClass::Simd),
        ("ymm", 256, RegisterClass::Simd),
        ("xmm", 128, RegisterClass::Simd),
        ("mm", 64, RegisterClass::Simd),
        ("k", 64, RegisterClass::VectorMask),
    ] {
        if let Some(index) = parse_suffix(name, prefix) {
            return parsed_register(iset, name, class, index, width, None);
        }
    }
    if name.starts_with("st") {
        let index = name
            .trim_start_matches("st")
            .trim_matches(|c| c == '(' || c == ')')
            .parse::<u16>()
            .unwrap_or(0);
        return parsed_register(iset, name, RegisterClass::FloatingPoint, index, 80, None);
    }
    if let Some(index) = parse_suffix(name, "dr") {
        return parsed_register(iset, name, RegisterClass::Debug, index, 64, None);
    }
    if let Some(index) = parse_suffix(name, "cr") {
        return parsed_register(iset, name, RegisterClass::Control, index, 64, None);
    }
    parsed_register(
        iset,
        name,
        RegisterClass::Other(0),
        reg_id.0,
        0,
        None,
    )
}

fn map_arm_register(iset: InstructionSet, name: &str, reg_id: RegId) -> Register {
    if let Some(index) = parse_suffix(name, "r") {
        if index <= 12 {
            return parsed_register(
                iset,
                name,
                RegisterClass::GeneralPurpose,
                index,
                32,
                None,
            );
        }
    }
    match name {
        "sp" => return parsed_register(iset, name, RegisterClass::StackPointer, 13, 32, None),
        "lr" => return parsed_register(iset, name, RegisterClass::GeneralPurpose, 14, 32, None),
        "pc" => {
            return parsed_register(iset, name, RegisterClass::InstructionPointer, 15, 32, None);
        }
        "cpsr" | "spsr" | "apsr" => {
            return parsed_register(iset, name, RegisterClass::Flags, 0, 32, None);
        }
        _ => {}
    }
    if let Some(index) = parse_suffix(name, "d") {
        return parsed_register(iset, name, RegisterClass::Simd, index, 64, None);
    }
    if let Some(index) = parse_suffix(name, "q") {
        return parsed_register(iset, name, RegisterClass::Simd, index, 128, None);
    }
    if let Some(index) = parse_suffix(name, "s") {
        return parsed_register(iset, name, RegisterClass::FloatingPoint, index, 32, None);
    }
    parsed_register(iset, name, RegisterClass::Other(0), reg_id.0, 0, None)
}

fn map_arm64_register(iset: InstructionSet, name: &str, reg_id: RegId) -> Register {
    if let Some(index) = parse_suffix(name, "x") {
        if index <= 30 {
            return parsed_register(
                iset,
                name,
                RegisterClass::GeneralPurpose,
                index,
                64,
                None,
            );
        }
    }
    if let Some(index) = parse_suffix(name, "w") {
        if index <= 30 {
            return parsed_register(
                iset,
                name,
                RegisterClass::GeneralPurpose,
                index,
                32,
                Some((0, index)),
            );
        }
    }
    match name {
        "sp" => return parsed_register(iset, name, RegisterClass::StackPointer, 31, 64, None),
        "wsp" => {
            return parsed_register(
                iset,
                name,
                RegisterClass::StackPointer,
                31,
                32,
                Some((0, 31)),
            );
        }
        "xzr" => {
            return parsed_register(iset, name, RegisterClass::GeneralPurpose, 32, 64, None);
        }
        "wzr" => {
            return parsed_register(
                iset,
                name,
                RegisterClass::GeneralPurpose,
                32,
                32,
                Some((0, 32)),
            );
        }
        "lr" => return parsed_register(iset, name, RegisterClass::GeneralPurpose, 30, 64, None),
        "fp" => return parsed_register(iset, name, RegisterClass::FramePointer, 29, 64, None),
        "nzcv" => {
            return parsed_register(iset, name, RegisterClass::Flags, 0, 32, None);
        }
        _ => {}
    }
    for (prefix, width, class) in [
        ("z", 0u16, RegisterClass::Simd),
        ("v", 128, RegisterClass::Simd),
        ("q", 128, RegisterClass::Simd),
        ("d", 64, RegisterClass::Simd),
        ("s", 32, RegisterClass::Simd),
        ("h", 16, RegisterClass::Simd),
        ("b", 8, RegisterClass::Simd),
        ("p", 0, RegisterClass::Predicate),
    ] {
        if let Some(index) = parse_suffix(name, prefix) {
            // Avoid mistaking x/w-like names for the short vector prefixes:
            // these all require digits after the prefix, so the parser above
            // already rejected x0..x30/w0..w30.
            return parsed_register(iset, name, class, index, width, None);
        }
    }
    parsed_register(iset, name, RegisterClass::Other(0), reg_id.0, 0, None)
}

// ---------------------------------------------------------------------------
// Classification
// ---------------------------------------------------------------------------

fn apply_arch_groups(arch_kind: Arch, groups: &[u8], flags: &mut InstructionFlags) {
    let mut add = |f: InstructionFlags| *flags = flags.union(f);
    let has = |id: u32| groups.iter().any(|&g| g as u32 == id);
    match arch_kind {
        Arch::X86_16 | Arch::X86_32 | Arch::X86_64 => {
            // x86 specific groups (from Capstone's x86_insn_group).
            if has(130) || has(147) {
                add(InstructionFlags::CRYPTO); // AES / SHA
            }
            if has(132)
                || has(133)
                || has(134)
                || has(138)
                || has(139)
                || has(140)
                || has(143)
                || has(148)
                || has(149)
                || has(150)
                || has(151)
                || has(152)
                || has(153)
                || has(154)
                || has(155)
                || has(156)
            {
                add(InstructionFlags::SIMD); // AVX*, FMA*, MMX, SSE*, XOP
            }
            if has(169) {
                add(InstructionFlags::FLOATING_POINT);
            }
        }
        Arch::Arm | Arch::Thumb => {
            if has(128) {
                add(InstructionFlags::CRYPTO);
            }
            if has(131) || has(133) || has(144) || has(145) || has(146) || has(157) {
                add(InstructionFlags::SIMD); // NEON/VFP/FP
            }
        }
        Arch::Arm64 => {
            if has(128) || has(132) || has(138) || has(139) || has(140)
                || has(143) || has(144) || has(145) || has(146)
            {
                add(InstructionFlags::CRYPTO);
            }
            if has(129) || has(130) || has(141) || has(142) || has(134) {
                add(InstructionFlags::SIMD); // NEON/SVE/SVE2/FP16
            }
        }
    }
}

/// Attach architecture-independent stack direction flags derived from the
/// decoder's opcode identity. Magnitudes are left to the analysis layer, which
/// reads the operands and register widths without knowing instruction names.
fn apply_stack_flags(
    arch_kind: Arch,
    insn_id: u32,
    operands: &[OperandEntry],
    flags: &mut InstructionFlags,
) {
    let mut add = |flag: InstructionFlags| {
        *flags = flags.union(flag).union(InstructionFlags::STACK_OPERATION);
    };
    let first_is_stack_pointer = operands
        .iter()
        .find(|entry| !entry.implicit)
        .is_some_and(|entry| {
            matches!(
                &entry.operand,
                Operand::Register(r) if r.class == RegisterClass::StackPointer
            )
        });
    match arch_kind {
        Arch::X86_16 | Arch::X86_32 | Arch::X86_64 => {
            use X86Insn::*;
            let id = insn_id;
            if id == X86_INS_PUSH as u32
                || id == X86_INS_PUSHAW as u32
                || id == X86_INS_PUSHAL as u32
                || id == X86_INS_PUSHF as u32
                || id == X86_INS_PUSHFD as u32
                || id == X86_INS_PUSHFQ as u32
            {
                add(InstructionFlags::STACK_PUSH);
            } else if id == X86_INS_POP as u32
                || id == X86_INS_POPAW as u32
                || id == X86_INS_POPAL as u32
                || id == X86_INS_POPF as u32
                || id == X86_INS_POPFD as u32
                || id == X86_INS_POPFQ as u32
            {
                add(InstructionFlags::STACK_POP);
            } else if id == X86_INS_SUB as u32 && first_is_stack_pointer {
                add(InstructionFlags::STACK_POINTER_DECREMENT);
            } else if id == X86_INS_ADD as u32 && first_is_stack_pointer {
                add(InstructionFlags::STACK_POINTER_INCREMENT);
            }
        }
        Arch::Arm | Arch::Thumb => {
            let id = insn_id;
            if id == ArmInsn::ARM_INS_PUSH as u32 {
                add(InstructionFlags::STACK_PUSH);
            } else if id == ArmInsn::ARM_INS_POP as u32 {
                add(InstructionFlags::STACK_POP);
            } else if id == ArmInsn::ARM_INS_SUB as u32
                || id == ArmInsn::ARM_INS_SUBS as u32
            {
                if first_is_stack_pointer {
                    add(InstructionFlags::STACK_POINTER_DECREMENT);
                }
            } else if id == ArmInsn::ARM_INS_ADD as u32 && first_is_stack_pointer {
                add(InstructionFlags::STACK_POINTER_INCREMENT);
            }
        }
        Arch::Arm64 => {
            let id = insn_id;
            if id == Arm64Insn::ARM64_INS_SUB as u32 && first_is_stack_pointer {
                add(InstructionFlags::STACK_POINTER_DECREMENT);
            } else if id == Arm64Insn::ARM64_INS_ADD as u32 && first_is_stack_pointer {
                add(InstructionFlags::STACK_POINTER_INCREMENT);
            }
        }
    }
}

fn classify_flow(
    _cs: &Capstone,
    arch_kind: Arch,
    iset: InstructionSet,
    mnemonic: &str,
    groups: &[u8],
    extras: &DetailFacts,
    operands: &mut [OperandEntry],
) -> (ControlFlow, InstructionFlags) {
    let has = |id: u8| groups.iter().any(|&g| g == id);
    let target = direct_target(iset, operands);
    let first_is_imm = matches!(
        operands.first().map(|e| &e.operand),
        Some(Operand::Immediate(_))
    );

    let is_call = has(GRP_CALL);
    let link_target = operands.first().is_some_and(|entry| {
        matches!(&entry.operand, Operand::Register(r)
            if matches!(arch_kind, Arch::Arm | Arch::Thumb) && r.index == 14
            || matches!(arch_kind, Arch::Arm64) && r.index == 30)
    });
    let is_jump = has(GRP_JUMP);
    let is_ret = has(GRP_RET)
        || has(GRP_IRET)
        || extras.returns
        || (!is_call && is_jump && link_target);
    let is_int = has(GRP_INT);

    if is_call {
        let target = target.unwrap_or(Target::Indirect);
        convert_target_operand(operands, target);
        return (
            ControlFlow::Call { target },
            InstructionFlags::CALL,
        );
    }
    if is_ret {
        return (ControlFlow::Return, InstructionFlags::RETURN);
    }
    if is_int {
        let m = mnemonic.to_ascii_lowercase();
        if m.starts_with("sys") || matches!(m.as_str(), "svc" | "swi" | "ecall" | "scall") {
            return (ControlFlow::Syscall, InstructionFlags::TRAP);
        }
        return (ControlFlow::Trap, InstructionFlags::TRAP);
    }
    if is_jump {
        let conditional = match arch_kind {
            Arch::Arm | Arch::Thumb | Arch::Arm64 => extras
                .condition
                .is_some_and(|c| matches!(c, Condition::Conditional)),
            Arch::X86_16 | Arch::X86_32 | Arch::X86_64 => {
                let m = mnemonic.to_ascii_lowercase();
                m != "jmp" && m != "ljmp"
            }
        };
        let condition = if conditional {
            Condition::Conditional
        } else {
            Condition::Always
        };
        let mut flags = InstructionFlags::BRANCH;
        if conditional {
            flags = flags.union(InstructionFlags::CONDITIONAL);
        }
        let target = match target {
            Some(target @ Target::Direct(_)) => {
                convert_target_operand(operands, target);
                target
            }
            _ => Target::Indirect,
        };
        if !first_is_imm && matches!(target, Target::Indirect) {
            if conditional {
                return (ControlFlow::Branch { target, condition }, flags);
            }
            return (
                ControlFlow::IndirectBranch { target },
                flags,
            );
        }
        return (ControlFlow::Branch { target, condition }, flags);
    }

    (ControlFlow::Sequential, InstructionFlags::NONE)
}

fn direct_target(iset: InstructionSet, operands: &[OperandEntry]) -> Option<Target> {
    for entry in operands {
        match &entry.operand {
            Operand::Immediate(imm) => {
                let value = u64::try_from(imm.value).ok()?;
                return Some(Target::Direct(Address::Virtual(value)));
            }
            Operand::BranchTarget(t @ Target::Direct(_)) => return Some(*t),
            _ => {}
        }
    }
    let _ = iset;
    None
}

fn convert_target_operand(operands: &mut [OperandEntry], target: Target) {
    for entry in operands.iter_mut() {
        if matches!(&entry.operand, Operand::Immediate(_)) {
            entry.operand = Operand::BranchTarget(target);
            return;
        }
    }
}
