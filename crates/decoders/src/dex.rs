//! Android DEX / Dalvik bytecode decoder.
//!
//! Decodes DEX instruction streams (`code_item.insns`) into the common
//! instruction model. Addressing follows the managed-bytecode convention:
//! method-relative byte offsets, with branch displacements measured in 16-bit
//! code units. Metadata operands use the DEX index-space token prefixes from
//! [`DexIndexKind`].

use inst_model::*;

use crate::{native_address, set_syntax};

const MAX_SWITCH_CASES: u32 = 65_536;

/// Decode a Dalvik instruction stream starting at `address`.
pub fn disassemble(
    bytes: &[u8],
    address: Address,
    max_instructions: usize,
) -> Result<Vec<Instruction>, String> {
    let base = native_address(address);
    let managed = matches!(address, Address::MethodOffset(_));
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() && out.len() < max_instructions {
        match decode_at(bytes, pos, base, managed) {
            Ok(instruction) => {
                let size = usize::from(instruction.size).max(1);
                out.push(instruction);
                pos = pos.saturating_add(size);
            }
            Err(_) => {
                out.push(illegal(bytes, pos, base, managed));
                pos = pos.saturating_add(2.min(bytes.len() - pos).max(1));
            }
        }
    }
    Ok(out)
}

fn map_addr(value: u64, managed: bool) -> Address {
    if managed {
        Address::MethodOffset(value as u32)
    } else {
        Address::Virtual(value)
    }
}

fn address_value(address: Address) -> u64 {
    match address {
        Address::Virtual(value) | Address::FileOffset(value) => value,
        Address::MethodOffset(value) => value as u64,
    }
}

fn illegal(bytes: &[u8], pos: usize, base: u64, managed: bool) -> Instruction {
    let lo = bytes.get(pos).copied().unwrap_or(0);
    let hi = bytes.get(pos + 1).copied().unwrap_or(0);
    let mut instruction = Instruction::new(
        map_addr(base.wrapping_add(pos as u64), managed),
        2,
        InstructionSet::Dex,
        ".byte",
        pos as u64,
    );
    instruction.flags = InstructionFlags::ILLEGAL;
    instruction.control_flow = ControlFlow::Trap;
    instruction.extensions.push(ArchExtension::Dex(DexExtension {
        opcode: lo,
        code_units: 1,
        index_kind: None,
    }));
    set_syntax(
        &mut instruction,
        format!(".byte 0x{lo:02X}, 0x{hi:02X}"),
    );
    instruction
}

fn read_unit(bytes: &[u8], unit: usize) -> Result<u16, String> {
    let at = unit.checked_mul(2).ok_or("dex unit overflow")?;
    let raw = bytes
        .get(at..at + 2)
        .ok_or_else(|| "truncated dex instruction".to_string())?;
    Ok(u16::from_le_bytes([raw[0], raw[1]]))
}

fn read_u32_units(bytes: &[u8], first: usize) -> Result<u32, String> {
    let lo = read_unit(bytes, first)? as u32;
    let hi = read_unit(bytes, first + 1)? as u32;
    Ok(lo | (hi << 16))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fmt {
    F10x,
    F12x,
    F11n,
    F11x,
    F10t,
    F20t,
    F22x,
    F21t,
    F21s,
    F21h,
    F21c,
    F23x,
    F22b,
    F22t,
    F22s,
    F22c,
    F30t,
    F32x,
    F31i,
    F31t,
    F31c,
    F35c,
    F3rc,
    F45cc,
    F4rcc,
    F51l,
}

impl Fmt {
    const fn units(self) -> usize {
        match self {
            Self::F10x | Self::F12x | Self::F11n | Self::F11x | Self::F10t => 1,
            Self::F20t | Self::F22x | Self::F21t | Self::F21s | Self::F21h | Self::F21c
            | Self::F23x | Self::F22b | Self::F22t | Self::F22s | Self::F22c => 2,
            Self::F30t | Self::F32x | Self::F31i | Self::F31t | Self::F31c | Self::F35c
            | Self::F3rc => 3,
            Self::F45cc | Self::F4rcc => 4,
            Self::F51l => 5,
        }
    }
}

const NAMES: [&str; 256] = [
    "nop", "move", "move/from16", "move/16", "move-wide", "move-wide/from16", "move-wide/16", "move-object",
    "move-object/from16", "move-object/16", "move-result", "move-result-wide", "move-result-object", "move-exception", "return-void", "return",
    "return-wide", "return-object", "const/4", "const/16", "const", "const/high16", "const-wide/16", "const-wide/32",
    "const-wide", "const-wide/high16", "const-string", "const-string/jumbo", "const-class", "monitor-enter", "monitor-exit", "check-cast",
    "instance-of", "array-length", "new-instance", "new-array", "filled-new-array", "filled-new-array/range", "fill-array-data", "throw",
    "goto", "goto/16", "goto/32", "packed-switch", "sparse-switch", "cmpl-float", "cmpg-float", "cmpl-double",
    "cmpg-double", "cmp-long", "if-eq", "if-ne", "if-lt", "if-ge", "if-gt", "if-le",
    "if-eqz", "if-nez", "if-ltz", "if-gez", "if-gtz", "if-lez", "", "",
    "", "", "", "", "aget", "aget-wide", "aget-object", "aget-boolean",
    "aget-byte", "aget-char", "aget-short", "aput", "aput-wide", "aput-object", "aput-boolean", "aput-byte",
    "aput-char", "aput-short", "iget", "iget-wide", "iget-object", "iget-boolean", "iget-byte", "iget-char",
    "iget-short", "iput", "iput-wide", "iput-object", "iput-boolean", "iput-byte", "iput-char", "iput-short",
    "sget", "sget-wide", "sget-object", "sget-boolean", "sget-byte", "sget-char", "sget-short", "sput",
    "sput-wide", "sput-object", "sput-boolean", "sput-byte", "sput-char", "sput-short", "invoke-virtual", "invoke-super",
    "invoke-direct", "invoke-static", "invoke-interface", "", "invoke-virtual/range", "invoke-super/range", "invoke-direct/range", "invoke-static/range",
    "invoke-interface/range", "", "", "neg-int", "not-int", "neg-long", "not-long", "neg-float",
    "neg-double", "int-to-long", "int-to-float", "int-to-double", "long-to-int", "long-to-float", "long-to-double", "float-to-int",
    "float-to-long", "float-to-double", "double-to-int", "double-to-long", "double-to-float", "int-to-byte", "int-to-char", "int-to-short",
    "add-int", "sub-int", "mul-int", "div-int", "rem-int", "and-int", "or-int", "xor-int",
    "shl-int", "shr-int", "ushr-int", "add-long", "sub-long", "mul-long", "div-long", "rem-long",
    "and-long", "or-long", "xor-long", "shl-long", "shr-long", "ushr-long", "add-float", "sub-float",
    "mul-float", "div-float", "rem-float", "add-double", "sub-double", "mul-double", "div-double", "rem-double",
    "add-int/2addr", "sub-int/2addr", "mul-int/2addr", "div-int/2addr", "rem-int/2addr", "and-int/2addr", "or-int/2addr", "xor-int/2addr",
    "shl-int/2addr", "shr-int/2addr", "ushr-int/2addr", "add-long/2addr", "sub-long/2addr", "mul-long/2addr", "div-long/2addr", "rem-long/2addr",
    "and-long/2addr", "or-long/2addr", "xor-long/2addr", "shl-long/2addr", "shr-long/2addr", "ushr-long/2addr", "add-float/2addr", "sub-float/2addr",
    "mul-float/2addr", "div-float/2addr", "rem-float/2addr", "add-double/2addr", "sub-double/2addr", "mul-double/2addr", "div-double/2addr", "rem-double/2addr",
    "add-int/lit16", "rsub-int", "mul-int/lit16", "div-int/lit16", "rem-int/lit16", "and-int/lit16", "or-int/lit16", "xor-int/lit16",
    "add-int/lit8", "rsub-int/lit8", "mul-int/lit8", "div-int/lit8", "rem-int/lit8", "and-int/lit8", "or-int/lit8", "xor-int/lit8",
    "shl-int/lit8", "shr-int/lit8", "ushr-int/lit8", "", "", "", "", "",
    "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "",
    "", "", "invoke-polymorphic", "invoke-polymorphic/range", "invoke-custom", "invoke-custom/range", "const-method-handle", "const-method-type",
];

fn opcode_format(op: u8) -> Option<Fmt> {
    Some(match op {
        0x00 | 0x0e => Fmt::F10x,
        0x01 | 0x04 | 0x07 | 0x21 | 0x7b..=0x8f | 0xb0..=0xcf => Fmt::F12x,
        0x02 | 0x05 | 0x08 => Fmt::F22x,
        0x03 | 0x06 | 0x09 => Fmt::F32x,
        0x0a..=0x0d | 0x0f..=0x11 | 0x1d | 0x1e | 0x27 => Fmt::F11x,
        0x12 => Fmt::F11n,
        0x13 | 0x16 => Fmt::F21s,
        0x14 | 0x17 => Fmt::F31i,
        0x15 | 0x19 => Fmt::F21h,
        0x18 => Fmt::F51l,
        0x1a | 0x1c | 0x1f | 0x22 | 0x60..=0x6d | 0xfe | 0xff => Fmt::F21c,
        0x1b => Fmt::F31c,
        0x20 | 0x23 | 0x52..=0x5f => Fmt::F22c,
        0x24 | 0x6e..=0x72 | 0xfc => Fmt::F35c,
        0x25 | 0x74..=0x78 | 0xfd => Fmt::F3rc,
        0x26 | 0x2b | 0x2c => Fmt::F31t,
        0x28 => Fmt::F10t,
        0x29 => Fmt::F20t,
        0x2a => Fmt::F30t,
        0x2d..=0x31 | 0x44..=0x51 | 0x90..=0xaf => Fmt::F23x,
        0x32..=0x37 => Fmt::F22t,
        0x38..=0x3d => Fmt::F21t,
        0xd0..=0xd7 => Fmt::F22s,
        0xd8..=0xe2 => Fmt::F22b,
        0xfa => Fmt::F45cc,
        0xfb => Fmt::F4rcc,
        _ => return None,
    })
}

fn is_invoke(op: u8) -> bool {
    matches!(op, 0x6e..=0x72 | 0x74..=0x78 | 0xfa..=0xfd)
}

fn branch_condition(op: u8) -> Option<Condition> {
    match op {
        0x28..=0x2a => Some(Condition::Always),
        0x2b | 0x2c | 0x32..=0x3d => Some(Condition::Conditional),
        _ => None,
    }
}

fn opcode_index_kind(op: u8) -> Option<DexIndexKind> {
    match op {
        0x1a | 0x1b => Some(DexIndexKind::String),
        0x1c | 0x1f | 0x20 | 0x22 | 0x23 | 0x24 | 0x25 => Some(DexIndexKind::Type),
        0x52..=0x6d => Some(DexIndexKind::Field),
        0x6e..=0x72 | 0x74..=0x78 | 0xfa | 0xfb => Some(DexIndexKind::Method),
        0xfc | 0xfd => Some(DexIndexKind::CallSite),
        0xfe => Some(DexIndexKind::MethodHandle),
        0xff => Some(DexIndexKind::Proto),
        _ => None,
    }
}

fn index_prefix(kind: DexIndexKind) -> &'static str {
    match kind {
        DexIndexKind::String => "string",
        DexIndexKind::Type => "type",
        DexIndexKind::Field => "field",
        DexIndexKind::Method => "method",
        DexIndexKind::Proto => "proto",
        DexIndexKind::CallSite => "callsite",
        DexIndexKind::MethodHandle => "method_handle",
    }
}

fn metadata_kind(kind: DexIndexKind) -> MetadataKind {
    match kind {
        DexIndexKind::String => MetadataKind::String,
        DexIndexKind::Type => MetadataKind::Type,
        DexIndexKind::Field => MetadataKind::Field,
        DexIndexKind::Method => MetadataKind::Method,
        DexIndexKind::Proto => MetadataKind::Proto,
        DexIndexKind::CallSite => MetadataKind::CallSite,
        DexIndexKind::MethodHandle => MetadataKind::MethodHandle,
    }
}

struct Builder {
    insn: Instruction,
    parts: Vec<String>,
    flow_target: Option<Address>,
}

impl Builder {
    fn new(address: Address, size: usize, mnemonic: &'static str, pos: usize) -> Self {
        Self {
            insn: Instruction::new(address, size as u8, InstructionSet::Dex, mnemonic, pos as u64),
            parts: Vec::new(),
            flow_target: None,
        }
    }

    fn reg(&mut self, index: u16, access: OperandAccess) {
        self.parts.push(format!("v{index}"));
        self.insn.operands.push(OperandEntry::explicit(
            Operand::Register(
                Register::new(
                    InstructionSet::Dex,
                    RegisterClass::GeneralPurpose,
                    index,
                    32,
                )
                .named(format!("v{index}")),
            ),
            access,
        ));
    }

    fn imm(&mut self, value: i128, width: u16, signed: bool) {
        let text = if value < 0 {
            format!("#{value}")
        } else {
            format!("#0x{value:X}")
        };
        self.parts.push(text);
        self.insn.operands.push(OperandEntry::explicit(
            Operand::Immediate(Immediate::new(value, width, signed)),
            OperandAccess::READ,
        ));
    }

    fn branch(&mut self, target: Address, record_flow: bool) {
        self.parts.push(format!("0x{:04X}", address_value(target)));
        self.insn.operands.push(OperandEntry::explicit(
            Operand::BranchTarget(Target::Direct(target)),
            OperandAccess::READ,
        ));
        if record_flow {
            self.flow_target = Some(target);
        }
    }

    fn meta(&mut self, kind: DexIndexKind, index: u32) {
        let token = kind.token(index);
        self.parts
            .push(format!("{}@0x{token:08X}", index_prefix(kind)));
        self.insn.operands.push(OperandEntry::explicit(
            Operand::MetadataRef(MetadataRef {
                kind: metadata_kind(kind),
                token,
                name: None,
                owner: None,
            }),
            OperandAccess::READ,
        ));
    }

    fn finish(mut self, op: u8) -> Instruction {
        let units = usize::from(self.insn.size) / 2;
        let mut flags = InstructionFlags::NONE;
        if matches!(op, 0x0e..=0x11) {
            flags = flags.union(InstructionFlags::RETURN);
        }
        if let Some(condition) = branch_condition(op) {
            flags = flags.union(InstructionFlags::BRANCH);
            if condition == Condition::Conditional {
                flags = flags.union(InstructionFlags::CONDITIONAL);
            }
            let target = self
                .flow_target
                .map(Target::Direct)
                .unwrap_or(Target::Unknown);
            self.insn.control_flow = ControlFlow::Branch { target, condition };
        } else if is_invoke(op) {
            flags = flags.union(InstructionFlags::CALL);
            self.insn.control_flow = ControlFlow::Call {
                target: Target::Unknown,
            };
        } else if op == 0x27 {
            flags = flags.union(InstructionFlags::TRAP);
            self.insn.control_flow = ControlFlow::Trap;
        } else if matches!(op, 0x0e..=0x11) {
            self.insn.control_flow = ControlFlow::Return;
        }
        if is_floating_op(op) {
            flags = flags.union(InstructionFlags::FLOATING_POINT);
        }
        if matches!(op, 0x26 | 0x44..=0x6d) {
            flags = flags.union(InstructionFlags::MEMORY_ACCESS);
        }
        if matches!(op, 0x1d | 0x1e) {
            flags = flags.union(InstructionFlags::ATOMIC);
        }
        self.insn.flags = self.insn.flags.union(flags);
        self.insn.operation = opcode_operation(op);
        self.insn.extensions.push(ArchExtension::Dex(DexExtension {
            opcode: op,
            code_units: units as u8,
            index_kind: opcode_index_kind(op),
        }));
        let mnemonic = self.insn.mnemonic.to_string();
        if self.parts.is_empty() {
            set_syntax(&mut self.insn, mnemonic);
        } else {
            set_syntax(&mut self.insn, format!("{mnemonic} {}", self.parts.join(", ")));
        }
        self.insn
    }
}

fn is_floating_op(op: u8) -> bool {
    matches!(
        op,
        0x2d..=0x30
            | 0x7f..=0x80
            | 0x82..=0x83
            | 0x85..=0x8c
            | 0xa6..=0xaf
            | 0xc6..=0xcf
    )
}

fn opcode_operation(op: u8) -> DataOperation {
    match op {
        0x01..=0x0d | 0x12..=0x1c | 0x1f..=0x25 | 0x44..=0x6d | 0x7b..=0x8f
        | 0xfe | 0xff => DataOperation::Move,
        0x90 | 0x9b | 0xa6 | 0xab | 0xb0 | 0xbb | 0xc6 | 0xcb | 0xd0 | 0xd8 => {
            DataOperation::Add
        }
        0x91 | 0x9c | 0xa7 | 0xac | 0xb1 | 0xbc | 0xc7 | 0xcc | 0xd1 | 0xd9 => {
            DataOperation::Subtract
        }
        0x92 | 0x9d | 0xa8 | 0xad | 0xb2 | 0xbd | 0xc8 | 0xcd | 0xd2 | 0xda => {
            DataOperation::Multiply
        }
        0x95..=0x97
        | 0xa0..=0xa2
        | 0xb5..=0xb7
        | 0xc0..=0xc2
        | 0xd5..=0xd7
        | 0xdd..=0xdf => DataOperation::Bitwise,
        0x98..=0x9a
        | 0xa3..=0xa5
        | 0xb8..=0xba
        | 0xc3..=0xc5
        | 0xe0..=0xe2 => DataOperation::Shift,
        _ => DataOperation::Unknown,
    }
}

fn decode_at(bytes: &[u8], pos: usize, base: u64, managed: bool) -> Result<Instruction, String> {
    let address = map_addr(base.wrapping_add(pos as u64), managed);
    if pos % 2 == 0 && pos + 2 <= bytes.len() {
        let ident = read_unit(bytes, pos / 2)?;
        if matches!(ident, 0x0100 | 0x0200 | 0x0300) {
            return decode_payload(bytes, pos, address, ident);
        }
    }
    let unit0 = read_unit(bytes, pos / 2)?;
    let op = (unit0 & 0xFF) as u8;
    let mnemonic = NAMES.get(op as usize).copied().unwrap_or("");
    let format = opcode_format(op).ok_or_else(|| format!("unknown dex opcode 0x{op:02X}"))?;
    if mnemonic.is_empty() {
        return Err(format!("unused dex opcode 0x{op:02X}"));
    }
    let total_bytes = format.units() * 2;
    if pos + total_bytes > bytes.len() {
        return Err("truncated dex instruction".into());
    }
    let slice = &bytes[pos..pos + total_bytes];
    let high = (unit0 >> 8) as u8;
    let a4 = high & 0x0F;
    let b4 = high >> 4;
    let mut b = Builder::new(address, total_bytes, mnemonic, pos);
    let target_from_units = |off: i64| -> Result<Address, String> {
        let rel = (pos as i64)
            .checked_add(off.checked_mul(2).ok_or("dex branch overflow")?)
            .ok_or("dex branch overflow")?;
        Ok(map_addr(
            base.wrapping_add_signed(rel),
            managed,
        ))
    };

    match format {
        Fmt::F10x => {}
        Fmt::F12x => {
            let a = u16::from(a4);
            let bb = u16::from(b4);
            match op {
                0x21 => {
                    b.reg(a, OperandAccess::WRITE);
                    b.reg(bb, OperandAccess::READ);
                }
                0xb0..=0xcf => {
                    b.reg(a, OperandAccess::READ_WRITE);
                    b.reg(bb, OperandAccess::READ);
                }
                _ => {
                    b.reg(a, OperandAccess::WRITE);
                    b.reg(bb, OperandAccess::READ);
                }
            }
        }
        Fmt::F11n => {
            let lit = (b4 as i8) << 4 >> 4;
            b.reg(u16::from(a4), OperandAccess::WRITE);
            b.imm(i128::from(lit), 4, true);
        }
        Fmt::F11x => {
            let aa = u16::from(high);
            let access = match op {
                0x0a..=0x0d => OperandAccess::WRITE,
                _ => OperandAccess::READ,
            };
            b.reg(aa, access);
        }
        Fmt::F10t => {
            let off = i64::from(high as i8);
            let target = target_from_units(off)?;
            b.branch(target, true);
        }
        Fmt::F20t => {
            let off = i64::from(read_unit(slice, 1)? as i16);
            let target = target_from_units(off)?;
            b.branch(target, true);
        }
        Fmt::F22x => {
            let a = u16::from(high);
            let bb = read_unit(slice, 1)?;
            b.reg(a, OperandAccess::WRITE);
            b.reg(bb, OperandAccess::READ);
        }
        Fmt::F21t => {
            let a = u16::from(high);
            let off = i64::from(read_unit(slice, 1)? as i16);
            let target = target_from_units(off)?;
            b.reg(a, OperandAccess::READ);
            b.branch(target, true);
        }
        Fmt::F21s => {
            let a = u16::from(high);
            let lit = i128::from(read_unit(slice, 1)? as i16);
            b.reg(a, OperandAccess::WRITE);
            b.imm(lit, 16, true);
        }
        Fmt::F21h => {
            let a = u16::from(high);
            let raw = read_unit(slice, 1)?;
            let (value, width) = if op == 0x15 {
                (i128::from((i64::from(raw as i16)) << 16), 32)
            } else {
                (i128::from((raw as i64) << 48), 64)
            };
            b.reg(a, OperandAccess::WRITE);
            b.imm(value, width, true);
        }
        Fmt::F21c => {
            let a = u16::from(high);
            let index = u32::from(read_unit(slice, 1)?);
            let kind = opcode_index_kind(op).ok_or("dex metadata opcode without index")?;
            match op {
                0x1f => b.reg(a, OperandAccess::READ_WRITE),
                0x68..=0x6d => b.reg(a, OperandAccess::READ),
                _ => b.reg(a, OperandAccess::WRITE),
            }
            b.meta(kind, index);
        }
        Fmt::F23x => {
            let a = u16::from(high);
            let unit1 = read_unit(slice, 1)?;
            let bb = unit1 & 0xFF;
            let cc = unit1 >> 8;
            let first_access = match op {
                0x2d..=0x31 | 0x44..=0x4a | 0x90..=0xaf => OperandAccess::WRITE,
                _ => OperandAccess::READ,
            };
            b.reg(a, first_access);
            b.reg(bb, OperandAccess::READ);
            b.reg(cc, OperandAccess::READ);
        }
        Fmt::F22b => {
            let a = u16::from(high);
            let unit1 = read_unit(slice, 1)?;
            let bb = unit1 & 0xFF;
            let lit = (unit1 >> 8) as u8 as i8;
            b.reg(a, OperandAccess::WRITE);
            b.reg(bb, OperandAccess::READ);
            b.imm(i128::from(lit), 8, true);
        }
        Fmt::F22t => {
            let a = u16::from(a4);
            let bb = u16::from(b4);
            let off = i64::from(read_unit(slice, 1)? as i16);
            let target = target_from_units(off)?;
            b.reg(a, OperandAccess::READ);
            b.reg(bb, OperandAccess::READ);
            b.branch(target, true);
        }
        Fmt::F22s => {
            let a = u16::from(a4);
            let bb = u16::from(b4);
            let lit = i128::from(read_unit(slice, 1)? as i16);
            b.reg(a, OperandAccess::WRITE);
            b.reg(bb, OperandAccess::READ);
            b.imm(lit, 16, true);
        }
        Fmt::F22c => {
            let a = u16::from(a4);
            let bb = u16::from(b4);
            let index = u32::from(read_unit(slice, 1)?);
            let kind = opcode_index_kind(op).ok_or("dex metadata opcode without index")?;
            match op {
                0x59..=0x5f => {
                    b.reg(a, OperandAccess::READ);
                    b.reg(bb, OperandAccess::READ);
                }
                _ => {
                    b.reg(a, OperandAccess::WRITE);
                    b.reg(bb, OperandAccess::READ);
                }
            }
            b.meta(kind, index);
        }
        Fmt::F30t => {
            let off = i64::from(read_u32_units(slice, 1)? as i32);
            let target = target_from_units(off)?;
            b.branch(target, true);
        }
        Fmt::F32x => {
            let a = read_unit(slice, 1)?;
            let bb = read_unit(slice, 2)?;
            b.reg(a, OperandAccess::WRITE);
            b.reg(bb, OperandAccess::READ);
        }
        Fmt::F31i => {
            let a = u16::from(high);
            let value = i128::from(read_u32_units(slice, 1)? as i32);
            b.reg(a, OperandAccess::WRITE);
            b.imm(value, if op == 0x17 { 64 } else { 32 }, true);
        }
        Fmt::F31t => {
            let a = u16::from(high);
            let off = i64::from(read_u32_units(slice, 1)? as i32);
            let target = target_from_units(off)?;
            b.reg(a, OperandAccess::READ);
            let record_flow = matches!(op, 0x2b | 0x2c);
            b.branch(target, record_flow);
        }
        Fmt::F31c => {
            let a = u16::from(high);
            let index = read_u32_units(slice, 1)?;
            let kind = opcode_index_kind(op).ok_or("dex metadata opcode without index")?;
            b.reg(a, OperandAccess::WRITE);
            b.meta(kind, index);
        }
        Fmt::F35c | Fmt::F45cc => {
            let count = usize::from(high >> 4);
            if count > 5 {
                return Err("dex invoke argument count exceeds 5".into());
            }
            let index = u32::from(read_unit(slice, 1)?);
            let regs_unit = read_unit(slice, 2)?;
            let args = [
                (regs_unit & 0xF) as u16,
                ((regs_unit >> 4) & 0xF) as u16,
                ((regs_unit >> 8) & 0xF) as u16,
                ((regs_unit >> 12) & 0xF) as u16,
                u16::from(high & 0x0F),
            ];
            for &reg in args.iter().take(count) {
                b.reg(reg, OperandAccess::READ);
            }
            let kind = opcode_index_kind(op).ok_or("dex invoke without index")?;
            b.meta(kind, index);
            if format == Fmt::F45cc {
                let proto = u32::from(read_unit(slice, 3)?);
                b.meta(DexIndexKind::Proto, proto);
            }
        }
        Fmt::F3rc | Fmt::F4rcc => {
            let count = usize::from(high);
            let index = u32::from(read_unit(slice, 1)?);
            let first = read_unit(slice, 2)?;
            for offset in 0..count {
                let reg = first
                    .checked_add(offset as u16)
                    .ok_or("dex register range overflow")?;
                b.reg(reg, OperandAccess::READ);
            }
            let kind = opcode_index_kind(op).ok_or("dex invoke without index")?;
            b.meta(kind, index);
            if format == Fmt::F4rcc {
                let proto = u32::from(read_unit(slice, 3)?);
                b.meta(DexIndexKind::Proto, proto);
            }
        }
        Fmt::F51l => {
            let a = u16::from(high);
            let lo = read_u32_units(slice, 1)? as u64;
            let hi = read_u32_units(slice, 3)? as u64;
            let value = lo | (hi << 32);
            b.reg(a, OperandAccess::WRITE);
            b.parts.push(format!("#0x{value:016X}"));
            b.insn.operands.push(OperandEntry::explicit(
                Operand::Immediate(Immediate::new(i128::from(value), 64, false)),
                OperandAccess::READ,
            ));
        }
    }
    Ok(b.finish(op))
}

fn decode_payload(
    bytes: &[u8],
    pos: usize,
    address: Address,
    ident: u16,
) -> Result<Instruction, String> {
    let unit_count = match ident {
        0x0100 => {
            let size = u32::from(read_unit(bytes, pos / 2 + 1)?);
            if size > MAX_SWITCH_CASES {
                return Err("dex packed-switch payload too large".into());
            }
            4usize + (size as usize) * 2
        }
        0x0200 => {
            let size = u32::from(read_unit(bytes, pos / 2 + 1)?);
            if size > MAX_SWITCH_CASES {
                return Err("dex sparse-switch payload too large".into());
            }
            2usize + (size as usize) * 4
        }
        0x0300 => {
            let width = usize::from(read_unit(bytes, pos / 2 + 1)?);
            let count = read_u32_units(bytes, pos / 2 + 2)? as usize;
            let data_bytes = count
                .checked_mul(width)
                .ok_or("dex fill-array-data size overflow")?;
            let data_units = data_bytes.div_ceil(2);
            4usize.checked_add(data_units).ok_or("dex payload overflow")?
        }
        _ => return Err("not a dex payload".into()),
    };
    let total_bytes = unit_count
        .checked_mul(2)
        .ok_or("dex payload overflow")?;
    if total_bytes > u8::MAX as usize {
        return Err("dex payload exceeds single-instruction display size".into());
    }
    if pos + total_bytes > bytes.len() {
        return Err("truncated dex payload".into());
    }
    let label = match ident {
        0x0100 => ".packed-switch-payload",
        0x0200 => ".sparse-switch-payload",
        _ => ".fill-array-data-payload",
    };
    let mut insn = Instruction::new(
        address,
        total_bytes as u8,
        InstructionSet::Dex,
        label,
        pos as u64,
    );
    insn.flags = InstructionFlags::NO_OPERANDS;
    insn.extensions.push(ArchExtension::Dex(DexExtension {
        opcode: 0x00,
        code_units: unit_count as u8,
        index_kind: None,
    }));
    set_syntax(&mut insn, label.to_string());
    Ok(insn)
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::{syntax, DecoderArch};

    fn decode(bytes: &[u8]) -> Vec<Instruction> {
        crate::disassemble(
            DecoderArch::Dex,
            bytes,
            Address::MethodOffset(0),
            64,
        )
        .expect("decode dex")
    }

    fn texts(bytes: &[u8]) -> Vec<String> {
        decode(bytes)
            .iter()
            .map(|insn| syntax(insn).unwrap_or("").to_string())
            .collect()
    }

    #[test]
    fn decodes_common_dalvik_formats() {
        let instruction_bytes = [
            0x00, 0x00, // nop
            0x01, 0x10, // move v0, v1
            0x12, 0x10, // const/4 v0, #1
            0x90, 0x00, 0x01, 0x02, // add-int v0, v1, v2
        ];
        let insns = decode(&instruction_bytes);
        assert_eq!(insns.len(), 4);
        assert_eq!(insns[0].size, 2);
        assert_eq!(insns[1].size, 2);
        assert_eq!(insns[2].size, 2);
        assert_eq!(insns[3].size, 4);
        assert_eq!(
            texts(&instruction_bytes),
            [
                "nop",
                "move v0, v1",
                "const/4 v0, #0x1",
                "add-int v0, v1, v2",
            ]
        );
        assert_eq!(insns[3].operation, DataOperation::Add);
        assert!(matches!(
            insns[0].extensions.first(),
            Some(ArchExtension::Dex(DexExtension {
                opcode: 0x00,
                code_units: 1,
                ..
            }))
        ));
    }

    #[test]
    fn maps_metadata_tokens_to_dex_index_spaces() {
        // const-string v0, string@3
        let insns = decode(&[0x1a, 0x00, 0x03, 0x00]);
        assert_eq!(texts(&[0x1a, 0x00, 0x03, 0x00]), ["const-string v0, string@0x01000003"]);
        let metadata = insns[0]
            .operands
            .iter()
            .find_map(|entry| match &entry.operand {
                Operand::MetadataRef(meta) => Some(meta),
                _ => None,
            })
            .expect("metadata operand");
        assert_eq!(metadata.kind, MetadataKind::String);
        assert_eq!(metadata.token, DexIndexKind::String.token(3));

        // invoke-static {v0}, method@2
        let call = decode(&[0x71, 0x10, 0x02, 0x00, 0x00, 0x00]);
        assert_eq!(call.len(), 1);
        assert_eq!(call[0].size, 6);
        assert!(matches!(call[0].control_flow, ControlFlow::Call { .. }));
        assert!(call[0].flags.contains(InstructionFlags::CALL));
        let metadata = call[0]
            .operands
            .iter()
            .find_map(|entry| match &entry.operand {
                Operand::MetadataRef(meta) => Some(meta),
                _ => None,
            })
            .expect("call metadata");
        assert_eq!(metadata.kind, MetadataKind::Method);
        assert_eq!(metadata.token, DexIndexKind::Method.token(2));
        assert_eq!(
            texts(&[0x71, 0x10, 0x02, 0x00, 0x00, 0x00]),
            ["invoke-static v0, method@0x04000002"]
        );
    }

    #[test]
    fn resolves_branches_returns_calls_and_traps() {
        // goto/16 +4 code units from offset 0 -> byte offset 8.
        let branch = decode(&[0x29, 0x00, 0x04, 0x00]);
        assert_eq!(branch.len(), 1);
        assert_eq!(
            branch[0].control_flow,
            ControlFlow::Branch {
                target: Target::Direct(Address::MethodOffset(8)),
                condition: Condition::Always,
            }
        );
        assert!(branch[0].flags.contains(InstructionFlags::BRANCH));
        assert!(!branch[0].flags.contains(InstructionFlags::CONDITIONAL));

        // if-eqz v0, +2 code units -> byte offset 4.
        let conditional = decode(&[0x38, 0x00, 0x02, 0x00]);
        assert_eq!(
            conditional[0].control_flow,
            ControlFlow::Branch {
                target: Target::Direct(Address::MethodOffset(4)),
                condition: Condition::Conditional,
            }
        );
        assert!(conditional[0].flags.contains(InstructionFlags::CONDITIONAL));

        // return v0
        let ret = decode(&[0x0f, 0x00]);
        assert_eq!(ret[0].control_flow, ControlFlow::Return);
        assert!(ret[0].flags.contains(InstructionFlags::RETURN));

        // throw v0
        let trap = decode(&[0x27, 0x00]);
        assert_eq!(trap[0].control_flow, ControlFlow::Trap);
        assert!(trap[0].flags.contains(InstructionFlags::TRAP));
    }

    #[test]
    fn decodes_switch_payloads_and_handles_invalid_data() {
        // packed-switch-payload: ident 0x0100, size 1, first_key 0, target 2.
        let payload = [
            0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
        ];
        let insns = decode(&payload);
        assert_eq!(insns.len(), 1);
        assert_eq!(insns[0].size, 12);
        assert_eq!(
            syntax(&insns[0]),
            Some(".packed-switch-payload")
        );
        assert!(insns[0].flags.contains(InstructionFlags::NO_OPERANDS));

        // Unused opcode 0x3e becomes an illegal trap instruction.
        let invalid = decode(&[0x3e, 0x00]);
        assert_eq!(invalid.len(), 1);
        assert_eq!(invalid[0].size, 2);
        assert!(invalid[0].flags.contains(InstructionFlags::ILLEGAL));
        assert_eq!(invalid[0].control_flow, ControlFlow::Trap);

        // Truncated multi-unit instruction is reported as illegal and the
        // decoder continues without panicking.
        let truncated = decode(&[0x13, 0x00]);
        assert_eq!(truncated.len(), 1);
        assert!(truncated[0].flags.contains(InstructionFlags::ILLEGAL));
        let odd_tail = decode(&[0x00, 0x00, 0x13, 0x00, 0x2a]);
        assert!(odd_tail.iter().any(|insn| insn.flags.contains(InstructionFlags::ILLEGAL)));
    }
}
