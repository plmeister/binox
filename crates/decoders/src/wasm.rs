//! Hand-written WebAssembly bytecode decoder.
//!
//! Decodes the core MVP instruction set plus the standard `0xFC` (misc /
//! saturating / bulk-memory), `0xFD` (SIMD), `0xFE` (threads / atomics) and
//! `0xFB` (GC) prefixed families into `inst-model` instructions. Addresses are
//! file offsets inside the module or function body.

use inst_model::*;

use crate::{native_address, set_syntax};

const MAX_VEC_ITEMS: u32 = 1_000_000;

const CORE_NAMES: [&str; 256] = [
    "unreachable", "nop", "block", "loop", "if", "else", "try", "catch", "throw", "rethrow",
    "throw_ref", "end", "br", "br_if", "br_table", "return", "call", "call_indirect",
    "return_call", "return_call_indirect", "call_ref", "return_call_ref", "", "", "delegate",
    "catch_all", "drop", "select", "select", "", "", "try_table", "local.get", "local.set",
    "local.tee", "global.get", "global.set", "table.get", "table.set", "", "i32.load", "i64.load",
    "f32.load", "f64.load", "i32.load8_s", "i32.load8_u", "i32.load16_s", "i32.load16_u",
    "i64.load8_s", "i64.load8_u", "i64.load16_s", "i64.load16_u", "i64.load32_s", "i64.load32_u",
    "i32.store", "i64.store", "f32.store", "f64.store", "i32.store8", "i32.store16", "i64.store8",
    "i64.store16", "i64.store32", "memory.size", "memory.grow", "i32.const", "i64.const",
    "f32.const", "f64.const", "i32.eqz", "i32.eq", "i32.ne", "i32.lt_s", "i32.lt_u", "i32.gt_s",
    "i32.gt_u", "i32.le_s", "i32.le_u", "i32.ge_s", "i32.ge_u", "i64.eqz", "i64.eq", "i64.ne",
    "i64.lt_s", "i64.lt_u", "i64.gt_s", "i64.gt_u", "i64.le_s", "i64.le_u", "i64.ge_s", "i64.ge_u",
    "f32.eq", "f32.ne", "f32.lt", "f32.gt", "f32.le", "f32.ge", "f64.eq", "f64.ne", "f64.lt",
    "f64.gt", "f64.le", "f64.ge", "i32.clz", "i32.ctz", "i32.popcnt", "i32.add", "i32.sub",
    "i32.mul", "i32.div_s", "i32.div_u", "i32.rem_s", "i32.rem_u", "i32.and", "i32.or", "i32.xor",
    "i32.shl", "i32.shr_s", "i32.shr_u", "i32.rotl", "i32.rotr", "i64.clz", "i64.ctz",
    "i64.popcnt", "i64.add", "i64.sub", "i64.mul", "i64.div_s", "i64.div_u", "i64.rem_s",
    "i64.rem_u", "i64.and", "i64.or", "i64.xor", "i64.shl", "i64.shr_s", "i64.shr_u", "i64.rotl",
    "i64.rotr", "f32.abs", "f32.neg", "f32.ceil", "f32.floor", "f32.trunc", "f32.nearest",
    "f32.sqrt", "f32.add", "f32.sub", "f32.mul", "f32.div", "f32.min", "f32.max", "f32.copysign",
    "f64.abs", "f64.neg", "f64.ceil", "f64.floor", "f64.trunc", "f64.nearest", "f64.sqrt",
    "f64.add", "f64.sub", "f64.mul", "f64.div", "f64.min", "f64.max", "f64.copysign",
    "i32.wrap_i64", "i32.trunc_f32_s", "i32.trunc_f32_u", "i32.trunc_f64_s", "i32.trunc_f64_u",
    "i64.extend_i32_s", "i64.extend_i32_u", "i64.trunc_f32_s", "i64.trunc_f32_u",
    "i64.trunc_f64_s", "i64.trunc_f64_u", "f32.convert_i32_s", "f32.convert_i32_u",
    "f32.convert_i64_s", "f32.convert_i64_u", "f32.demote_f64", "f64.convert_i32_s",
    "f64.convert_i32_u", "f64.convert_i64_s", "f64.convert_i64_u", "f64.promote_f32",
    "i32.reinterpret_f32", "i64.reinterpret_f64", "f32.reinterpret_i32", "f64.reinterpret_i64",
    "i32.extend8_s", "i32.extend16_s", "i64.extend8_s", "i64.extend16_s", "i64.extend32_s", "", "",
    "", "", "", "", "", "", "", "", "", "ref.null", "ref.is_null", "ref.func", "",
    "ref.as_non_null", "br_on_null", "br_on_non_null", "", "", "", "", "", "", "", "", "",
    "alloca", "br_unless", "call_import", "data", "drop_keep", "catch_drop",
    "adjust_frame_for_return_call", "global.get.ref", "", "local.get.ref", "mark_ref", "", "", "",
    "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
];

const FC_NAMES: [&str; 24] = [
    "i32.trunc_sat_f32_s", "i32.trunc_sat_f32_u", "i32.trunc_sat_f64_s", "i32.trunc_sat_f64_u",
    "i64.trunc_sat_f32_s", "i64.trunc_sat_f32_u", "i64.trunc_sat_f64_s", "i64.trunc_sat_f64_u",
    "memory.init", "data.drop", "memory.copy", "memory.fill", "table.init", "elem.drop",
    "table.copy", "table.grow", "table.size", "table.fill", "", "i64.add128", "i64.sub128",
    "i64.mul_wide_s", "i64.mul_wide_u", "",
];

const FD_NAMES: [&str; 276] = [
    "v128.load", "v128.load8x8_s", "v128.load8x8_u", "v128.load16x4_s", "v128.load16x4_u",
    "v128.load32x2_s", "v128.load32x2_u", "v128.load8_splat", "v128.load16_splat",
    "v128.load32_splat", "v128.load64_splat", "v128.store", "v128.const", "i8x16.shuffle",
    "i8x16.swizzle", "i8x16.splat", "i16x8.splat", "i32x4.splat", "i64x2.splat", "f32x4.splat",
    "f64x2.splat", "i8x16.extract_lane_s", "i8x16.extract_lane_u", "i8x16.replace_lane",
    "i16x8.extract_lane_s", "i16x8.extract_lane_u", "i16x8.replace_lane", "i32x4.extract_lane",
    "i32x4.replace_lane", "i64x2.extract_lane", "i64x2.replace_lane", "f32x4.extract_lane",
    "f32x4.replace_lane", "f64x2.extract_lane", "f64x2.replace_lane", "i8x16.eq", "i8x16.ne",
    "i8x16.lt_s", "i8x16.lt_u", "i8x16.gt_s", "i8x16.gt_u", "i8x16.le_s", "i8x16.le_u",
    "i8x16.ge_s", "i8x16.ge_u", "i16x8.eq", "i16x8.ne", "i16x8.lt_s", "i16x8.lt_u", "i16x8.gt_s",
    "i16x8.gt_u", "i16x8.le_s", "i16x8.le_u", "i16x8.ge_s", "i16x8.ge_u", "i32x4.eq", "i32x4.ne",
    "i32x4.lt_s", "i32x4.lt_u", "i32x4.gt_s", "i32x4.gt_u", "i32x4.le_s", "i32x4.le_u",
    "i32x4.ge_s", "i32x4.ge_u", "f32x4.eq", "f32x4.ne", "f32x4.lt", "f32x4.gt", "f32x4.le",
    "f32x4.ge", "f64x2.eq", "f64x2.ne", "f64x2.lt", "f64x2.gt", "f64x2.le", "f64x2.ge", "v128.not",
    "v128.and", "v128.andnot", "v128.or", "v128.xor", "v128.bitselect", "v128.any_true",
    "v128.load8_lane", "v128.load16_lane", "v128.load32_lane", "v128.load64_lane",
    "v128.store8_lane", "v128.store16_lane", "v128.store32_lane", "v128.store64_lane",
    "v128.load32_zero", "v128.load64_zero", "f32x4.demote_f64x2_zero", "f64x2.promote_low_f32x4",
    "i8x16.abs", "i8x16.neg", "i8x16.popcnt", "i8x16.all_true", "i8x16.bitmask",
    "i8x16.narrow_i16x8_s", "i8x16.narrow_i16x8_u", "f32x4.ceil", "f32x4.floor", "f32x4.trunc",
    "f32x4.nearest", "i8x16.shl", "i8x16.shr_s", "i8x16.shr_u", "i8x16.add", "i8x16.add_sat_s",
    "i8x16.add_sat_u", "i8x16.sub", "i8x16.sub_sat_s", "i8x16.sub_sat_u", "f64x2.ceil",
    "f64x2.floor", "i8x16.min_s", "i8x16.min_u", "i8x16.max_s", "i8x16.max_u", "f64x2.trunc",
    "i8x16.avgr_u", "i16x8.extadd_pairwise_i8x16_s", "i16x8.extadd_pairwise_i8x16_u",
    "i32x4.extadd_pairwise_i16x8_s", "i32x4.extadd_pairwise_i16x8_u", "i16x8.abs", "i16x8.neg",
    "i16x8.q15mulr_sat_s", "i16x8.all_true", "i16x8.bitmask", "i16x8.narrow_i32x4_s",
    "i16x8.narrow_i32x4_u", "i16x8.extend_low_i8x16_s", "i16x8.extend_high_i8x16_s",
    "i16x8.extend_low_i8x16_u", "i16x8.extend_high_i8x16_u", "i16x8.shl", "i16x8.shr_s",
    "i16x8.shr_u", "i16x8.add", "i16x8.add_sat_s", "i16x8.add_sat_u", "i16x8.sub",
    "i16x8.sub_sat_s", "i16x8.sub_sat_u", "f64x2.nearest", "i16x8.mul", "i16x8.min_s",
    "i16x8.min_u", "i16x8.max_s", "i16x8.max_u", "", "i16x8.avgr_u", "i16x8.extmul_low_i8x16_s",
    "i16x8.extmul_high_i8x16_s", "i16x8.extmul_low_i8x16_u", "i16x8.extmul_high_i8x16_u",
    "i32x4.abs", "i32x4.neg", "", "i32x4.all_true", "i32x4.bitmask", "", "",
    "i32x4.extend_low_i16x8_s", "i32x4.extend_high_i16x8_s", "i32x4.extend_low_i16x8_u",
    "i32x4.extend_high_i16x8_u", "i32x4.shl", "i32x4.shr_s", "i32x4.shr_u", "i32x4.add", "", "",
    "i32x4.sub", "", "", "", "i32x4.mul", "i32x4.min_s", "i32x4.min_u", "i32x4.max_s",
    "i32x4.max_u", "i32x4.dot_i16x8_s", "", "i32x4.extmul_low_i16x8_s",
    "i32x4.extmul_high_i16x8_s", "i32x4.extmul_low_i16x8_u", "i32x4.extmul_high_i16x8_u",
    "i64x2.abs", "i64x2.neg", "", "i64x2.all_true", "i64x2.bitmask", "", "",
    "i64x2.extend_low_i32x4_s", "i64x2.extend_high_i32x4_s", "i64x2.extend_low_i32x4_u",
    "i64x2.extend_high_i32x4_u", "i64x2.shl", "i64x2.shr_s", "i64x2.shr_u", "i64x2.add", "", "",
    "i64x2.sub", "", "", "", "i64x2.mul", "i64x2.eq", "i64x2.ne", "i64x2.lt_s", "i64x2.gt_s",
    "i64x2.le_s", "i64x2.ge_s", "i64x2.extmul_low_i32x4_s", "i64x2.extmul_high_i32x4_s",
    "i64x2.extmul_low_i32x4_u", "i64x2.extmul_high_i32x4_u", "f32x4.abs", "f32x4.neg", "",
    "f32x4.sqrt", "f32x4.add", "f32x4.sub", "f32x4.mul", "f32x4.div", "f32x4.min", "f32x4.max",
    "f32x4.pmin", "f32x4.pmax", "f64x2.abs", "f64x2.neg", "", "f64x2.sqrt", "f64x2.add",
    "f64x2.sub", "f64x2.mul", "f64x2.div", "f64x2.min", "f64x2.max", "f64x2.pmin", "f64x2.pmax",
    "i32x4.trunc_sat_f32x4_s", "i32x4.trunc_sat_f32x4_u", "f32x4.convert_i32x4_s",
    "f32x4.convert_i32x4_u", "i32x4.trunc_sat_f64x2_s_zero", "i32x4.trunc_sat_f64x2_u_zero",
    "f64x2.convert_low_i32x4_s", "f64x2.convert_low_i32x4_u", "i8x16.relaxed_swizzle",
    "i32x4.relaxed_trunc_f32x4_s", "i32x4.relaxed_trunc_f32x4_u",
    "i32x4.relaxed_trunc_f64x2_s_zero", "i32x4.relaxed_trunc_f64x2_u_zero", "f32x4.relaxed_madd",
    "f32x4.relaxed_nmadd", "f64x2.relaxed_madd", "f64x2.relaxed_nmadd", "i8x16.relaxed_laneselect",
    "i16x8.relaxed_laneselect", "i32x4.relaxed_laneselect", "i64x2.relaxed_laneselect",
    "f32x4.relaxed_min", "f32x4.relaxed_max", "f64x2.relaxed_min", "f64x2.relaxed_max",
    "i16x8.relaxed_q15mulr_s", "i16x8.relaxed_dot_i8x16_i7x16_s",
    "i32x4.relaxed_dot_i8x16_i7x16_add_s",
];

const FE_NAMES: [&str; 79] = [
    "memory.atomic.notify", "memory.atomic.wait32", "memory.atomic.wait64", "atomic.fence", "", "",
    "", "", "", "", "", "", "", "", "", "", "i32.atomic.load", "i64.atomic.load",
    "i32.atomic.load8_u", "i32.atomic.load16_u", "i64.atomic.load8_u", "i64.atomic.load16_u",
    "i64.atomic.load32_u", "i32.atomic.store", "i64.atomic.store", "i32.atomic.store8",
    "i32.atomic.store16", "i64.atomic.store8", "i64.atomic.store16", "i64.atomic.store32",
    "i32.atomic.rmw.add", "i64.atomic.rmw.add", "i32.atomic.rmw8.add_u", "i32.atomic.rmw16.add_u",
    "i64.atomic.rmw8.add_u", "i64.atomic.rmw16.add_u", "i64.atomic.rmw32.add_u",
    "i32.atomic.rmw.sub", "i64.atomic.rmw.sub", "i32.atomic.rmw8.sub_u", "i32.atomic.rmw16.sub_u",
    "i64.atomic.rmw8.sub_u", "i64.atomic.rmw16.sub_u", "i64.atomic.rmw32.sub_u",
    "i32.atomic.rmw.and", "i64.atomic.rmw.and", "i32.atomic.rmw8.and_u", "i32.atomic.rmw16.and_u",
    "i64.atomic.rmw8.and_u", "i64.atomic.rmw16.and_u", "i64.atomic.rmw32.and_u",
    "i32.atomic.rmw.or", "i64.atomic.rmw.or", "i32.atomic.rmw8.or_u", "i32.atomic.rmw16.or_u",
    "i64.atomic.rmw8.or_u", "i64.atomic.rmw16.or_u", "i64.atomic.rmw32.or_u", "i32.atomic.rmw.xor",
    "i64.atomic.rmw.xor", "i32.atomic.rmw8.xor_u", "i32.atomic.rmw16.xor_u",
    "i64.atomic.rmw8.xor_u", "i64.atomic.rmw16.xor_u", "i64.atomic.rmw32.xor_u",
    "i32.atomic.rmw.xchg", "i64.atomic.rmw.xchg", "i32.atomic.rmw8.xchg_u",
    "i32.atomic.rmw16.xchg_u", "i64.atomic.rmw8.xchg_u", "i64.atomic.rmw16.xchg_u",
    "i64.atomic.rmw32.xchg_u", "i32.atomic.rmw.cmpxchg", "i64.atomic.rmw.cmpxchg",
    "i32.atomic.rmw8.cmpxchg_u", "i32.atomic.rmw16.cmpxchg_u", "i64.atomic.rmw8.cmpxchg_u",
    "i64.atomic.rmw16.cmpxchg_u", "i64.atomic.rmw32.cmpxchg_u",
];

/// Decode a WebAssembly instruction stream starting at `address`.
pub fn disassemble(
    bytes: &[u8],
    address: Address,
    max_instructions: usize,
) -> Result<Vec<Instruction>, String> {
    let base = native_address(address);
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() && out.len() < max_instructions {
        match decode(bytes, pos, base) {
            Ok(instruction) => {
                let size = instruction.size.max(1) as usize;
                out.push(instruction);
                pos = pos.saturating_add(size);
            }
            Err(_) => {
                out.push(illegal(bytes, pos, base));
                pos += 1;
            }
        }
    }
    Ok(out)
}

fn illegal(bytes: &[u8], pos: usize, base: u64) -> Instruction {
    let byte = bytes.get(pos).copied().unwrap_or(0);
    let mut instruction = Instruction::new(
        Address::FileOffset(base.wrapping_add(pos as u64)),
        1,
        InstructionSet::Wasm,
        ".byte",
        pos as u64,
    );
    instruction.flags = InstructionFlags::ILLEGAL;
    instruction.control_flow = ControlFlow::Trap;
    instruction.extensions.push(ArchExtension::Wasm(WasmExtension {
        opcode: byte,
        prefix: None,
        sub_opcode: None,
    }));
    set_syntax(&mut instruction, format!(".byte 0x{byte:02X}"));
    instruction
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8], pos: usize) -> Self {
        Self { bytes, pos }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn u8(&mut self) -> Result<u8, String> {
        let value = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| "truncated wasm instruction".to_string())?;
        self.pos += 1;
        Ok(value)
    }

    fn bytes(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "wasm immediate length overflow".to_string())?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| "truncated wasm immediate".to_string())?;
        self.pos = end;
        Ok(slice)
    }

    fn u32(&mut self) -> Result<u32, String> {
        let mut result = 0u32;
        for index in 0..5 {
            let byte = self.u8()?;
            if index == 4 && byte & 0xF0 != 0 {
                return Err("wasm LEB128 u32 overflow".into());
            }
            result |= ((byte & 0x7F) as u32) << (7 * index);
            if byte & 0x80 == 0 {
                return Ok(result);
            }
        }
        Err("wasm LEB128 u32 is too long".into())
    }

    fn sleb(&mut self, bits: u32) -> Result<i64, String> {
        let max_bytes = bits.div_ceil(7);
        let mut result = 0u64;
        let mut shift = 0u32;
        for _ in 0..max_bytes {
            let byte = self.u8()?;
            result |= ((byte & 0x7F) as u64).wrapping_shl(shift);
            shift += 7;
            if byte & 0x80 == 0 {
                if shift < 64 && byte & 0x40 != 0 {
                    result |= !0u64 << shift;
                }
                return Ok(result as i64);
            }
        }
        Err("wasm LEB128 signed value is too long".into())
    }

    fn s32(&mut self) -> Result<i64, String> {
        self.sleb(32)
    }

    fn s33(&mut self) -> Result<i64, String> {
        self.sleb(33)
    }

    fn s64(&mut self) -> Result<i64, String> {
        self.sleb(64)
    }

    fn vec_len(&mut self) -> Result<usize, String> {
        let count = self.u32()?;
        if count > MAX_VEC_ITEMS || count as usize > self.remaining() {
            return Err("wasm vector immediate is too large".into());
        }
        Ok(count as usize)
    }
}

struct Builder {
    mnemonic: &'static str,
    operands: Vec<OperandEntry>,
    parts: Vec<String>,
    flags: InstructionFlags,
    control_flow: ControlFlow,
}

impl Builder {
    fn new(mnemonic: &'static str) -> Self {
        Self {
            mnemonic,
            operands: Vec::new(),
            parts: Vec::new(),
            flags: InstructionFlags::NONE,
            control_flow: ControlFlow::Sequential,
        }
    }

    fn flag(mut self, flag: InstructionFlags) -> Self {
        self.flags = self.flags.union(flag);
        self
    }

    fn flow(mut self, flow: ControlFlow) -> Self {
        self.control_flow = flow;
        self
    }

    fn push(mut self, operand: Operand, access: OperandAccess, text: String) -> Self {
        self.operands
            .push(OperandEntry::explicit(operand, access));
        self.parts.push(text);
        self
    }

    fn index(self, value: u32) -> Self {
        self.push(
            Operand::Immediate(Immediate::new(value as i128, 32, false)),
            OperandAccess::READ,
            value.to_string(),
        )
    }

    fn signed(self, value: i64, width: u16) -> Self {
        self.push(
            Operand::Immediate(Immediate::new(value as i128, width, true)),
            OperandAccess::READ,
            value.to_string(),
        )
    }

    fn metadata(self, kind: MetadataKind, token: u32) -> Self {
        self.push(
            Operand::MetadataRef(MetadataRef {
                kind,
                token,
                name: None,
                owner: None,
            }),
            OperandAccess::READ,
            format!("#{token}"),
        )
    }

    fn local(self, index: u32, access: OperandAccess) -> Self {
        self.push(
            Operand::LocalVariable(LocalVariable {
                index: index as i32,
                width: None,
                name: None,
            }),
            access,
            index.to_string(),
        )
    }

    fn memory(mut self, offset: u32, align: u32, write: bool) -> Self {
        let memory = Memory::new(AddressingMode::BaseDisplacement).displacement(offset as i64);
        self.operands.push(OperandEntry::explicit(
            Operand::Memory(memory),
            if write {
                OperandAccess::WRITE
            } else {
                OperandAccess::READ
            },
        ));
        let alignment = 1u64.checked_shl(align.min(63)).unwrap_or(u64::MAX);
        self.parts
            .push(format!("offset={offset} align={alignment}"));
        self.flags = self.flags.union(InstructionFlags::MEMORY_ACCESS);
        self
    }

    fn raw_bytes(self, bytes: &[u8], text: String) -> Self {
        let operand = Operand::Immediate(Immediate::bytes(bytes.to_vec()));
        self.push(operand, OperandAccess::READ, text)
    }

    fn finish(
        self,
        opcode: u8,
        prefix: Option<u8>,
        sub_opcode: Option<u32>,
        offset: usize,
        size: usize,
        base: u64,
    ) -> Instruction {
        let mut instruction = Instruction::new(
            Address::FileOffset(base.wrapping_add(offset as u64)),
            size.min(u8::MAX as usize) as u8,
            InstructionSet::Wasm,
            self.mnemonic,
            offset as u64,
        );
        instruction.operands = self.operands;
        instruction.flags = self.flags;
        instruction.control_flow = self.control_flow;
        instruction.operation = classify_operation(self.mnemonic);
        instruction.extensions.push(ArchExtension::Wasm(WasmExtension {
            opcode,
            prefix,
            sub_opcode,
        }));
        let text = if self.parts.is_empty() {
            self.mnemonic.to_string()
        } else {
            format!("{} {}", self.mnemonic, self.parts.join(", "))
        };
        set_syntax(&mut instruction, text);
        instruction
    }
}

fn classify_operation(mnemonic: &str) -> DataOperation {
    let suffix = mnemonic.rsplit('.').next().unwrap_or(mnemonic);
    match suffix {
        "add" | "add128" => return DataOperation::Add,
        "sub" | "sub128" => return DataOperation::Subtract,
        "mul" | "mul_wide_s" | "mul_wide_u" => return DataOperation::Multiply,
        "and" | "or" | "xor" | "andnot" => return DataOperation::Bitwise,
        "shl" | "shr_s" | "shr_u" | "rotl" | "rotr" => return DataOperation::Shift,
        _ => {}
    }
    let base = mnemonic.rsplit('.').next().unwrap_or(mnemonic);
    if mnemonic.starts_with("local.get")
        || mnemonic.starts_with("local.set")
        || mnemonic.starts_with("local.tee")
        || mnemonic.starts_with("global.get")
        || mnemonic.starts_with("global.set")
        || mnemonic.ends_with(".const")
        || mnemonic.ends_with(".load")
        || mnemonic.ends_with(".store")
        || mnemonic.contains(".load")
        || mnemonic.contains(".store")
        || matches!(
            base,
            "drop" | "select" | "ref.null" | "ref.func" | "ref.is_null"
        )
    {
        return DataOperation::Move;
    }
    DataOperation::Unknown
}

fn decode(bytes: &[u8], pos: usize, base: u64) -> Result<Instruction, String> {
    let mut r = Reader::new(bytes, pos);
    let opcode = r.u8()?;
    match opcode {
        0xFB | 0xFC | 0xFD | 0xFE => decode_prefixed(&mut r, opcode, pos, base),
        _ => decode_core(&mut r, opcode, pos, base),
    }
}

fn decode_core(
    r: &mut Reader<'_>,
    opcode: u8,
    pos: usize,
    base: u64,
) -> Result<Instruction, String> {
    let mnemonic = CORE_NAMES[opcode as usize];
    if mnemonic.is_empty() {
        return Err(format!("unknown wasm opcode 0x{opcode:02x}"));
    }
    let mut b = Builder::new(mnemonic);

    match opcode {
        0x00 => {
            b = b.flow(ControlFlow::Trap).flag(InstructionFlags::TRAP);
        }
        0x01 | 0x05 | 0x0b | 0x19 => {}
        0x02 | 0x03 | 0x06 => {
            b = blocktype(b, r)?;
        }
        0x04 => {
            b = blocktype(b, r)?
                .flow(ControlFlow::Branch {
                    target: Target::Unknown,
                    condition: Condition::Conditional,
                })
                .flag(InstructionFlags::BRANCH.union(InstructionFlags::CONDITIONAL));
        }
        0x1f => {
            b = blocktype(b, r)?;
            let count = r.vec_len()?;
            for _ in 0..count {
                let kind = r.u8()?;
                match kind {
                    0x00 | 0x01 => {
                        let _tag = r.u32()?;
                        let _label = r.u32()?;
                    }
                    0x02 | 0x03 => {
                        let _label = r.u32()?;
                    }
                    other => return Err(format!("unknown wasm catch kind 0x{other:02x}")),
                }
            }
        }
        0x07 => {
            b = b.index(r.u32()?);
        }
        0x08 => {
            b = b
                .index(r.u32()?)
                .flow(ControlFlow::Trap)
                .flag(InstructionFlags::TRAP);
        }
        0x09 => {
            b = b
                .index(r.u32()?)
                .flow(ControlFlow::Trap)
                .flag(InstructionFlags::TRAP);
        }
        0x0a => {
            b = b.flow(ControlFlow::Trap).flag(InstructionFlags::TRAP);
        }
        0x0c => {
            b = b
                .index(r.u32()?)
                .flow(ControlFlow::Branch {
                    target: Target::Unknown,
                    condition: Condition::Always,
                })
                .flag(InstructionFlags::BRANCH);
        }
        0x0d => {
            b = b
                .index(r.u32()?)
                .flow(ControlFlow::Branch {
                    target: Target::Unknown,
                    condition: Condition::Conditional,
                })
                .flag(InstructionFlags::BRANCH.union(InstructionFlags::CONDITIONAL));
        }
        0x0e => {
            let count = r.vec_len()?;
            for _ in 0..count {
                b = b.index(r.u32()?);
            }
            b = b.index(r.u32()?);
            b = b
                .flow(ControlFlow::IndirectBranch {
                    target: Target::Unknown,
                })
                .flag(InstructionFlags::BRANCH);
        }
        0x0f => {
            b = b.flow(ControlFlow::Return).flag(InstructionFlags::RETURN);
        }
        0x10 | 0x12 => {
            let index = r.u32()?;
            b = b
                .metadata(MetadataKind::Method, index)
                .flow(ControlFlow::Call {
                    target: Target::Unknown,
                })
                .flag(
                    InstructionFlags::CALL
                        .union(InstructionFlags::STACK_OPERATION)
                        .union(if opcode == 0x12 {
                            InstructionFlags::RETURN
                        } else {
                            InstructionFlags::NONE
                        }),
                );
        }
        0x11 | 0x13 => {
            let type_index = r.u32()?;
            let table_index = r.u32()?;
            b = b.index(type_index).index(table_index);
            b = b
                .flow(ControlFlow::Call {
                    target: Target::Indirect,
                })
                .flag(InstructionFlags::CALL.union(InstructionFlags::STACK_OPERATION));
        }
        0x14 | 0x15 => {
            let type_index = r.u32()?;
            b = b.index(type_index);
            b = b
                .flow(ControlFlow::Call {
                    target: Target::Indirect,
                })
                .flag(InstructionFlags::CALL.union(InstructionFlags::STACK_OPERATION));
        }
        0x18 => {
            b = b
                .index(r.u32()?)
                .flow(ControlFlow::Branch {
                    target: Target::Unknown,
                    condition: Condition::Always,
                })
                .flag(InstructionFlags::BRANCH);
        }
        0x1a => {
            b = b.flag(InstructionFlags::STACK_OPERATION);
        }
        0x1b => {
            b = b.flag(InstructionFlags::STACK_OPERATION);
        }
        0x1c => {
            let count = r.vec_len()?;
            for _ in 0..count {
                let code = r.u8()?;
                b = b.push(
                    Operand::Immediate(Immediate::new(code as i128, 8, false)),
                    OperandAccess::READ,
                    valtype_name(code)
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("0x{code:02x}")),
                );
            }
            b = b.flag(InstructionFlags::STACK_OPERATION);
        }
        0x20 | 0x21 | 0x22 => {
            let access = match opcode {
                0x20 => OperandAccess::READ,
                0x21 => OperandAccess::WRITE,
                _ => OperandAccess::READ_WRITE,
            };
            b = b
                .local(r.u32()?, access)
                .flag(InstructionFlags::STACK_OPERATION);
        }
        0x23 | 0x24 => {
            let access = if opcode == 0x23 {
                OperandAccess::READ
            } else {
                OperandAccess::WRITE
            };
            let index = r.u32()?;
            b = b
                .push(
                    Operand::Immediate(Immediate::new(index as i128, 32, false)),
                    access,
                    index.to_string(),
                )
                .flag(InstructionFlags::STACK_OPERATION);
        }
        0x25 | 0x26 => {
            b = b
                .index(r.u32()?)
                .flag(InstructionFlags::STACK_OPERATION);
        }
        0x28..=0x3e => {
            let (align, offset) = memarg(r)?;
            let write = opcode >= 0x36;
            b = b.memory(offset, align, write).flag(InstructionFlags::STACK_OPERATION);
        }
        0x3f | 0x40 => {
            b = b
                .index(r.u32()?)
                .flag(InstructionFlags::STACK_OPERATION);
        }
        0x41 => {
            b = b.signed(r.s32()?, 32).flag(InstructionFlags::STACK_OPERATION);
        }
        0x42 => {
            b = b.signed(r.s64()?, 64).flag(InstructionFlags::STACK_OPERATION);
        }
        0x43 => {
            let raw = r.bytes(4)?;
            let bits = u32::from_le_bytes(raw.try_into().unwrap_or([0; 4]));
            b = b
                .raw_bytes(raw, format!("0x{bits:08X}"))
                .flag(InstructionFlags::STACK_OPERATION.union(InstructionFlags::FLOATING_POINT));
        }
        0x44 => {
            let raw = r.bytes(8)?;
            let bits = u64::from_le_bytes(raw.try_into().unwrap_or([0; 8]));
            b = b
                .raw_bytes(raw, format!("0x{bits:016X}"))
                .flag(InstructionFlags::STACK_OPERATION.union(InstructionFlags::FLOATING_POINT));
        }
        0x45..=0xc4 => {
            b = b.flag(InstructionFlags::STACK_OPERATION);
            if is_float_opcode(opcode) {
                b = b.flag(InstructionFlags::FLOATING_POINT);
            }
        }
        0xd0 => {
            let heap = r.s33()?;
            b = b
                .signed(heap, 33)
                .flag(InstructionFlags::STACK_OPERATION);
            if let Some(last) = b.parts.last_mut() {
                *last = heaptype_name(heap);
            }
        }
        0xd1 | 0xd3 | 0xd4 => {
            b = b.flag(InstructionFlags::STACK_OPERATION);
        }
        0xd2 => {
            let index = r.u32()?;
            b = b
                .metadata(MetadataKind::Method, index)
                .flag(InstructionFlags::STACK_OPERATION);
        }
        0xd5 | 0xd6 => {
            b = b
                .index(r.u32()?)
                .flow(ControlFlow::Branch {
                    target: Target::Unknown,
                    condition: Condition::Conditional,
                })
                .flag(
                    InstructionFlags::BRANCH
                        .union(InstructionFlags::CONDITIONAL)
                        .union(InstructionFlags::STACK_OPERATION),
                );
        }
        _ => return Err(format!("unsupported wasm opcode 0x{opcode:02x}")),
    }
    let size = r.pos - pos;
    Ok(b.finish(opcode, None, None, pos, size, base))
}

fn decode_prefixed(
    r: &mut Reader<'_>,
    prefix: u8,
    pos: usize,
    base: u64,
) -> Result<Instruction, String> {
    let sub = r.u32()?;
    let mnemonic = match prefix {
        0xFB => gc_name(sub),
        0xFC => FC_NAMES.get(sub as usize).copied().filter(|name| !name.is_empty()),
        0xFD => FD_NAMES.get(sub as usize).copied().filter(|name| !name.is_empty()),
        0xFE => FE_NAMES.get(sub as usize).copied().filter(|name| !name.is_empty()),
        _ => None,
    }
    .ok_or_else(|| format!("unknown wasm opcode 0x{prefix:02X} 0x{sub:x}"))?;
    let mut b = Builder::new(mnemonic);

    match prefix {
        0xFB => b = decode_gc(b, sub, r)?,
        0xFC => b = decode_fc(b, sub, r)?,
        0xFD => b = decode_simd(b, sub, r)?,
        0xFE => b = decode_atomic(b, sub, r)?,
        _ => {}
    }

    let size = r.pos - pos;
    Ok(b.finish(prefix, Some(prefix), Some(sub), pos, size, base))
}

fn decode_fc(mut b: Builder, sub: u32, r: &mut Reader<'_>) -> Result<Builder, String> {
    match sub {
        0..=7 => {
            b = b
                .flag(InstructionFlags::STACK_OPERATION.union(InstructionFlags::FLOATING_POINT));
        }
        8 => {
            let data = r.u32()?;
            let memory = r.u32()?;
            b = b
                .index(data)
                .index(memory)
                .flag(InstructionFlags::MEMORY_ACCESS.union(InstructionFlags::STACK_OPERATION));
        }
        9 => {
            b = b.index(r.u32()?);
        }
        10 => {
            let dst = r.u32()?;
            let src = r.u32()?;
            b = b
                .index(dst)
                .index(src)
                .flag(InstructionFlags::MEMORY_ACCESS.union(InstructionFlags::STACK_OPERATION));
        }
        11 => {
            b = b
                .index(r.u32()?)
                .flag(InstructionFlags::MEMORY_ACCESS.union(InstructionFlags::STACK_OPERATION));
        }
        12 => {
            let elem = r.u32()?;
            let table = r.u32()?;
            b = b.index(elem).index(table).flag(InstructionFlags::STACK_OPERATION);
        }
        13 => {
            b = b.index(r.u32()?);
        }
        14 => {
            let dst = r.u32()?;
            let src = r.u32()?;
            b = b.index(dst).index(src).flag(InstructionFlags::STACK_OPERATION);
        }
        15..=17 | 19..=22 => {
            if let Some(index) = (15..=17).contains(&sub).then(|| r.u32()).transpose()? {
                b = b.index(index);
            }
            b = b.flag(InstructionFlags::STACK_OPERATION);
        }
        _ => {}
    }
    Ok(b)
}

fn decode_simd(mut b: Builder, sub: u32, r: &mut Reader<'_>) -> Result<Builder, String> {
    b = b.flag(InstructionFlags::SIMD.union(InstructionFlags::STACK_OPERATION));
    match sub {
        0x00..=0x0b | 0x5c | 0x5d => {
            let (align, offset) = memarg(r)?;
            let write = sub == 0x0b;
            b = b.memory(offset, align, write);
        }
        0x0c => {
            let raw = r.bytes(16)?;
            let text = raw
                .iter()
                .map(|byte| format!("{byte:02X}"))
                .collect::<String>();
            b = b.raw_bytes(raw, format!("0x{text}"));
        }
        0x0d => {
            let lanes = r.bytes(16)?;
            let text = lanes
                .iter()
                .map(|lane| lane.to_string())
                .collect::<Vec<_>>()
                .join(" ");
            b = b.raw_bytes(lanes, text);
        }
        0x15..=0x22 => {
            let lane = r.u8()?;
            b = b.push(
                Operand::Immediate(Immediate::new(lane as i128, 8, false)),
                OperandAccess::READ,
                lane.to_string(),
            );
        }
        0x54..=0x5b => {
            let (align, offset) = memarg(r)?;
            let lane = r.u8()?;
            let write = sub >= 0x58;
            b = b.memory(offset, align, write);
            b = b.push(
                Operand::Immediate(Immediate::new(lane as i128, 8, false)),
                OperandAccess::READ,
                lane.to_string(),
            );
        }
        _ => {}
    }
    Ok(b)
}

fn decode_atomic(mut b: Builder, sub: u32, r: &mut Reader<'_>) -> Result<Builder, String> {
    b = b.flag(InstructionFlags::ATOMIC.union(InstructionFlags::STACK_OPERATION));
    match sub {
        0x03 => {
            let flags = r.u8()?;
            b = b.push(
                Operand::Immediate(Immediate::new(flags as i128, 8, false)),
                OperandAccess::READ,
                flags.to_string(),
            );
        }
        0x00..=0x02 | 0x10..=0x4e => {
            let (align, offset) = memarg(r)?;
            let access = if (0x17..=0x1d).contains(&sub) {
                OperandAccess::WRITE
            } else if sub >= 0x1e {
                OperandAccess::READ_WRITE
            } else {
                OperandAccess::READ
            };
            let memory = Memory::new(AddressingMode::BaseDisplacement).displacement(offset as i64);
            b.operands.push(OperandEntry::explicit(Operand::Memory(memory), access));
            let alignment = 1u64.checked_shl(align.min(63)).unwrap_or(u64::MAX);
            b.parts.push(format!("offset={offset} align={alignment}"));
            b.flags = b.flags.union(InstructionFlags::MEMORY_ACCESS);
        }
        _ => {}
    }
    Ok(b)
}

fn decode_gc(mut b: Builder, sub: u32, r: &mut Reader<'_>) -> Result<Builder, String> {
    b = b.flag(InstructionFlags::STACK_OPERATION);
    match sub {
        0x00 | 0x01 | 0x06 | 0x07 | 0x0b..=0x0e | 0x10 => {
            b = b.index(r.u32()?);
        }
        0x02..=0x05 | 0x08 | 0x09 | 0x0a | 0x11..=0x13 => {
            let type_index = r.u32()?;
            let second = r.u32()?;
            b = b.index(type_index).index(second);
        }
        0x0f => {}
        0x14..=0x17 => {
            let heap = r.s33()?;
            b = b.signed(heap, 33);
            if let Some(last) = b.parts.last_mut() {
                *last = heaptype_name(heap);
            }
        }
        0x18 | 0x19 => {
            let flags = r.u8()?;
            let label = r.u32()?;
            let first = r.s33()?;
            let second = r.s33()?;
            b = b
                .push(
                    Operand::Immediate(Immediate::new(flags as i128, 8, false)),
                    OperandAccess::READ,
                    flags.to_string(),
                )
                .index(label)
                .signed(first, 33)
                .signed(second, 33);
        }
        0x1a | 0x1b | 0x1c | 0x1d | 0x1e => {}
        _ => return Err(format!("unsupported wasm GC opcode 0xfb 0x{sub:x}")),
    }
    Ok(b)
}

fn gc_name(sub: u32) -> Option<&'static str> {
    Some(match sub {
        0x00 => "struct.new",
        0x01 => "struct.new_default",
        0x02 => "struct.get",
        0x03 => "struct.get_s",
        0x04 => "struct.get_u",
        0x05 => "struct.set",
        0x06 => "array.new",
        0x07 => "array.new_default",
        0x08 => "array.new_fixed",
        0x09 => "array.new_data",
        0x0a => "array.new_elem",
        0x0b => "array.get",
        0x0c => "array.get_s",
        0x0d => "array.get_u",
        0x0e => "array.set",
        0x0f => "array.len",
        0x10 => "array.fill",
        0x11 => "array.copy",
        0x12 => "array.init_data",
        0x13 => "array.init_elem",
        0x14 => "ref.test",
        0x15 => "ref.test_null",
        0x16 => "ref.cast",
        0x17 => "ref.cast_null",
        0x18 => "br_on_cast",
        0x19 => "br_on_cast_fail",
        0x1a => "any.convert_extern",
        0x1b => "extern.convert_any",
        0x1c => "ref.i31",
        0x1d => "i31.get_s",
        0x1e => "i31.get_u",
        _ => return None,
    })
}

fn blocktype(b: Builder, r: &mut Reader<'_>) -> Result<Builder, String> {
    let value = r.s33()?;
    if value == -64 {
        return Ok(b);
    }
    let text = match value {
        -1 | -2 | -3 | -4 | -5 | -16 | -17 => valtype_name((value & 0x7F) as u8)
            .map(str::to_string)
            .unwrap_or_else(|| value.to_string()),
        _ if value >= 0 => value.to_string(),
        _ => format!("type({value})"),
    };
    Ok(b.signed(value, 33))
        .map(|b| {
            let last = b.parts.len().saturating_sub(1);
            let mut b = b;
            if let Some(part) = b.parts.get_mut(last) {
                *part = text;
            }
            b
        })
}

fn memarg(r: &mut Reader<'_>) -> Result<(u32, u32), String> {
    let align = r.u32()?;
    let offset = r.u32()?;
    Ok((align, offset))
}

fn valtype_name(code: u8) -> Option<&'static str> {
    Some(match code {
        0x7F => "i32",
        0x7E => "i64",
        0x7D => "f32",
        0x7C => "f64",
        0x7B => "v128",
        0x70 => "funcref",
        0x6F => "externref",
        0x6E => "anyref",
        0x6D => "eqref",
        0x6C => "i31ref",
        0x6B => "structref",
        0x6A => "arrayref",
        0x69 => "exnref",
        _ => return None,
    })
}

fn heaptype_name(value: i64) -> String {
    match value {
        0x7F => "i32".into(),
        0x7E => "i64".into(),
        0x7D => "f32".into(),
        0x7C => "f64".into(),
        0x7B => "v128".into(),
        0x70 => "funcref".into(),
        0x6F => "externref".into(),
        0x6E => "anyref".into(),
        0x6D => "eqref".into(),
        0x6C => "i31ref".into(),
        0x6B => "structref".into(),
        0x6A => "arrayref".into(),
        0x69 => "exnref".into(),
        0x68 => "nofuncref".into(),
        0x67 => "noexternref".into(),
        0x66 => "none".into(),
        0x65 => "noexn".into(),
        other if other >= 0 => other.to_string(),
        other => format!("heaptype({other})"),
    }
}

fn is_float_opcode(opcode: u8) -> bool {
    matches!(
        opcode,
        0x43 | 0x44 | 0x5b..=0x66 | 0x8b..=0xbf
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decoded(bytes: &[u8]) -> Vec<Instruction> {
        disassemble(bytes, Address::FileOffset(0x40), 64).expect("wasm decode")
    }

    fn text(insn: &Instruction) -> String {
        crate::syntax(insn).map(str::to_string).unwrap_or_else(|| insn.mnemonic.to_string())
    }

    fn texts(bytes: &[u8]) -> Vec<String> {
        decoded(bytes).iter().map(text).collect()
    }

    #[test]
    fn decodes_core_instructions_with_immediates() {
        // i32.const -1; i64.const 300; local.get 3; i32.add; end
        let bytes = [
            0x41, 0x7F, 0x42, 0xAC, 0x02, 0x20, 0x03, 0x6A, 0x0B,
        ];
        let insns = decoded(&bytes);
        assert_eq!(
            insns.iter().map(|i| i.size as usize).collect::<Vec<_>>(),
            vec![2, 3, 2, 1, 1]
        );
        let text = texts(&bytes);
        assert_eq!(
            text,
            vec!["i32.const -1", "i64.const 300", "local.get 3", "i32.add", "end"]
        );
        assert!(insns.iter().all(|i| i.iset == InstructionSet::Wasm));
        assert_eq!(insns[0].address, Address::FileOffset(0x40));
        assert_eq!(insns[3].address, Address::FileOffset(0x47));
        assert!(insns[3].flags.contains(InstructionFlags::STACK_OPERATION));
        assert!(insns[3].flags.contains(InstructionFlags::FLOATING_POINT) == false);
        let Some(ArchExtension::Wasm(ext)) = insns[0].extensions.first() else {
            panic!("missing wasm extension");
        };
        assert_eq!(ext.opcode, 0x41);
        assert_eq!(ext.prefix, None);
    }

    #[test]
    fn decodes_control_flow_and_calls() {
        // block (result i32); i32.const 7; br_if 0; call 2; return; end
        let bytes = [
            0x02, 0x7F, 0x41, 0x07, 0x0D, 0x00, 0x10, 0x02, 0x0F, 0x0B,
        ];
        let insns = decoded(&bytes);
        assert_eq!(insns.len(), 6);
        assert!(matches!(insns[0].control_flow, ControlFlow::Sequential));
        assert!(matches!(
            insns[2].control_flow,
            ControlFlow::Branch {
                condition: Condition::Conditional,
                ..
            }
        ));
        assert!(insns[2].flags.contains(InstructionFlags::BRANCH));
        assert!(matches!(
            insns[3].control_flow,
            ControlFlow::Call {
                target: Target::Unknown
            }
        ));
        assert!(matches!(
            insns[3].operands.first().map(|entry| &entry.operand),
            Some(Operand::MetadataRef(meta))
                if meta.kind == MetadataKind::Method && meta.token == 2
        ));
        assert_eq!(text(&insns[3]), "call #2");
        assert!(matches!(insns[4].control_flow, ControlFlow::Return));
        assert!(insns[4].flags.contains(InstructionFlags::RETURN));
    }

    #[test]
    fn decodes_memory_bulk_and_simd_prefixes() {
        // i32.load offset=16 align=4; i32.store offset=0 align=4
        // memory.copy 0 0; i32.trunc_sat_f32_s; v128.const 16 bytes; i8x16.shuffle
        // atomic.fence 0
        let mut bytes = vec![
            0x28, 0x02, 0x10, 0x36, 0x02, 0x00, 0xFC, 0x0A, 0x00, 0x00, 0xFC, 0x00, 0xFD, 0x0C,
        ];
        bytes.extend_from_slice(&[0u8; 16]);
        bytes.extend_from_slice(&[0xFD, 0x0D]);
        bytes.extend_from_slice(&(0u8..16).collect::<Vec<_>>());
        bytes.extend_from_slice(&[0xFE, 0x03, 0x00]);
        let insns = decoded(&bytes);
        assert_eq!(insns.len(), 7);
        assert_eq!(insns[0].size, 3);
        assert_eq!(text(&insns[0]), "i32.load offset=16 align=4");
        assert!(insns[0].flags.contains(InstructionFlags::MEMORY_ACCESS));
        assert!(matches!(
            insns[0].operands.first().map(|entry| &entry.operand),
            Some(Operand::Memory(mem)) if mem.displacement == 16
        ));
        assert_eq!(text(&insns[1]), "i32.store offset=0 align=4");
        assert_eq!(text(&insns[2]), "memory.copy 0, 0");
        assert_eq!(text(&insns[3]), "i32.trunc_sat_f32_s");
        assert!(insns[4].flags.contains(InstructionFlags::SIMD));
        assert_eq!(insns[4].size, 18);
        assert_eq!(insns[5].size, 18);
        assert!(insns[6].flags.contains(InstructionFlags::ATOMIC));
        let Some(ArchExtension::Wasm(ext)) = insns[2].extensions.first() else {
            panic!("missing prefixed extension");
        };
        assert_eq!(ext.prefix, Some(0xFC));
        assert_eq!(ext.sub_opcode, Some(0x0A));
    }

    #[test]
    fn unknown_opcode_emits_illegal_byte_and_keeps_synchronization() {
        let bytes = [0xFF, 0x01];
        let insns = decoded(&bytes);
        assert_eq!(insns.len(), 2);
        assert!(insns[0].flags.contains(InstructionFlags::ILLEGAL));
        assert!(matches!(insns[0].control_flow, ControlFlow::Trap));
        assert_eq!(text(&insns[0]), ".byte 0xFF");
        assert_eq!(text(&insns[1]), "nop");
    }

    #[test]
    fn truncated_immediate_falls_back_to_illegal_byte() {
        let insns = decoded(&[0x41, 0x80]);
        assert_eq!(insns.len(), 2);
        assert!(insns[0].flags.contains(InstructionFlags::ILLEGAL));
        assert_eq!(insns[0].size, 1);
    }

    #[test]
    fn analysis_consumes_wasm_common_model_facts() {
        // i32.const 1; i32.const 2; i32.add; drop; end
        let bytes = [0x41, 0x01, 0x41, 0x02, 0x6A, 0x1A, 0x0B];
        let insns = decoded(&bytes);
        assert!(insns.iter().filter(|insn| insn.flags.contains(InstructionFlags::STACK_OPERATION)).count() >= 4);
        assert!(insns.iter().all(|insn| insn.iset == InstructionSet::Wasm));
    }
}
