//! WebAssembly instruction builder and operation classification.

use super::*;

pub(super) struct Builder {
    pub(super) mnemonic: &'static str,
    pub(super) operands: Vec<OperandEntry>,
    pub(super) parts: Vec<String>,
    pub(super) flags: InstructionFlags,
    pub(super) control_flow: ControlFlow,
}

impl Builder {
    pub(super) fn new(mnemonic: &'static str) -> Self {
        Self {
            mnemonic,
            operands: Vec::new(),
            parts: Vec::new(),
            flags: InstructionFlags::NONE,
            control_flow: ControlFlow::Sequential,
        }
    }

    pub(super) fn flag(mut self, flag: InstructionFlags) -> Self {
        self.flags = self.flags.union(flag);
        self
    }

    pub(super) fn flow(mut self, flow: ControlFlow) -> Self {
        self.control_flow = flow;
        self
    }

    pub(super) fn push(mut self, operand: Operand, access: OperandAccess, text: String) -> Self {
        self.operands
            .push(OperandEntry::explicit(operand, access));
        self.parts.push(text);
        self
    }

    pub(super) fn index(self, value: u32) -> Self {
        self.push(
            Operand::Immediate(Immediate::new(value as i128, 32, false)),
            OperandAccess::READ,
            value.to_string(),
        )
    }

    pub(super) fn signed(self, value: i64, width: u16) -> Self {
        self.push(
            Operand::Immediate(Immediate::new(value as i128, width, true)),
            OperandAccess::READ,
            value.to_string(),
        )
    }

    pub(super) fn metadata(self, kind: MetadataKind, token: u32) -> Self {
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

    pub(super) fn local(self, index: u32, access: OperandAccess) -> Self {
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

    pub(super) fn memory(mut self, offset: u32, align: u32, write: bool) -> Self {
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

    pub(super) fn raw_bytes(self, bytes: &[u8], text: String) -> Self {
        let operand = Operand::Immediate(Immediate::bytes(bytes.to_vec()));
        self.push(operand, OperandAccess::READ, text)
    }

    pub(super) fn finish(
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
