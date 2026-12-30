use std::sync::Arc;

use super::analysis::*;
use super::*;

fn reg(
    iset: InstructionSet,
    class: RegisterClass,
    index: u16,
    width: u16,
) -> Register {
    Register::new(iset, class, index, width)
}

#[test]
fn address_kinds_are_distinct() {
    assert_ne!(Address::FileOffset(0x10), Address::Virtual(0x10));
    assert_ne!(Address::MethodOffset(0x10), Address::Virtual(0x10));
    assert_eq!(Address::Virtual(0x1000).as_u64(), Some(0x1000));
    assert_eq!(Address::MethodOffset(4).as_u64(), None);
}

#[test]
fn represents_x86_simd_masking_memory_and_partial_register() {
    // vaddps zmm0 {k1}{z}, zmm1, [rax + rbx*4 - 0x20]
    let rax = reg(InstructionSet::X86_64, RegisterClass::GeneralPurpose, 0, 64);
    let rbx = reg(InstructionSet::X86_64, RegisterClass::GeneralPurpose, 3, 64);
    let zmm0 = reg(InstructionSet::X86_64, RegisterClass::Simd, 0, 512);
    let zmm1 = reg(InstructionSet::X86_64, RegisterClass::Simd, 1, 512);
    let mut mem = Memory::new(AddressingMode::ScaledIndex)
        .base(rax.clone())
        .index(rbx.clone(), 4)
        .displacement(-0x20);
    mem.extension = Some(1);

    let insn = Instruction::new(
        Address::Virtual(0x401000),
        6,
        InstructionSet::X86_64,
        "vaddps",
        0,
    )
    .with_flags(InstructionFlags::SIMD.union(InstructionFlags::MEMORY_ACCESS))
    .with_operand(OperandEntry::explicit(
        Operand::Register(zmm0),
        OperandAccess::WRITE,
    ))
    .with_operand(OperandEntry::explicit(
        Operand::Register(zmm1),
        OperandAccess::READ,
    ))
    .with_operand(OperandEntry::explicit(
        Operand::Memory(mem),
        OperandAccess::READ,
    ))
    .with_extension(ArchExtension::X86(X86Extension {
        prefixes: vec![0x62, 0xF1, 0x7C, 0x49],
        rex: None,
        vex: Some(Arc::from([0x62u8, 0xF1, 0x7C, 0x49])),
        mask_register: Some(1),
        zeroing: true,
        operand_size: Some(512),
        address_size: Some(64),
        lock: false,
        rep: false,
        repne: false,
    }));
    assert_eq!(insn.size, 6);
    assert!(insn.flags.contains(InstructionFlags::SIMD));
    assert!(insn.reads_memory());
    let Some(ArchExtension::X86(x86)) = insn.extensions.first() else {
        panic!("missing x86 extension");
    };
    assert_eq!(x86.mask_register, Some(1));
    assert!(x86.zeroing);
    assert_eq!(insn.operands.len(), 3);

    // Partial register view: AH aliases RAX bits 8..16.
    let ah = reg(InstructionSet::X86_64, RegisterClass::GeneralPurpose, 4, 8)
        .partial(8, 8, 0);
    assert_eq!(ah.alias_of, Some(0));
    assert_eq!(ah.bit_offset, 8);
    assert_eq!(ah.width, 8);
    assert_eq!(rax.width, 64);
}

#[test]
fn represents_x86_implicit_operands_and_call() {
    // mul rbx: implicit RAX read, RDX:RAX write
    let rax = reg(InstructionSet::X86_64, RegisterClass::GeneralPurpose, 0, 64);
    let rbx = reg(InstructionSet::X86_64, RegisterClass::GeneralPurpose, 3, 64);
    let rdx = reg(InstructionSet::X86_64, RegisterClass::GeneralPurpose, 2, 64);
    let insn = Instruction::new(
        Address::Virtual(0x401010),
        3,
        InstructionSet::X86_64,
        "mul",
        0,
    )
    .with_flags(InstructionFlags::SET_FLAGS)
    .with_operand(OperandEntry::explicit(
        Operand::Register(rbx.clone()),
        OperandAccess::READ,
    ))
    .with_operand(OperandEntry::implicit(
        Operand::Register(rax.clone()),
        OperandAccess::READ_WRITE,
    ))
    .with_operand(OperandEntry::implicit(
        Operand::Register(rdx.clone()),
        OperandAccess::WRITE,
    ));
    let effects = register_effects(&insn);
    assert!(effects.reads.contains(&rbx));
    assert!(effects.read_writes.contains(&rax));
    assert!(effects.writes.contains(&rdx));

    // call rax (indirect call)
    let call = Instruction::new(
        Address::Virtual(0x401013),
        2,
        InstructionSet::X86_64,
        "call",
        3,
    )
    .with_flags(InstructionFlags::CALL)
    .with_control_flow(ControlFlow::Call {
        target: Target::Indirect,
    })
    .with_operand(OperandEntry::explicit(
        Operand::Register(rax.clone()),
        OperandAccess::READ,
    ));
    let flow = flow_effects(&call).unwrap();
    assert!(flow.is_call);
    assert!(flow.is_indirect);
    assert!(flow.fallthrough);
}

#[test]
fn represents_aarch64_condition_simd_and_pre_post_indexing() {
    // ldr q0, [x1, #16]!  (pre-indexed), condition AL, SIMD 128/8
    let x1 = reg(InstructionSet::AArch64, RegisterClass::GeneralPurpose, 1, 64);
    let q0 = reg(InstructionSet::AArch64, RegisterClass::Simd, 0, 128);
    let mut mem = Memory::new(AddressingMode::PreIndexed)
        .base(x1.clone())
        .displacement(16);
    mem.extension = Some(7);
    let insn = Instruction::new(
        Address::Virtual(0x1000),
        4,
        InstructionSet::AArch64,
        "ldr",
        0x40,
    )
    .with_flags(InstructionFlags::SIMD.union(InstructionFlags::MEMORY_ACCESS))
    .with_operand(OperandEntry::explicit(
        Operand::Register(q0),
        OperandAccess::WRITE,
    ))
    .with_operand(OperandEntry::explicit(
        Operand::Memory(mem),
        OperandAccess::READ,
    ))
    .with_operand(OperandEntry::implicit(
        Operand::Register(x1.clone()),
        OperandAccess::WRITE,
    ))
    .with_extension(ArchExtension::Arm(ArmExtension {
        condition: Some(ArmCondition::Al),
        set_flags: false,
        simd: Some(SimdInfo {
            width: 128,
            element_bits: 8,
            lanes: Some(16),
            arrangement: Some(4),
        }),
        encoding_qualifiers: 0x3C00,
        shift: None,
    }));
    let ArchExtension::Arm(arm) = &insn.extensions[0] else {
        panic!("missing arm extension");
    };
    assert_eq!(arm.condition, Some(ArmCondition::Al));
    assert_eq!(arm.simd.as_ref().unwrap().lanes, Some(16));
    let effects = memory_effects(&insn);
    assert_eq!(effects.reads.len(), 1);
    assert_eq!(effects.reads[0].mode.clone(), AddressingMode::PreIndexed);
    assert!(effects.reads[0].base.clone().unwrap().class == RegisterClass::GeneralPurpose);
}

#[test]
fn represents_riscv_compressed_and_scaled_memory() {
    // c.ld a0, 8(a1) compressed; plus vector extension detail
    let a0 = reg(InstructionSet::RiscV64, RegisterClass::GeneralPurpose, 10, 64);
    let a1 = reg(InstructionSet::RiscV64, RegisterClass::GeneralPurpose, 11, 64);
    let mem = Memory::new(AddressingMode::BaseDisplacement)
        .base(a1)
        .displacement(8);
    let insn = Instruction::new(
        Address::Virtual(0x2000),
        2,
        InstructionSet::RiscV64,
        "c.ld",
        0x10,
    )
    .with_flags(InstructionFlags::MEMORY_ACCESS)
    .with_operand(OperandEntry::explicit(
        Operand::Register(a0),
        OperandAccess::WRITE,
    ))
    .with_operand(OperandEntry::explicit(
        Operand::Memory(mem),
        OperandAccess::READ,
    ))
    .with_extension(ArchExtension::RiscV(RiscVExtension {
        compressed: true,
        rounding_mode: Some(7),
        vector_lmul: Some(2),
        predicate_mask: None,
        raw_prefix: None,
    }));
    let ArchExtension::RiscV(rv) = &insn.extensions[0] else {
        panic!("missing riscv extension");
    };
    assert!(rv.compressed);
    assert_eq!(rv.vector_lmul, Some(2));
    assert_eq!(insn.size, 2);
}

#[test]
fn represents_clr_stack_metadata_and_call() {
    // call instance void [mscorlib]System.Console::WriteLine(string)
    let metadata = MetadataRef {
        kind: MetadataKind::Method,
        token: 0x0A00000A,
        name: Some(Arc::from("System.Console::WriteLine")),
        owner: Some(Arc::from("mscorlib")),
    };
    let insn = Instruction::new(
        Address::MethodOffset(0x1A),
        5,
        InstructionSet::Clr,
        "call",
        0x20,
    )
    .with_flags(InstructionFlags::CALL.union(InstructionFlags::STACK_OPERATION))
    .with_control_flow(ControlFlow::Call {
        target: Target::Direct(Address::MethodOffset(0x1A)),
    })
    .with_operand(OperandEntry::implicit(
        Operand::StackValue(StackValue {
            slot: 0,
            width: Some(32),
        }),
        OperandAccess::READ,
    ))
    .with_operand(OperandEntry::explicit(
        Operand::MetadataRef(metadata),
        OperandAccess::READ,
    ))
    .with_extension(ArchExtension::Clr(ClrExtension {
        opcode: vec![0x28],
        two_byte: false,
        region: Some(1),
    }));
    assert_eq!(insn.iset.execution_model(), ExecutionModel::StackBased);
    assert!(matches!(
        insn.operands[0].operand,
        Operand::StackValue(_)
    ));
    let flow = flow_effects(&insn).unwrap();
    assert!(flow.is_call);
    assert!(flow.fallthrough);
    let Some(ArchExtension::Clr(clr)) = insn.extensions.first() else {
        panic!("missing clr extension");
    };
    assert_eq!(clr.opcode, vec![0x28]);
    assert!(!clr.two_byte);
}

#[test]
fn represents_jvm_locals_wide_branch_metadata_and_return() {
    // iload_2 / invokevirtual java/lang/Object.toString()Ljava/lang/String;
    let local = LocalVariable {
        index: 2,
        width: Some(32),
        name: Some(Arc::from("this")),
    };
    let iload = Instruction::new(
        Address::MethodOffset(0),
        1,
        InstructionSet::Jvm,
        "iload_2",
        0x100,
    )
    .with_flags(InstructionFlags::STACK_OPERATION)
    .with_operand(OperandEntry::explicit(
        Operand::LocalVariable(local.clone()),
        OperandAccess::READ,
    ))
    .with_operand(OperandEntry::implicit(
        Operand::StackValue(StackValue {
            slot: 0,
            width: Some(32),
        }),
        OperandAccess::WRITE,
    ))
    .with_extension(ArchExtension::Jvm(JvmExtension {
        opcode: 0x1C,
        wide: false,
        wide_branch: false,
        constant_tag: None,
    }));
    assert_eq!(iload.iset.execution_model(), ExecutionModel::StackBased);
    assert_eq!(iload.operands.len(), 2);

    // invokevirtual #42
    let invoke = Instruction::new(
        Address::MethodOffset(1),
        3,
        InstructionSet::Jvm,
        "invokevirtual",
        0x101,
    )
    .with_flags(InstructionFlags::CALL.union(InstructionFlags::STACK_OPERATION))
    .with_control_flow(ControlFlow::Call {
        target: Target::Unknown,
    })
    .with_operand(OperandEntry::explicit(
        Operand::MetadataRef(MetadataRef {
            kind: MetadataKind::Method,
            token: 42,
            name: Some(Arc::from("java/lang/Object.toString")),
            owner: Some(Arc::from("java/lang/Object")),
        }),
        OperandAccess::READ,
    ))
    .with_operand(OperandEntry::implicit(
        Operand::StackValue(StackValue {
            slot: 0,
            width: Some(32),
        }),
        OperandAccess::READ,
    ))
    .with_extension(ArchExtension::Jvm(JvmExtension {
        opcode: 0xB6,
        wide: false,
        wide_branch: false,
        constant_tag: Some(10),
    }));

    assert!(invoke.is_branch() == false);
    assert!(invoke.control_flow.is_call());

    // goto_w 0x7FFF0000
    let branch = Instruction::new(
        Address::MethodOffset(4),
        5,
        InstructionSet::Jvm,
        "goto_w",
        0x104,
    )
    .with_flags(InstructionFlags::BRANCH)
    .with_control_flow(ControlFlow::Branch {
        target: Target::Direct(Address::MethodOffset(0x1234)),
        condition: Condition::Always,
    })
    .with_extension(ArchExtension::Jvm(JvmExtension {
        opcode: 0xC8,
        wide: false,
        wide_branch: true,
        constant_tag: None,
    }));

    let flow = flow_effects(&branch).unwrap();
    assert!(!flow.fallthrough);
    assert_eq!(
        flow.branch_targets,
        vec![Target::Direct(Address::MethodOffset(0x1234))]
    );

    // return
    let ret = Instruction::new(
        Address::MethodOffset(9),
        1,
        InstructionSet::Jvm,
        "return",
        0x109,
    )
    .with_flags(InstructionFlags::RETURN)
    .with_control_flow(ControlFlow::Return);
    let flow = flow_effects(&ret).unwrap();
    assert!(flow.is_return);
    assert!(!flow.fallthrough);
}

#[test]
fn encodes_bytes_by_reference_without_copying() {
    let source = [0x48u8, 0x89, 0xD8, 0xC3];
    let insn = Instruction::new(
        Address::Virtual(0x100),
        3,
        InstructionSet::X86_64,
        "mov",
        0,
    );
    assert_eq!(insn.raw_bytes(&source), Some(&source[..3]));
    assert_eq!(insn.encoding.bytes, ByteRef::new(0, 3));
    assert_eq!(insn.raw_bytes(&source[..2]), None);
}

#[test]
fn custom_extension_and_operand_preserve_unknown_decoder_detail() {
    let insn = Instruction::new(
        Address::FileOffset(0x50),
        2,
        InstructionSet::Custom(42),
        "weird",
        0x50,
    )
    .with_operand(OperandEntry::explicit(
        Operand::Custom(CustomOperand {
            tag: Arc::from("sve-predicate"),
            payload: Arc::from([1u8, 2, 3]),
        }),
        OperandAccess::READ,
    ))
    .with_extension(ArchExtension::Custom {
        namespace: Arc::from("decoderX"),
        tag: Arc::from("unmapped-modifier"),
        payload: Arc::from([0xAA, 0xBB]),
    });
    assert_eq!(insn.iset, InstructionSet::Custom(42));
    assert_eq!(insn.extensions.len(), 1);
}

#[test]
fn analysis_derives_address_registers_and_stack_delta_without_mnemonics() {
    // push rbp: RSP read-write, memory write, stack delta -8
    let rsp = reg(InstructionSet::X86_64, RegisterClass::StackPointer, 4, 64);
    let rbp = reg(InstructionSet::X86_64, RegisterClass::GeneralPurpose, 5, 64);
    let mem = Memory::new(AddressingMode::StackRelative)
        .base(rsp.clone())
        .displacement(-8);
    let push = Instruction::new(
        Address::Virtual(0x1000),
        1,
        InstructionSet::X86_64,
        "push",
        0,
    )
    .with_flags(InstructionFlags::STACK_OPERATION.union(InstructionFlags::MEMORY_ACCESS))
    .with_operand(OperandEntry::implicit(
        Operand::Register(rsp.clone()),
        OperandAccess::READ_WRITE,
    ))
    .with_operand(OperandEntry::implicit(
        Operand::Memory(mem),
        OperandAccess::WRITE,
    ))
    .with_operand(OperandEntry::explicit(
        Operand::Register(rbp.clone()),
        OperandAccess::READ,
    ));
    let effects = register_effects(&push);
    assert!(effects.read_writes.contains(&rsp));
    assert!(effects.reads.contains(&rbp));
    let mem_effects = memory_effects(&push);
    assert_eq!(mem_effects.writes.len(), 1);
}
#[test]
fn relative_targets_resolve_from_instruction_end() {
    use crate::{Address, Target};
    // Forward and backward relative branches with different lengths.
    assert_eq!(Target::Relative(3).resolve(Address::Virtual(0x1000), 2), Some(Address::Virtual(0x1005)));
    assert_eq!(Target::Relative(-2).resolve(Address::Virtual(0x1000), 2), Some(Address::Virtual(0x1000)));
    assert_eq!(Target::Relative(-8).resolve(Address::Virtual(0x1000), 4), Some(Address::Virtual(0xFFC)));
    assert_eq!(Target::Relative(0).resolve(Address::FileOffset(0x20), 5), Some(Address::FileOffset(0x25)));
    assert_eq!(Target::Relative(4).resolve(Address::MethodOffset(0x10), 2), Some(Address::MethodOffset(0x16)));
    assert_eq!(Target::Relative(-0x20).resolve(Address::MethodOffset(0x10), 1), None);
    assert_eq!(Target::Direct(Address::Virtual(0x2000)).resolve(Address::Virtual(0x1000), 7), Some(Address::Virtual(0x2000)));
    assert_eq!(Target::Indirect.resolve(Address::Virtual(0x1000), 7), None);
    let mut insn = Instruction::new(Address::Virtual(0x1000), 5, InstructionSet::X86_64, "jmp", 0);
    insn.control_flow = ControlFlow::Branch {
        target: Target::Relative(0x20),
        condition: Condition::Always,
    };
    assert_eq!(insn.resolved_target(Target::Relative(0x20)), Some(Address::Virtual(0x1025)));
}
