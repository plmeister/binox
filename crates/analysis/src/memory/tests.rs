//! Regression tests for memory and pointer analysis.

use super::*;
use inst_model::*;
use inst_model::{
    AddressingMode, Condition, ControlFlow, InstructionFlags, InstructionSet, Target,
};

fn reg(
    name: &str,
    class: RegisterClass,
    index: u16,
    width: u16,
    iset: InstructionSet,
) -> Register {
    Register::new(iset, class, index, width).named(name)
}

fn insn(
    address: u64,
    size: u8,
    iset: InstructionSet,
    operation: DataOperation,
) -> Instruction {
    Instruction::new(Address::Virtual(address), size, iset, "op", 0)
        .with_operation(operation)
}

fn entry(operand: Operand, access: OperandAccess) -> inst_model::OperandEntry {
    inst_model::OperandEntry::explicit(operand, access)
}

#[test]
fn resolves_simple_global_references_from_pc_relative_address() {
    let rip = reg(
        "rip",
        RegisterClass::InstructionPointer,
        0,
        64,
        InstructionSet::X86_64,
    );
    let rax = reg("rax", RegisterClass::GeneralPurpose, 0, 64, InstructionSet::X86_64);
    let rbx = reg("rbx", RegisterClass::GeneralPurpose, 3, 64, InstructionSet::X86_64);

    let lea = insn(0x1000, 7, InstructionSet::X86_64, DataOperation::AddressOf)
        .with_operand(entry(Operand::Register(rax.clone()), OperandAccess::WRITE))
        .with_operand(entry(
            Operand::Memory(
                Memory::new(AddressingMode::PcRelative)
                    .base(rip)
                    .displacement(0x100),
            ),
            OperandAccess::ADDRESS_ONLY,
        ));
    let load = insn(0x1007, 4, InstructionSet::X86_64, DataOperation::Move)
        .with_operand(entry(Operand::Register(rbx), OperandAccess::WRITE))
        .with_operand(entry(
            Operand::Memory(
                Memory::new(AddressingMode::BaseDisplacement)
                    .base(rax)
                    .displacement(8),
            ),
            OperandAccess::READ,
        ));
    let ret = insn(0x100B, 1, InstructionSet::X86_64, DataOperation::Unknown)
        .with_control_flow(ControlFlow::Return);

    let analysis = analyze_memory(&[lea, load, ret]);
    let fact = analysis
        .pointers
        .iter()
        .find(|fact| fact.instruction == 0)
        .expect("lea pointer fact");
    assert_eq!(
        fact.value,
        PointerValue {
            target: PointerTarget::Global { address: 0x1107 },
            confidence: Confidence::Proven,
        }
    );
    let reference = analysis
        .references
        .iter()
        .find(|reference| reference.instruction == 1)
        .expect("load reference");
    assert_eq!(
        reference.region,
        MemoryRegion::Global { address: 0x110F }
    );
    assert_eq!(reference.confidence, Confidence::Proven);
}

#[test]
fn tracks_stack_variables_across_frame_pointer_and_rsp() {
    let iset = InstructionSet::X86_64;
    let rsp = reg("rsp", RegisterClass::StackPointer, 4, 64, iset);
    let rbp = reg("rbp", RegisterClass::FramePointer, 5, 64, iset);
    let rax = reg("rax", RegisterClass::GeneralPurpose, 0, 64, iset);
    let rcx = reg("rcx", RegisterClass::GeneralPurpose, 1, 64, iset);

    let push = insn(0x1000, 1, iset, DataOperation::Unknown)
        .with_flags(InstructionFlags::STACK_PUSH)
        .with_flags(InstructionFlags::STACK_OPERATION)
        .with_operand(entry(Operand::Register(rbp.clone()), OperandAccess::READ))
        .with_operand(inst_model::OperandEntry::implicit(
            Operand::Register(rsp.clone()),
            OperandAccess::READ_WRITE,
        ));
    let mov_rbp_rsp = insn(0x1001, 3, iset, DataOperation::Move)
        .with_operand(entry(Operand::Register(rbp.clone()), OperandAccess::WRITE))
        .with_operand(entry(Operand::Register(rsp.clone()), OperandAccess::READ));
    let sub_rsp = insn(0x1004, 4, iset, DataOperation::Subtract)
        .with_flags(InstructionFlags::STACK_POINTER_DECREMENT)
        .with_flags(InstructionFlags::STACK_OPERATION)
        .with_operand(entry(
            Operand::Register(rsp.clone()),
            OperandAccess::READ_WRITE,
        ))
        .with_operand(entry(
            Operand::Immediate(Immediate::new(0x20, 32, false)),
            OperandAccess::READ,
        ));
    let store_local = insn(0x1008, 4, iset, DataOperation::Move)
        .with_flags(InstructionFlags::MEMORY_ACCESS)
        .with_operand(entry(
            Operand::Memory(
                Memory::new(AddressingMode::BaseDisplacement)
                    .base(rbp.clone())
                    .displacement(-8),
            ),
            OperandAccess::WRITE,
        ))
        .with_operand(entry(Operand::Register(rax), OperandAccess::READ));
    let load_local = insn(0x100C, 4, iset, DataOperation::Move)
        .with_flags(InstructionFlags::MEMORY_ACCESS)
        .with_operand(entry(Operand::Register(rcx), OperandAccess::WRITE))
        .with_operand(entry(
            Operand::Memory(
                Memory::new(AddressingMode::BaseDisplacement)
                    .base(rbp)
                    .displacement(-0x10),
            ),
            OperandAccess::READ,
        ));
    let rsp_local = insn(0x1010, 4, iset, DataOperation::Move)
        .with_flags(InstructionFlags::MEMORY_ACCESS)
        .with_operand(entry(
            Operand::Memory(
                Memory::new(AddressingMode::StackRelative)
                    .base(rsp)
                    .displacement(8),
            ),
            OperandAccess::WRITE,
        ))
        .with_operand(entry(
            Operand::Register(reg(
                "rdx",
                RegisterClass::GeneralPurpose,
                2,
                64,
                iset,
            )),
            OperandAccess::READ,
        ));
    let ret = insn(0x1014, 1, iset, DataOperation::Unknown)
        .with_control_flow(ControlFlow::Return);

    let analysis = analyze_memory(&[
        push,
        mov_rbp_rsp,
        sub_rsp,
        store_local,
        load_local,
        rsp_local,
        ret,
    ]);
    assert_eq!(analysis.references.len(), 3);
    assert_eq!(
        analysis.references[0].region,
        MemoryRegion::Stack { offset: -16 }
    );
    assert_eq!(
        analysis.references[1].region,
        MemoryRegion::Stack { offset: -24 }
    );
    assert_eq!(
        analysis.references[2].region,
        MemoryRegion::Stack { offset: -32 }
    );
    assert!(
        analysis
            .references
            .iter()
            .all(|reference| reference.confidence == Confidence::Proven)
    );
}

#[test]
fn identifies_pointer_arithmetic_and_scaled_address_formation() {
    let iset = InstructionSet::X86_64;
    let rip = reg(
        "rip",
        RegisterClass::InstructionPointer,
        0,
        64,
        iset,
    );
    let rax = reg("rax", RegisterClass::GeneralPurpose, 0, 64, iset);
    let rcx = reg("rcx", RegisterClass::GeneralPurpose, 1, 64, iset);
    let rdx = reg("rdx", RegisterClass::GeneralPurpose, 2, 64, iset);

    let lea = insn(0x1000, 7, iset, DataOperation::AddressOf)
        .with_operand(entry(Operand::Register(rax.clone()), OperandAccess::WRITE))
        .with_operand(entry(
            Operand::Memory(
                Memory::new(AddressingMode::PcRelative)
                    .base(rip)
                    .displacement(0x20),
            ),
            OperandAccess::ADDRESS_ONLY,
        ));
    let add = insn(0x1007, 4, iset, DataOperation::Add)
        .with_operand(entry(
            Operand::Register(rax.clone()),
            OperandAccess::READ_WRITE,
        ))
        .with_operand(entry(
            Operand::Immediate(Immediate::new(0x10, 32, false)),
            OperandAccess::READ,
        ));
    let mov_index = insn(0x100B, 5, iset, DataOperation::Move)
        .with_operand(entry(Operand::Register(rcx.clone()), OperandAccess::WRITE))
        .with_operand(entry(
            Operand::Immediate(Immediate::new(2, 32, false)),
            OperandAccess::READ,
        ));
    let lea_indexed = insn(0x1010, 7, iset, DataOperation::AddressOf)
        .with_operand(entry(Operand::Register(rdx.clone()), OperandAccess::WRITE))
        .with_operand(entry(
            Operand::Memory(
                Memory::new(AddressingMode::ScaledIndex)
                    .base(rax)
                    .index(rcx, 4)
                    .displacement(3),
            ),
            OperandAccess::ADDRESS_ONLY,
        ));
    let ret = insn(0x1017, 1, iset, DataOperation::Unknown)
        .with_control_flow(ControlFlow::Return);

    let analysis = analyze_memory(&[lea, add, mov_index, lea_indexed, ret]);
    let add_pattern = analysis
        .arithmetic
        .iter()
        .find(|pattern| pattern.instruction == 1)
        .expect("add pointer arithmetic");
    assert_eq!(add_pattern.operation, DataOperation::Add);
    assert_eq!(add_pattern.offset, Some(0x10));
    assert_eq!(
        add_pattern.result.unwrap().target,
        PointerTarget::Global { address: 0x1037 }
    );
    assert_eq!(add_pattern.confidence, Confidence::Proven);

    let lea_pattern = analysis
        .arithmetic
        .iter()
        .find(|pattern| pattern.instruction == 3)
        .expect("indexed lea pointer arithmetic");
    assert_eq!(lea_pattern.operation, DataOperation::AddressOf);
    // base 0x1037 + displacement 3 + index 2*4.
    assert_eq!(lea_pattern.offset, Some(11));
    assert_eq!(
        lea_pattern.result.unwrap().target,
        PointerTarget::Global { address: 0x1042 }
    );
    let fact = analysis
        .pointers
        .iter()
        .find(|fact| fact.instruction == 3)
        .expect("lea indexed pointer fact");
    assert_eq!(fact.register, "rdx");
}

#[test]
fn distinguishes_proven_facts_from_heuristic_immediate_pointers() {
    let iset = InstructionSet::X86_64;
    let rax = reg("rax", RegisterClass::GeneralPurpose, 0, 64, iset);
    let rcx = reg("rcx", RegisterClass::GeneralPurpose, 1, 64, iset);

    let mov = insn(0x1000, 7, iset, DataOperation::Move)
        .with_operand(entry(Operand::Register(rax.clone()), OperandAccess::WRITE))
        .with_operand(entry(
            Operand::Immediate(Immediate::new(0x402000, 32, false)),
            OperandAccess::READ,
        ));
    let load = insn(0x1007, 4, iset, DataOperation::Move)
        .with_flags(InstructionFlags::MEMORY_ACCESS)
        .with_operand(entry(Operand::Register(rcx), OperandAccess::WRITE))
        .with_operand(entry(
            Operand::Memory(
                Memory::new(AddressingMode::BaseDisplacement)
                    .base(rax)
                    .displacement(8),
            ),
            OperandAccess::READ,
        ));
    let ret = insn(0x100B, 1, iset, DataOperation::Unknown)
        .with_control_flow(ControlFlow::Return);

    let analysis = analyze_memory(&[mov, load, ret]);
    let fact = analysis
        .pointers
        .iter()
        .find(|fact| fact.instruction == 0)
        .expect("immediate pointer fact");
    assert_eq!(fact.value.confidence, Confidence::Heuristic);
    assert_eq!(
        fact.value.target,
        PointerTarget::Global { address: 0x402000 }
    );
    let reference = analysis
        .references
        .iter()
        .find(|reference| reference.instruction == 1)
        .expect("memory reference");
    assert_eq!(reference.confidence, Confidence::Heuristic);
    assert_eq!(
        reference.region,
        MemoryRegion::Global { address: 0x402008 }
    );
}

#[test]
fn groups_base_relative_accesses_into_probable_structure_fields() {
    let iset = InstructionSet::X86_64;
    let rip = reg("rip", RegisterClass::InstructionPointer, 0, 64, iset);
    let rdi = reg("rdi", RegisterClass::GeneralPurpose, 7, 64, iset);
    let rax = reg("rax", RegisterClass::GeneralPurpose, 0, 64, iset);

    let lea = insn(0x1000, 7, iset, DataOperation::AddressOf)
        .with_operand(entry(Operand::Register(rdi.clone()), OperandAccess::WRITE))
        .with_operand(entry(
            Operand::Memory(
                Memory::new(AddressingMode::PcRelative)
                    .base(rip)
                    .displacement(0x200),
            ),
            OperandAccess::ADDRESS_ONLY,
        ));
    let store = |address: u64, displacement: i64| {
        insn(address, 4, iset, DataOperation::Move)
            .with_flags(InstructionFlags::MEMORY_ACCESS)
            .with_operand(entry(
                Operand::Memory(
                    Memory::new(AddressingMode::BaseDisplacement)
                        .base(rdi.clone())
                        .displacement(displacement),
                ),
                OperandAccess::WRITE,
            ))
            .with_operand(entry(Operand::Register(rax.clone()), OperandAccess::READ))
    };
    let ret = insn(0x100C, 1, iset, DataOperation::Unknown)
        .with_control_flow(ControlFlow::Return);
    let analysis = analyze_memory(&[
        lea,
        store(0x1007, 0),
        store(0x100B, 8),
        store(0x100F, 16),
        ret,
    ]);
    assert_eq!(analysis.structures.len(), 1);
    let structure = &analysis.structures[0];
    assert_eq!(structure.confidence, Confidence::Proven);
    assert_eq!(
        structure.base,
        PointerTarget::Global { address: 0x1207 }
    );
    let offsets: Vec<i64> = structure.fields.iter().map(|field| field.offset).collect();
    assert_eq!(offsets, vec![0, 8, 16]);
}

#[test]
fn unresolved_base_pointer_stays_unknown() {
    let iset = InstructionSet::X86_64;
    let rbx = reg("rbx", RegisterClass::GeneralPurpose, 3, 64, iset);
    let rax = reg("rax", RegisterClass::GeneralPurpose, 0, 64, iset);
    let load = insn(0x1000, 4, iset, DataOperation::Move)
        .with_flags(InstructionFlags::MEMORY_ACCESS)
        .with_operand(entry(Operand::Register(rax), OperandAccess::WRITE))
        .with_operand(entry(
            Operand::Memory(
                Memory::new(AddressingMode::BaseDisplacement)
                    .base(rbx)
                    .displacement(8),
            ),
            OperandAccess::READ,
        ));
    let ret = insn(0x1004, 1, iset, DataOperation::Unknown)
        .with_control_flow(ControlFlow::Return);
    let analysis = analyze_memory(&[load, ret]);
    let reference = analysis
        .references
        .iter()
        .find(|reference| reference.instruction == 0)
        .expect("memory reference");
    assert_eq!(reference.region, MemoryRegion::Unknown);
    assert_eq!(reference.confidence, Confidence::Unresolved);
}

#[test]
fn branch_merge_drops_register_pointer_when_paths_disagree() {
    let iset = InstructionSet::X86_64;
    let rax = reg("rax", RegisterClass::GeneralPurpose, 0, 64, iset);
    let rcx = reg("rcx", RegisterClass::GeneralPurpose, 1, 64, iset);
    let set_one = insn(0x1000, 5, iset, DataOperation::Move)
        .with_operand(entry(Operand::Register(rax.clone()), OperandAccess::WRITE))
        .with_operand(entry(
            Operand::Immediate(Immediate::new(0x1000, 32, false)),
            OperandAccess::READ,
        ));
    let branch = insn(0x1005, 2, iset, DataOperation::Unknown)
        .with_control_flow(ControlFlow::Branch {
            target: Target::Direct(Address::Virtual(0x100B)),
            condition: Condition::Conditional,
        });
    let set_other = insn(0x1007, 5, iset, DataOperation::Move)
        .with_operand(entry(Operand::Register(rax.clone()), OperandAccess::WRITE))
        .with_operand(entry(
            Operand::Immediate(Immediate::new(0x2000, 32, false)),
            OperandAccess::READ,
        ));
    let load = insn(0x100B, 4, iset, DataOperation::Move)
        .with_flags(InstructionFlags::MEMORY_ACCESS)
        .with_operand(entry(Operand::Register(rcx), OperandAccess::WRITE))
        .with_operand(entry(
            Operand::Memory(
                Memory::new(AddressingMode::BaseDisplacement)
                    .base(rax)
                    .displacement(0),
            ),
            OperandAccess::READ,
        ));
    let ret = insn(0x100F, 1, iset, DataOperation::Unknown)
        .with_control_flow(ControlFlow::Return);
    let analysis = analyze_memory(&[set_one, branch, set_other, load, ret]);
    let reference = analysis
        .references
        .iter()
        .find(|reference| reference.instruction == 3)
        .expect("memory reference");
    assert_eq!(reference.region, MemoryRegion::Unknown);
}
