//! Regression tests for recursive-descent function discovery.

use super::*;
use inst_model::{
    AddressingMode, Immediate, InstructionFlags, InstructionSet, Memory, Operand, OperandAccess,
    OperandEntry, Register, RegisterClass, Target,
};

fn insn(
    address: u64,
    size: u8,
    set: InstructionSet,
    mnemonic: &str,
    control_flow: ControlFlow,
) -> Instruction {
    Instruction::new(Address::Virtual(address), size, set, mnemonic, 0)
        .with_control_flow(control_flow)
}

fn reg(name: &str, index: u16, width: u16) -> Register {
    Register::new(
        InstructionSet::X86_64,
        RegisterClass::GeneralPurpose,
        index,
        width,
    )
    .named(name)
}

fn x86_reg_operand(reg: Register, access: OperandAccess) -> OperandEntry {
    OperandEntry::explicit(Operand::Register(reg), access)
}

fn x86_immediate(value: i64, width: u16) -> OperandEntry {
    OperandEntry::explicit(
        Operand::Immediate(Immediate::new(value as i128, width, value < 0)),
        OperandAccess::READ,
    )
}

#[test]
fn follows_calls_and_skips_unreachable_data() {
    let mut code = BTreeMap::new();
    code.insert(
        0x1000,
        insn(
            0x1000,
            5,
            InstructionSet::X86_64,
            "call",
            ControlFlow::Call {
                target: Target::Direct(Address::Virtual(0x2000)),
            },
        ),
    );
    code.insert(
        0x1005,
        insn(
            0x1005,
            1,
            InstructionSet::X86_64,
            "ret",
            ControlFlow::Return,
        ),
    );
    // Unreachable bytes between functions must not be decoded.
    code.insert(
        0x1800,
        insn(
            0x1800,
            1,
            InstructionSet::X86_64,
            "ret",
            ControlFlow::Return,
        ),
    );
    code.insert(
        0x2000,
        insn(
            0x2000,
            1,
            InstructionSet::X86_64,
            "ret",
            ControlFlow::Return,
        ),
    );
    let decode = |address: u64| code.get(&address).cloned();
    let read_memory = |_: u64, _: usize| None;
    let names = BTreeMap::from([(0x1000, "main".to_string()), (0x2000, "callee".to_string())]);
    let result = discover_functions(&[0x1000, 0x2000], &names, decode, read_memory, 100);
    let addresses: Vec<u64> = result
        .instructions
        .iter()
        .map(|instruction| address_value(instruction.address))
        .collect();
    assert_eq!(addresses, vec![0x1000, 0x1005, 0x2000]);
    assert_eq!(result.functions.len(), 2);
    assert_eq!(result.functions[0].name, "main");
    assert_eq!(result.functions[0].start, 0x1000);
    assert_eq!(result.functions[1].name, "callee");
}

#[test]
fn resolves_relative_jump_table_and_keeps_cases_in_function() {
    let mut code = BTreeMap::new();
    let edi = reg("edi", 7, 32);
    let mut compare = insn(
        0x1000,
        3,
        InstructionSet::X86_64,
        "cmp",
        ControlFlow::Sequential,
    )
    .with_flags(InstructionFlags::SET_FLAGS);
    compare
        .operands
        .push(x86_reg_operand(edi, OperandAccess::READ));
    compare.operands.push(x86_immediate(1, 32));
    code.insert(0x1000, compare);
    code.insert(
        0x1003,
        insn(
            0x1003,
            2,
            InstructionSet::X86_64,
            "ja",
            ControlFlow::Branch {
                target: Target::Direct(Address::Virtual(0x1100)),
                condition: Condition::Conditional,
            },
        ),
    );
    let rdx = reg("rdx", 2, 64);
    let rip = Register::new(
        InstructionSet::X86_64,
        RegisterClass::InstructionPointer,
        0,
        64,
    )
    .named("rip");
    let mut lea = insn(
        0x1005,
        7,
        InstructionSet::X86_64,
        "lea",
        ControlFlow::Sequential,
    );
    lea.operands
        .push(x86_reg_operand(rdx.clone(), OperandAccess::WRITE));
    lea.operands.push(OperandEntry::explicit(
        Operand::Memory(
            Memory::new(AddressingMode::PcRelative)
                .base(rip)
                .displacement((0x3000i64 - 0x100c) as i64),
        ),
        OperandAccess::ADDRESS_ONLY,
    ));
    code.insert(0x1005, lea);
    let rax = reg("rax", 0, 64);
    let rdi = reg("rdi", 7, 64);
    let mut load = insn(
        0x100c,
        4,
        InstructionSet::X86_64,
        "movsxd",
        ControlFlow::Sequential,
    );
    load.operands
        .push(x86_reg_operand(rax.clone(), OperandAccess::WRITE));
    load.operands.push(OperandEntry::explicit(
        Operand::Memory(
            Memory::new(AddressingMode::ScaledIndex)
                .base(rdx.clone())
                .index(rdi, 4),
        ),
        OperandAccess::READ,
    ));
    code.insert(0x100c, load);
    let mut add = insn(
        0x1010,
        3,
        InstructionSet::X86_64,
        "add",
        ControlFlow::Sequential,
    );
    add.operands
        .push(x86_reg_operand(rax.clone(), OperandAccess::READ_WRITE));
    add.operands.push(x86_reg_operand(rdx, OperandAccess::READ));
    code.insert(0x1010, add);
    let mut jump = insn(
        0x1013,
        2,
        InstructionSet::X86_64,
        "jmp",
        ControlFlow::IndirectBranch {
            target: Target::Indirect,
        },
    );
    jump.operands
        .push(x86_reg_operand(rax, OperandAccess::READ));
    code.insert(0x1013, jump);
    code.insert(
        0x1100,
        insn(
            0x1100,
            1,
            InstructionSet::X86_64,
            "ret",
            ControlFlow::Return,
        ),
    );
    code.insert(
        0x3000,
        insn(
            0x3000,
            1,
            InstructionSet::X86_64,
            "ret",
            ControlFlow::Return,
        ),
    );
    code.insert(
        0x3010,
        insn(
            0x3010,
            1,
            InstructionSet::X86_64,
            "ret",
            ControlFlow::Return,
        ),
    );

    let decode = |address: u64| code.get(&address).cloned();
    let read_memory = |address: u64, len: usize| {
        if address == 0x3000 && len == 4 {
            Some(0x10u32.to_le_bytes().to_vec())
        } else if address == 0x3004 && len == 4 {
            Some(0x10u32.to_le_bytes().to_vec())
        } else {
            None
        }
    };
    let names = BTreeMap::from([(0x1000, "dispatch".to_string())]);
    let result = discover_functions(&[0x1000], &names, decode, read_memory, 100);
    assert_eq!(result.jump_tables.len(), 1);
    let table = &result.jump_tables[0];
    assert_eq!(table.branch, 0x1013);
    assert_eq!(table.table, 0x3000);
    assert!(table.relative);
    assert_eq!(table.entry_size, 4);
    assert_eq!(table.targets, vec![0x3010]);
    let discovered: BTreeSet<u64> = result
        .instructions
        .iter()
        .map(|instruction| address_value(instruction.address))
        .collect();
    assert!(discovered.contains(&0x1100));
    assert!(discovered.contains(&0x3010));
    assert_eq!(result.functions.len(), 1);
    assert_eq!(result.functions[0].name, "dispatch");
    assert_eq!(result.functions[0].start, 0x1000);
}

#[test]
fn reports_truncation_when_instruction_budget_is_hit() {
    let mut code = BTreeMap::new();
    for index in 0..5u64 {
        let address = 0x1000 + index;
        code.insert(
            address,
            insn(
                address,
                1,
                InstructionSet::X86_64,
                "nop",
                ControlFlow::Sequential,
            ),
        );
    }
    let decode = |address: u64| code.get(&address).cloned();
    let read_memory = |_: u64, _: usize| None;
    let result = discover_functions(&[0x1000], &BTreeMap::new(), decode, read_memory, 3);
    assert!(result.truncated);
    assert_eq!(result.instructions.len(), 3);
}

#[test]
fn unresolved_indirect_branch_stops_without_reading_memory() {
    let mut code = BTreeMap::new();
    code.insert(
        0x1000,
        insn(
            0x1000,
            1,
            InstructionSet::X86_64,
            "ret",
            ControlFlow::Return,
        ),
    );
    let decode = |address: u64| code.get(&address).cloned();
    let mut reads = 0usize;
    let read_memory = |_: u64, _: usize| {
        reads += 1;
        None
    };
    let result = discover_functions(&[0x1000], &BTreeMap::new(), decode, read_memory, 10);
    assert_eq!(reads, 0);
    assert_eq!(result.instructions.len(), 1);
    assert!(result.jump_tables.is_empty());
}
fn simple_ret(address: u64) -> Instruction {
    insn(
        address,
        1,
        InstructionSet::X86_64,
        "ret",
        ControlFlow::Return,
    )
}

#[test]
fn conflicting_seed_origins_are_preserved_and_user_boundary_wins() {
    let mut code = BTreeMap::new();
    code.insert(0x1000, simple_ret(0x1000));
    code.insert(0x2000, simple_ret(0x2000));
    let decode = |address: u64| code.get(&address).cloned();
    let read_memory = |_: u64, _: usize| None;
    let names = BTreeMap::from([(0x1000, "main".to_string())]);
    let seeds = [
        DiscoverSeed::new(0x1000, FunctionOrigin::EntryPoint),
        DiscoverSeed::new(0x1000, FunctionOrigin::Symbol),
        DiscoverSeed::new(0x1000, FunctionOrigin::Heuristic),
        DiscoverSeed::new(0x2000, FunctionOrigin::EntryPoint),
        DiscoverSeed::new(0x2000, FunctionOrigin::UserDefined),
    ];
    let result =
        discover_functions_with_seeds(&seeds, &names, decode, read_memory, Endian::Little, 100);
    assert_eq!(result.functions.len(), 2);
    let main = &result.functions[0];
    assert_eq!(main.origin, FunctionOrigin::Symbol);
    assert_eq!(
        main.candidate_origins,
        vec![
            FunctionOrigin::Symbol,
            FunctionOrigin::EntryPoint,
            FunctionOrigin::Heuristic,
        ]
    );
    let user = &result.functions[1];
    assert_eq!(user.origin, FunctionOrigin::UserDefined);
    assert_eq!(
        user.candidate_origins,
        vec![FunctionOrigin::UserDefined, FunctionOrigin::EntryPoint]
    );
}

#[test]
fn user_defined_boundary_splits_a_contiguous_region() {
    let mut code = BTreeMap::new();
    code.insert(
        0x1000,
        insn(
            0x1000,
            4,
            InstructionSet::X86_64,
            "nop",
            ControlFlow::Sequential,
        ),
    );
    code.insert(
        0x1004,
        insn(
            0x1004,
            4,
            InstructionSet::X86_64,
            "nop",
            ControlFlow::Sequential,
        ),
    );
    code.insert(0x1008, simple_ret(0x1008));
    let decode = |address: u64| code.get(&address).cloned();
    let read_memory = |_: u64, _: usize| None;
    let seeds = [
        DiscoverSeed::new(0x1000, FunctionOrigin::EntryPoint),
        DiscoverSeed::new(0x1004, FunctionOrigin::UserDefined),
    ];
    // Only the first seed is rooted; the user boundary arrives as a hint.
    let result = discover_functions_with_seeds(
        &seeds[..1],
        &BTreeMap::new(),
        decode,
        read_memory,
        Endian::Little,
        100,
    );
    assert_eq!(result.functions.len(), 1);
    let mut hints = result.hints.clone();
    hints.add_user_function(0x1004);
    let funcs = identify_functions_with_hints(&result.instructions, &BTreeMap::new(), &hints);
    assert_eq!(funcs.len(), 2);
    assert_eq!(funcs[0].start, 0x1000);
    assert_eq!(funcs[0].end, 0x1000);
    assert_eq!(funcs[1].start, 0x1004);
    assert_eq!(funcs[1].origin, FunctionOrigin::UserDefined);
}

#[test]
fn tail_calls_and_shared_code_do_not_create_misleading_boundaries() {
    let mut code = BTreeMap::new();
    // 0x1000: conditional branch to 0x1010; fallthrough ret at 0x1004.
    code.insert(
        0x1000,
        insn(
            0x1000,
            4,
            InstructionSet::X86_64,
            "jcc",
            ControlFlow::Branch {
                target: Target::Direct(Address::Virtual(0x1010)),
                condition: Condition::Conditional,
            },
        ),
    );
    code.insert(0x1004, simple_ret(0x1004));
    // Shared tail target reached from both functions.
    code.insert(0x1010, simple_ret(0x1010));
    // 0x1020: unconditional tail call to 0x2000.
    code.insert(
        0x1020,
        insn(
            0x1020,
            4,
            InstructionSet::X86_64,
            "jmp",
            ControlFlow::Branch {
                target: Target::Direct(Address::Virtual(0x2000)),
                condition: Condition::Always,
            },
        ),
    );
    // 0x1030: jumps into shared 0x1010.
    code.insert(
        0x1030,
        insn(
            0x1030,
            4,
            InstructionSet::X86_64,
            "jmp",
            ControlFlow::Branch {
                target: Target::Direct(Address::Virtual(0x1010)),
                condition: Condition::Always,
            },
        ),
    );
    code.insert(0x2000, simple_ret(0x2000));
    let decode = |address: u64| code.get(&address).cloned();
    let read_memory = |_: u64, _: usize| None;
    let names = BTreeMap::from([
        (0x1000, "caller".to_string()),
        (0x1020, "tail_caller".to_string()),
        (0x1030, "shared_caller".to_string()),
        (0x2000, "callee".to_string()),
    ]);
    let seeds = [
        DiscoverSeed::new(0x1000, FunctionOrigin::Symbol),
        DiscoverSeed::new(0x1020, FunctionOrigin::Symbol),
        DiscoverSeed::new(0x1030, FunctionOrigin::Symbol),
        DiscoverSeed::new(0x2000, FunctionOrigin::EntryPoint),
    ];
    let result =
        discover_functions_with_seeds(&seeds, &names, decode, read_memory, Endian::Little, 100);
    let starts: Vec<u64> = result.functions.iter().map(|f| f.start).collect();
    assert_eq!(starts, vec![0x1000, 0x1020, 0x1030, 0x2000]);
    // Shared block 0x1010 is code, but not a function boundary.
    assert!(!starts.contains(&0x1010));
    assert!(result.hints.internal_targets.contains(&0x1010));
    // Tail call into an established root does not become an internal target.
    assert!(!result.hints.internal_targets.contains(&0x2000));
}

fn arm_reg(index: u16) -> Register {
    Register::new(
        InstructionSet::Arm,
        RegisterClass::GeneralPurpose,
        index,
        32,
    )
    .named(format!("r{index}"))
}

fn arm_mov_immediate(address: u64, dest: Register, value: i64) -> Instruction {
    insn(
        address,
        4,
        InstructionSet::Arm,
        "mov",
        ControlFlow::Sequential,
    )
    .with_execution_state(ExecutionState::Arm)
    .with_operand(OperandEntry::explicit(
        Operand::Register(dest),
        OperandAccess::WRITE,
    ))
    .with_operand(OperandEntry::explicit(
        Operand::Immediate(Immediate::new(value as i128, 32, false)),
        OperandAccess::READ,
    ))
}

fn arm_mov_register(address: u64, dest: Register, source: Register) -> Instruction {
    insn(
        address,
        4,
        InstructionSet::Arm,
        "mov",
        ControlFlow::Sequential,
    )
    .with_execution_state(ExecutionState::Arm)
    .with_operand(OperandEntry::explicit(
        Operand::Register(dest),
        OperandAccess::WRITE,
    ))
    .with_operand(OperandEntry::explicit(
        Operand::Register(source),
        OperandAccess::READ,
    ))
}

fn arm_bx(address: u64, target: Register) -> Instruction {
    insn(
        address,
        4,
        InstructionSet::Arm,
        "bx",
        ControlFlow::IndirectBranch {
            target: Target::Indirect,
        },
    )
    .with_execution_state(ExecutionState::Arm)
    .with_state_transition(inst_model::ExecutionStateTransition::Interworking)
    .with_operand(OperandEntry::explicit(
        Operand::Register(target),
        OperandAccess::READ,
    ))
}

fn arm_target(address: u64, state: ExecutionState) -> Instruction {
    insn(address, 4, InstructionSet::Arm, "bx", ControlFlow::Return).with_execution_state(state)
}

#[test]
fn indirect_branch_resolves_immediate_target_and_switches_to_thumb() {
    let r0 = arm_reg(0);
    let mut code = BTreeMap::new();
    code.insert(
        (0x1000, ExecutionState::Arm),
        arm_mov_immediate(0x1000, r0.clone(), 0x2001),
    );
    code.insert((0x1004, ExecutionState::Arm), arm_bx(0x1004, r0));
    let thumb_target = arm_target(0x2000, ExecutionState::Thumb);
    code.insert((0x2000, ExecutionState::Thumb), thumb_target);
    let mut requested = BTreeSet::new();
    let mut decode = |address: u64, state: ExecutionState, _it: Option<ItState>| {
        requested.insert((address, state));
        code.get(&(address, state)).cloned()
    };
    let read_memory = |_: u64, _: usize| None;
    let seeds = [DiscoverSeed::new(0x1000, FunctionOrigin::EntryPoint)
        .with_execution_state(ExecutionState::Arm)];
    let result = discover_functions_with_state(
        &seeds,
        &BTreeMap::new(),
        &mut decode,
        read_memory,
        Endian::Little,
        100,
    );
    let target = result
        .instructions
        .iter()
        .find(|instruction| address_value(instruction.address) == 0x2000)
        .expect("thumb target decoded");
    assert_eq!(target.execution_state, ExecutionState::Thumb);
    assert!(requested.contains(&(0x2000, ExecutionState::Thumb)));
    assert!(!requested.contains(&(0x2000, ExecutionState::Arm)));
}

#[test]
fn indirect_branch_resolves_target_through_register_copy() {
    let r0 = arm_reg(0);
    let r1 = arm_reg(1);
    let mut code = BTreeMap::new();
    code.insert(
        (0x1000, ExecutionState::Arm),
        arm_mov_immediate(0x1000, r1.clone(), 0x2000),
    );
    code.insert(
        (0x1004, ExecutionState::Arm),
        arm_mov_register(0x1004, r0.clone(), r1),
    );
    code.insert((0x1008, ExecutionState::Arm), arm_bx(0x1008, r0));
    code.insert(
        (0x2000, ExecutionState::Arm),
        arm_target(0x2000, ExecutionState::Arm),
    );
    let decode = |address: u64, state: ExecutionState, _it: Option<ItState>| {
        code.get(&(address, state)).cloned()
    };
    let read_memory = |_: u64, _: usize| None;
    let seeds = [DiscoverSeed::new(0x1000, FunctionOrigin::EntryPoint)
        .with_execution_state(ExecutionState::Arm)];
    let result = discover_functions_with_state(
        &seeds,
        &BTreeMap::new(),
        decode,
        read_memory,
        Endian::Little,
        100,
    );
    let target = result
        .instructions
        .iter()
        .find(|instruction| address_value(instruction.address) == 0x2000)
        .expect("arm target decoded");
    assert_eq!(target.execution_state, ExecutionState::Arm);
}
