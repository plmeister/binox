//! Regression tests for function identification and call graphs.

use super::*;
use std::collections::BTreeMap;
use inst_model::{
    Address, ControlFlow, Instruction, InstructionSet, MetadataKind, MetadataRef, Operand,
    OperandAccess, OperandEntry, Target,
};

fn insn(address: u64, control_flow: ControlFlow) -> Instruction {
    Instruction::new(
        Address::Virtual(address),
        4,
        InstructionSet::X86_64,
        "op",
        0,
    )
    .with_control_flow(control_flow)
}

#[test]
fn identifies_functions_and_calls() {
    let insns = vec![
        insn(
            0x1000,
            ControlFlow::Call {
                target: Target::Direct(Address::Virtual(0x2000)),
            },
        ),
        insn(0x1005, ControlFlow::Return),
        insn(0x2000, ControlFlow::Return),
    ];
    let funcs = identify_functions(&insns);
    assert_eq!(funcs.len(), 2);
    assert_eq!(funcs[0].start, 0x1000);
    assert_eq!(funcs[0].name, "sub_1000");
    assert_eq!(funcs[1].start, 0x2000);

    let graph = CallGraph::build(&insns);
    assert_eq!(graph.callees_of(0), [1]);
    assert_eq!(graph.callers_of(1), [0]);

    let edges = function_call_edges(&insns);
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0].from, 0);
    assert_eq!(edges[0].to, Some(1));
}

#[test]
fn names_managed_functions_from_metadata_and_records_external_calls() {
    let method_call =
        Instruction::new(Address::MethodOffset(0), 1, InstructionSet::Clr, "call", 0)
            .with_control_flow(ControlFlow::Call {
                target: Target::Direct(Address::MethodOffset(0x40)),
            })
            .with_operand(OperandEntry::explicit(
                Operand::MetadataRef(MetadataRef {
                    kind: MetadataKind::Method,
                    token: 0x0A000001,
                    name: Some("System.Console::WriteLine".into()),
                    owner: None,
                }),
                OperandAccess::READ,
            ));
    let ret = Instruction::new(Address::MethodOffset(5), 1, InstructionSet::Clr, "ret", 0)
        .with_control_flow(ControlFlow::Return);
    let callee = Instruction::new(
        Address::MethodOffset(0x40),
        1,
        InstructionSet::Clr,
        "ret",
        0,
    )
    .with_control_flow(ControlFlow::Return);

    let graph = CallGraph::build(&[method_call, ret, callee]);
    assert_eq!(graph.functions[0].name, "System.Console::WriteLine");
    // Two call edges: control flow to 0x40 and metadata token 0x0A000001
    // which lies outside the analyzed set.
    assert_eq!(graph.callees_of(0), [1]);
    assert_eq!(graph.external_calls.len(), 1);
}

#[test]
fn indirect_memory_call_resolves_slot_and_import_name() {
    use inst_model::{
        AddressingMode, InstructionSet, Memory, Register, RegisterClass,
    };
    let rip = Register::new(InstructionSet::X86_64, RegisterClass::InstructionPointer, 0, 64);
    let call = Instruction::new(Address::Virtual(0x1000), 6, InstructionSet::X86_64, "call", 0)
        .with_control_flow(ControlFlow::Call {
            target: Target::Indirect,
        })
        .with_operand(OperandEntry::explicit(
            Operand::Memory(
                Memory::new(AddressingMode::PcRelative)
                    .base(rip)
                    .displacement(0x100),
            ),
            OperandAccess::READ,
        ));
    let ret = insn(0x1006, ControlFlow::Return);
    let names = BTreeMap::from([(0x1106, "__libc_start_main".to_string())]);
    let graph = CallGraph::build_with_names(&[call, ret], &names);
    let edge = graph
        .external_calls
        .iter()
        .find(|edge| edge.from == 0x1000)
        .expect("indirect external call recorded");
    assert_eq!(edge.kind, CallKind::Indirect);
    assert_eq!(edge.to, Some(0x1106));
}

#[test]
fn cold_block_after_ret_stays_in_same_function() {
    let insns = vec![
        insn(0x1000, ControlFlow::Sequential),
        insn(
            0x1002,
            ControlFlow::Branch {
                target: Target::Direct(Address::Virtual(0x1008)),
                condition: inst_model::Condition::Conditional,
            },
        ),
        insn(0x1004, ControlFlow::Return),
        insn(0x1008, ControlFlow::Sequential),
        insn(0x100a, ControlFlow::Return),
    ];
    let funcs = identify_functions(&insns);
    assert_eq!(funcs.len(), 1);
    assert_eq!(funcs[0].start, 0x1000);
    assert_eq!(funcs[0].end, 0x100a);
    assert_eq!(funcs[0].instruction_count, 5);
}

#[test]
fn call_target_starts_a_new_function() {
    let insns = vec![
        insn(0x1000, ControlFlow::Sequential),
        insn(
            0x1002,
            ControlFlow::Call {
                target: Target::Direct(Address::Virtual(0x1010)),
            },
        ),
        insn(0x1004, ControlFlow::Return),
        insn(0x1010, ControlFlow::Sequential),
        insn(0x1012, ControlFlow::Return),
    ];
    let funcs = identify_functions(&insns);
    assert_eq!(funcs.len(), 2);
    assert_eq!(funcs[0].start, 0x1000);
    assert_eq!(funcs[1].start, 0x1010);
}

#[test]
fn symbol_names_start_functions_and_name_them() {
    let insns = vec![
        insn(0x1000, ControlFlow::Sequential),
        insn(
            0x1004,
            ControlFlow::Call {
                target: Target::Direct(Address::Virtual(0x2000)),
            },
        ),
        insn(0x1008, ControlFlow::Return),
        insn(0x2000, ControlFlow::Return),
    ];
    let names = BTreeMap::from([
        (0x1000, "caller".to_string()),
        (0x1004, "callee".to_string()),
        (0x2000, "external".to_string()),
    ]);
    let funcs = identify_functions_with_names(&insns, &names);
    assert_eq!(funcs.len(), 3);
    assert_eq!(funcs[0].name, "caller");
    assert_eq!(funcs[0].start, 0x1000);
    assert_eq!(funcs[1].name, "callee");
    assert_eq!(funcs[1].start, 0x1004);
    assert_eq!(funcs[2].name, "external");

    let graph = CallGraph::build_with_names(&insns, &names);
    assert_eq!(graph.callees_of(1), [2]);
    assert_eq!(graph.callers_of(2), [1]);
}

#[test]
fn consecutive_traps_form_one_padding_function() {
    let trap = |address| insn(address, ControlFlow::Trap);
    let insns = vec![
        insn(0x1000, ControlFlow::Return),
        trap(0x1001),
        trap(0x1002),
        trap(0x1003),
        insn(0x1004, ControlFlow::Return),
    ];
    let funcs = identify_functions(&insns);
    assert_eq!(funcs.len(), 3);
    assert_eq!(funcs[0].start, 0x1000);
    assert_eq!(funcs[1].start, 0x1001);
    assert_eq!(funcs[2].start, 0x1004);
    assert_eq!(funcs[1].instruction_count, 3);
}

#[test]
fn internal_branch_targets_do_not_split_a_function() {
    let insns = vec![
        insn(0x1000, ControlFlow::Sequential),
        insn(
            0x1002,
            ControlFlow::Branch {
                target: Target::Direct(Address::Virtual(0x1004)),
                condition: inst_model::Condition::Conditional,
            },
        ),
        insn(0x1004, ControlFlow::Return),
    ];
    let funcs = identify_functions(&insns);
    assert_eq!(funcs.len(), 1);
    assert_eq!(funcs[0].start, 0x1000);
    assert_eq!(funcs[0].end, 0x1004);
    assert_eq!(funcs[0].instruction_count, 3);
}
#[test]
fn user_defined_boundary_outranks_inferred_origins_and_preserves_candidates() {
    let insns = vec![
        insn(
            0x1000,
            ControlFlow::Call {
                target: Target::Direct(Address::Virtual(0x2000)),
            },
        ),
        insn(0x1005, ControlFlow::Return),
        insn(0x2000, ControlFlow::Sequential),
        insn(0x2004, ControlFlow::Return),
    ];
    let names = BTreeMap::from([
        (0x1000, "main".to_string()),
        (0x2000, "callee".to_string()),
    ]);
    let mut hints = FunctionHints::default();
    hints.add_user_function(0x2000);
    // 0x2000 is also a call target, a symbol and a user boundary.
    let funcs = identify_functions_with_hints(&insns, &names, &hints);
    assert_eq!(funcs.len(), 2);
    let callee = &funcs[1];
    assert_eq!(callee.start, 0x2000);
    assert_eq!(callee.name, "callee");
    assert_eq!(callee.origin, FunctionOrigin::UserDefined);
    assert_eq!(callee.confidence, 100);
    assert_eq!(
        callee.candidate_origins,
        vec![
            FunctionOrigin::UserDefined,
            FunctionOrigin::Symbol,
            FunctionOrigin::CallTarget,
        ]
    );
}

#[test]
fn boundary_without_evidence_is_marked_heuristic() {
    let insns = vec![
        insn(0x1000, ControlFlow::Sequential),
        insn(0x1004, ControlFlow::Return),
    ];
    let funcs = identify_functions(&insns);
    assert_eq!(funcs.len(), 1);
    assert_eq!(funcs[0].origin, FunctionOrigin::Heuristic);
    assert_eq!(funcs[0].confidence, FunctionOrigin::Heuristic.confidence());
}

#[test]
fn legacy_start_hint_is_treated_as_entry_point() {
    let insns = vec![insn(0x1000, ControlFlow::Return)];
    let mut hints = FunctionHints::default();
    hints.starts.insert(0x1000);
    let funcs = identify_functions_with_hints(&insns, &BTreeMap::new(), &hints);
    assert_eq!(funcs[0].origin, FunctionOrigin::EntryPoint);
}

