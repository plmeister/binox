//! Regression tests for control-flow graph construction and grouping.

use super::*;
use inst_model::{Condition, ControlFlow, Instruction, InstructionSet};

fn insn(address: u64, size: u8, control_flow: ControlFlow) -> Instruction {
    Instruction::new(Address::Virtual(address), size, InstructionSet::X86_64, "op", 0)
        .with_control_flow(control_flow)
}

#[test]
fn builds_blocks_edges_and_predecessors_for_conditional_branch() {
    let instructions = vec![
        insn(0x1000, 4, ControlFlow::Sequential),
        insn(
            0x1004,
            2,
            ControlFlow::Branch {
                target: Target::Direct(Address::Virtual(0x100C)),
                condition: Condition::Conditional,
            },
        ),
        insn(0x1006, 2, ControlFlow::Sequential),
        insn(0x100C, 1, ControlFlow::Return),
    ];
    let cfg = build_cfg(&instructions);

    assert_eq!(cfg.blocks.len(), 3);
    assert_eq!(cfg.blocks[0].instructions, 0..2);
    assert_eq!(cfg.blocks[1].instructions, 2..3);
    assert_eq!(cfg.blocks[2].instructions, 3..4);
    assert_eq!(cfg.blocks[0].successors, vec![1, 2]);
    assert_eq!(cfg.blocks[1].successors, vec![2]);
    assert_eq!(cfg.blocks[2].predecessors, vec![0, 1]);
    assert!(cfg.blocks[2].successors.is_empty());

    let kinds: Vec<EdgeKind> = cfg.edges_of(0).map(|edge| edge.kind).collect();
    assert_eq!(kinds, vec![EdgeKind::Fallthrough, EdgeKind::Branch]);
    assert_eq!(cfg.block_for_address(Address::Virtual(0x1006)), Some(1));
}

#[test]
fn unconditional_branch_has_no_fallthrough_edge_or_successor() {
    let instructions = vec![
        insn(
            0x1000,
            2,
            ControlFlow::Branch {
                target: Target::Direct(Address::Virtual(0x1008)),
                condition: Condition::Always,
            },
        ),
        insn(0x1002, 1, ControlFlow::Return),
        insn(0x1008, 1, ControlFlow::Return),
    ];
    let cfg = build_cfg(&instructions);
    assert_eq!(cfg.blocks.len(), 3);
    assert_eq!(cfg.blocks[0].successors, vec![2]);
    assert!(cfg.blocks[0].predecessors.is_empty());
    assert_eq!(cfg.blocks[1].predecessors, Vec::<BlockId>::new());
    assert_eq!(cfg.blocks[2].predecessors, vec![0]);
}

#[test]
fn call_sites_keep_fallthrough_and_resolve_in_range_target() {
    let instructions = vec![
        insn(
            0x1000,
            5,
            ControlFlow::Call {
                target: Target::Direct(Address::Virtual(0x1008)),
            },
        ),
        insn(0x1005, 1, ControlFlow::Return),
        insn(0x1008, 1, ControlFlow::Return),
    ];
    let cfg = build_cfg(&instructions);
    assert_eq!(cfg.calls.len(), 1);
    assert_eq!(cfg.calls[0].block, 0);
    assert_eq!(cfg.calls[0].target_block, Some(1));
    assert_eq!(cfg.blocks[0].instructions, 0..2);
    assert_eq!(cfg.blocks[1].instructions, 2..3);
    assert!(cfg.blocks[0].successors.is_empty());
}

#[test]
fn indirect_branch_is_marked_without_static_successor() {
    let instructions = vec![
        insn(0x1000, 2, ControlFlow::IndirectBranch { target: Target::Indirect }),
        insn(0x1002, 0, ControlFlow::Sequential),
    ];
    let cfg = build_cfg(&instructions);
    assert!(cfg.blocks[0].has_indirect_successor);
    assert!(cfg.blocks[0].successors.is_empty());
}

#[test]
fn groups_blocks_into_function_cfgs() {
    // call at 0x1000, ret at 0x1002; second function at 0x2000.
    let instructions = vec![
        insn(
            0x1000,
            2,
            ControlFlow::Call {
                target: Target::Direct(Address::Virtual(0x2000)),
            },
        ),
        insn(0x1002, 1, ControlFlow::Return),
        insn(0x2000, 1, ControlFlow::Return),
    ];
    let cfgs = build_function_cfgs(&instructions);
    assert_eq!(cfgs.len(), 2);
    assert_eq!(cfgs[0].name, "sub_1000");
    assert_eq!(cfgs[0].calls.len(), 1);
    assert!(!cfgs[0].blocks.is_empty());
    assert!(!cfgs[1].blocks.is_empty());
    // No intra-function edges cross call boundaries.
    assert_eq!(cfgs[0].edges.len(), 0);
    assert_eq!(cfgs[1].edges.len(), 0);
}
#[test]
fn relative_targets_resolve_from_instruction_end_and_match_direct() {
    use inst_model::{Address, InstructionSet, Target};
    let relative = Instruction::new(Address::Virtual(0x1000), 2, InstructionSet::X86_64, "jmp", 0)
        .with_control_flow(ControlFlow::Branch {
            target: Target::Relative(3),
            condition: Condition::Always,
        });
    let direct = Instruction::new(Address::Virtual(0x1002), 2, InstructionSet::X86_64, "jmp", 0)
        .with_control_flow(ControlFlow::Branch {
            target: Target::Direct(Address::Virtual(0x1005)),
            condition: Condition::Always,
        });
    let target = insn(0x1005, 1, ControlFlow::Return);
    let cfg_rel = build_cfg(&[relative, target.clone()]);
    let cfg_direct = build_cfg(&[direct, target]);
    assert_eq!(cfg_rel.blocks.len(), 2);
    assert_eq!(cfg_rel.blocks[0].successors, vec![1]);
    assert_eq!(cfg_rel.edges, cfg_direct.edges);
    assert_eq!(cfg_rel.blocks[0].successors, cfg_direct.blocks[0].successors);

    // Backward branch relative to the end of a longer instruction.
    let back = Instruction::new(Address::Virtual(0x1005), 5, InstructionSet::X86_64, "jmp", 0)
        .with_control_flow(ControlFlow::Branch {
            target: Target::Relative(-0x0A),
            condition: Condition::Always,
        });
    let head = insn(0x1000, 1, ControlFlow::Sequential);
    let cfg = build_cfg(&[head, back]);
    assert_eq!(cfg.blocks.len(), 1);
    assert_eq!(cfg.blocks[0].successors, vec![0]);

    let call = Instruction::new(Address::Virtual(0x2000), 3, InstructionSet::X86_64, "call", 0)
        .with_control_flow(ControlFlow::Call {
            target: Target::Relative(0x0D),
        });
    let callee = insn(0x2010, 1, ControlFlow::Return);
    let cfg = build_cfg(&[call, callee]);
    assert_eq!(cfg.calls.len(), 1);
    assert_eq!(cfg.calls[0].target_block, Some(0));
}

#[test]
fn splits_blocks_on_execution_state_and_records_edge_target_state() {
    use inst_model::{ExecutionState, ExecutionStateTransition};
    let arm_branch = Instruction::new(
        Address::Virtual(0x1000),
        4,
        InstructionSet::Arm,
        "blx",
        0,
    )
    .with_execution_state(ExecutionState::Arm)
    .with_state_transition(ExecutionStateTransition::SwitchTo(ExecutionState::Thumb))
    .with_control_flow(ControlFlow::Branch {
        target: Target::Direct(Address::Virtual(0x2000)),
        condition: Condition::Always,
    });
    let thumb_target = Instruction::new(
        Address::Virtual(0x2000),
        2,
        InstructionSet::Thumb,
        "bx",
        0,
    )
    .with_execution_state(ExecutionState::Thumb)
    .with_control_flow(ControlFlow::Return);
    let cfg = build_cfg(&[arm_branch.clone(), thumb_target.clone()]);
    assert_eq!(cfg.blocks.len(), 2);
    assert_eq!(cfg.blocks[0].execution_state, ExecutionState::Arm);
    assert_eq!(cfg.blocks[1].execution_state, ExecutionState::Thumb);
    assert_eq!(cfg.blocks[0].successors, vec![1]);
    assert_eq!(cfg.edges.len(), 1);
    assert_eq!(cfg.edges[0].target_state, ExecutionState::Thumb);

    // Adjacent instructions with different states always split blocks.
    let mut next_thumb = thumb_target;
    next_thumb.address = Address::Virtual(0x1004);
    let cfg = build_cfg(&[arm_branch, next_thumb]);
    assert_eq!(cfg.blocks.len(), 2);
    assert_eq!(cfg.blocks[0].execution_state, ExecutionState::Arm);
    assert_eq!(cfg.blocks[1].execution_state, ExecutionState::Thumb);
}

#[test]
fn splits_blocks_across_thumb_it_state_changes() {
    use inst_model::{ArmCondition, ExecutionState, ItState};
    let it = ItState::new(ArmCondition::Eq, 0b1000);
    let it_insn = Instruction::new(
        Address::Virtual(0x1000),
        2,
        InstructionSet::Thumb,
        "it",
        0,
    )
    .with_execution_state(ExecutionState::Thumb)
    .with_it_state_set(Some(it));
    let conditional = Instruction::new(
        Address::Virtual(0x1002),
        2,
        InstructionSet::Thumb,
        "movs",
        2,
    )
    .with_execution_state(ExecutionState::Thumb)
    .with_it_state(Some(it));
    let outside = Instruction::new(
        Address::Virtual(0x1004),
        2,
        InstructionSet::Thumb,
        "bx",
        4,
    )
    .with_execution_state(ExecutionState::Thumb)
    .with_control_flow(ControlFlow::Return);
    let cfg = build_cfg(&[it_insn, conditional, outside]);
    assert_eq!(cfg.blocks.len(), 3);
    assert_eq!(cfg.blocks[0].it_state, None);
    assert_eq!(cfg.blocks[1].it_state, Some(it));
    assert_eq!(cfg.blocks[2].it_state, None);
    assert_eq!(cfg.blocks[0].successors, vec![1]);
    assert_eq!(cfg.blocks[1].successors, vec![2]);
}
