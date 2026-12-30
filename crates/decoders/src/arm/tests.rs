//! Regression tests for ARM and Thumb decoding.

use super::*;
use inst_model::ExecutionStateTransition;


    fn decode(mode: ArmMode, bytes: &[u8], address: u64) -> Vec<Instruction> {
        disassemble(mode, bytes, Address::Virtual(address), 16).expect("decode")
    }

    #[test]
    fn tracks_it_state_and_conditions_across_thumb_instructions() {
        // it eq ; movs r0, #1 ; movs r0, #2
        let bytes = [0x08, 0xBF, 0x01, 0x20, 0x02, 0x20];
        let instructions = decode(ArmMode::T32, &bytes, 0x1000);
        assert_eq!(instructions.len(), 3);
        assert_eq!(instructions[0].execution_state, ExecutionState::Thumb);
        assert_eq!(instructions[0].it_state, None);
        let block = instructions[0].it_state_set.expect("IT establishes state");
        assert_eq!(block.condition, ArmCondition::Eq);
        assert_eq!(block.mask, 0b1000);

        assert_eq!(instructions[1].it_state, Some(block));
        assert!(instructions[1].flags.contains(InstructionFlags::CONDITIONAL));
        assert_eq!(instructions[1].it_state_after(), None);

        assert_eq!(instructions[2].it_state, None);
        assert!(!instructions[2].flags.contains(InstructionFlags::CONDITIONAL));
    }

    #[test]
    fn decode_with_explicit_it_state_applies_condition() {
        // movs r0, #1 decoded as the last instruction of an IT EQ block.
        let block = inst_model::ItState::new(ArmCondition::Eq, 0b1000);
        let instruction = decode_with_state(
            ArmMode::T32,
            &[0x01, 0x20],
            Address::Virtual(0x1000),
            ExecutionState::Thumb,
            Some(block),
            DisasmOptions::default(),
        )
        .expect("decode");
        assert_eq!(instruction.it_state, Some(block));
        assert!(instruction.flags.contains(InstructionFlags::CONDITIONAL));
    }

    #[test]
    fn condition_prefix_does_not_hide_destination_register_access() {
        // ARM: movw r0, #0x2001; r0 is a destination, the immediate is read.
        let instructions = decode(ArmMode::A32, &[0x01, 0x00, 0x02, 0xE3], 0x1000);
        let instruction = &instructions[0];
        let r0 = instruction
            .operands
            .iter()
            .find(|entry| matches!(&entry.operand, inst_model::Operand::Register(r) if r.index == 0))
            .expect("r0 operand");
        assert!(r0.access.writes());
        assert!(!r0.access.reads());
        let immediate = instruction
            .operands
            .iter()
            .find(|entry| matches!(entry.operand, inst_model::Operand::Immediate(_)))
            .expect("immediate operand");
        assert!(immediate.access.reads());
    }

    #[test]
    fn records_blx_and_bx_state_transitions() {
        // ARM blx +8 (to Thumb at 0x1008) and bx r3.
        let arm = decode(ArmMode::A32, &[0x00, 0x00, 0x00, 0xFA], 0x1000);
        assert_eq!(arm[0].execution_state, ExecutionState::Arm);
        assert_eq!(
            arm[0].state_transition,
            ExecutionStateTransition::SwitchTo(ExecutionState::Thumb)
        );
        let arm_bx = decode(ArmMode::A32, &[0x13, 0xFF, 0x2F, 0xE1], 0x1000);
        assert_eq!(
            arm_bx[0].state_transition,
            ExecutionStateTransition::Interworking
        );

        // Thumb blx immediate switches to ARM; Thumb bx stays interworking.
        let thumb = decode(ArmMode::T32, &[0x00, 0xF0, 0x00, 0xE8], 0x1000);
        assert_eq!(thumb[0].execution_state, ExecutionState::Thumb);
        assert_eq!(
            thumb[0].state_transition,
            ExecutionStateTransition::SwitchTo(ExecutionState::Arm)
        );
        let thumb_bx = decode(ArmMode::T32, &[0x13, 0x47], 0x1000);
        assert_eq!(
            thumb_bx[0].state_transition,
            ExecutionStateTransition::Interworking
        );
    }

    #[test]
    fn decode_with_state_honours_requested_execution_state() {
        let thumb = decode_with_state(
            ArmMode::A32,
            &[0x01, 0x20],
            Address::Virtual(0x2000),
            ExecutionState::Thumb,
            None,
            DisasmOptions::default(),
        )
        .expect("thumb decode");
        assert_eq!(thumb.execution_state, ExecutionState::Thumb);
        assert_eq!(thumb.iset, InstructionSet::Thumb);
        assert_eq!(thumb.size, 2);

        let arm = decode_with_state(
            ArmMode::T32,
            &[0x1E, 0xFF, 0x2F, 0xE1],
            Address::Virtual(0x2000),
            ExecutionState::Arm,
            None,
            DisasmOptions::default(),
        )
        .expect("arm decode");
        assert_eq!(arm.execution_state, ExecutionState::Arm);
        assert_eq!(arm.iset, InstructionSet::Arm);
        assert_eq!(arm.size, 4);
    }
