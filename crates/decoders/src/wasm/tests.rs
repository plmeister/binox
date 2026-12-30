//! Regression tests for the WebAssembly decoder.

use super::*;
use inst_model::*;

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
