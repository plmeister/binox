//! Decoder integration tests for the standalone `inst-decoders` crate.

use inst_decoders::{disassemble, disassemble_with_options, syntax, DecoderArch, DisasmOptions};
use inst_model::{Address, InstructionSet};

fn x86_texts(bytes: &[u8]) -> Vec<String> {
    let insns = disassemble(
        DecoderArch::X86_64,
        bytes,
        Address::Virtual(0x1000),
        8,
    )
    .unwrap();
    insns.iter().map(|i| syntax(i).unwrap().to_string()).collect()
}

#[test]
fn x86_64_scalar_and_simd_decode() {
    // mov rbp, rsp ; xor eax, eax ; pxor xmm0, xmm0 ; vxorps xmm0, xmm0, xmm0
    let bytes = [
        0x48, 0x89, 0xE5, 0x31, 0xC0, 0x66, 0x0F, 0xEF, 0xC0, 0xC5, 0xF8, 0x57, 0xC0,
    ];
    let texts = x86_texts(&bytes);
    assert_eq!(texts, vec!["mov rbp, rsp", "xor eax, eax", "pxor xmm0, xmm0", "vxorps xmm0, xmm0, xmm0"]);
    let insns = x86_texts(&bytes);
    assert!(insns.iter().all(|t| t.starts_with("mov") || t.starts_with("xor") || t.starts_with("pxor") || t.starts_with("vxorps")));
}

#[test]
fn arm_a32_thumb_neon_decode() {
    let a32 = disassemble(
        DecoderArch::Arm,
        &[0x02, 0x00, 0x81, 0xE0, 0xA0, 0x08, 0x61, 0xF2],
        Address::Virtual(0x1000),
        8,
    )
    .unwrap();
    assert_eq!(syntax(&a32[0]).unwrap(), "add r0, r1, r2");
    assert_eq!(syntax(&a32[1]).unwrap(), "vadd.i32 d16, d17, d16");
    assert_eq!(a32[0].iset, InstructionSet::Arm);
    let thumb = disassemble(
        DecoderArch::Thumb,
        &[0x01, 0x20],
        Address::Virtual(0x1000),
        8,
    )
    .unwrap();
    assert_eq!(syntax(&thumb[0]).unwrap(), "movs r0, #1");
}

#[test]
fn arm_push_pop_alias_option_selects_stm_ldm_forms() {
    // stmfd sp!, {r0-r7} ; ldmfd sp!, {r0-r7}
    let bytes = [0xFF, 0x00, 0x2D, 0xE9, 0xFF, 0x00, 0xBD, 0xE8];
    let aliases = disassemble(
        DecoderArch::Arm,
        &bytes,
        Address::Virtual(0x1000),
        8,
    )
    .unwrap();
    assert_eq!(
        syntax(&aliases[0]).unwrap(),
        "push {r0, r1, r2, r3, r4, r5, r6, r7}"
    );
    assert_eq!(
        syntax(&aliases[1]).unwrap(),
        "pop {r0, r1, r2, r3, r4, r5, r6, r7}"
    );

    let canonical = disassemble_with_options(
        DecoderArch::Arm,
        &bytes,
        Address::Virtual(0x1000),
        8,
        DisasmOptions {
            arm_push_pop_aliases: false,
        },
    )
    .unwrap();
    assert_eq!(
        syntax(&canonical[0]).unwrap(),
        "stmfd sp!, {r0, r1, r2, r3, r4, r5, r6, r7}"
    );
    assert_eq!(
        syntax(&canonical[1]).unwrap(),
        "ldmfd sp!, {r0, r1, r2, r3, r4, r5, r6, r7}"
    );
    // The common model keeps the same semantics regardless of rendering.
    assert_eq!(aliases[0].flags, canonical[0].flags);
    assert_eq!(aliases[1].flags, canonical[1].flags);
    assert!(canonical[0]
        .flags
        .contains(inst_model::InstructionFlags::STACK_PUSH));
    assert!(canonical[1]
        .flags
        .contains(inst_model::InstructionFlags::STACK_POP));

    // Conditional A32 alias keeps its condition suffix.
    let cond = disassemble_with_options(
        DecoderArch::Arm,
        &[0x10, 0x40, 0x2D, 0x19],
        Address::Virtual(0x1000),
        1,
        DisasmOptions {
            arm_push_pop_aliases: false,
        },
    )
    .unwrap();
    assert_eq!(syntax(&cond[0]).unwrap(), "stmfdne sp!, {r4, lr}");

    // 32-bit Thumb stack-multiple aliases also expand; 16-bit Thumb
    // push/pop have no direct stm/ldm form and stay as they are.
    let thumb_wide = disassemble_with_options(
        DecoderArch::Thumb,
        &[0x2D, 0xE9, 0xFF, 0x00],
        Address::Virtual(0x1000),
        1,
        DisasmOptions {
            arm_push_pop_aliases: false,
        },
    )
    .unwrap();
    assert!(syntax(&thumb_wide[0]).unwrap().starts_with("stmfd sp!, {"));
    let thumb_short = disassemble_with_options(
        DecoderArch::Thumb,
        &[0x10, 0xB5],
        Address::Virtual(0x1000),
        1,
        DisasmOptions {
            arm_push_pop_aliases: false,
        },
    )
    .unwrap();
    assert_eq!(syntax(&thumb_short[0]).unwrap(), "push {r4, lr}");
}

#[test]
fn arm64_scalar_and_neon_decode() {
    let bytes = [
        0x20, 0x00, 0x02, 0x8B, 0x20, 0x84, 0xA2, 0x4E,
    ];
    let insns = disassemble(
        DecoderArch::Arm64,
        &bytes,
        Address::Virtual(0x1000),
        8,
    )
    .unwrap();
    assert_eq!(syntax(&insns[0]).unwrap(), "add x0, x1, x2");
    assert_eq!(syntax(&insns[1]).unwrap(), "add v0.4s, v1.4s, v2.4s");
    assert_eq!(insns[0].iset, InstructionSet::AArch64);
}

#[test]
fn riscv_decodes_li_and_ret() {
    // li a0,1 ; ret  (RV64)
    let insns = disassemble(
        DecoderArch::RiscV64,
        &[0x13, 0x05, 0x10, 0x00, 0x82, 0x80],
        Address::Virtual(0x1000),
        8,
    )
    .unwrap();
    assert_eq!(insns.len(), 2);
    assert_eq!(syntax(&insns[0]).unwrap(), "li a0, 1");
    assert_eq!(syntax(&insns[1]).unwrap(), "ret");
    assert_eq!(insns[0].iset, InstructionSet::RiscV64);
}

#[test]
fn riscv_marks_jal_ra_as_call_and_jal_x0_as_branch() {
    use inst_model::{ControlFlow, Target};
    // li a0,1 ; jal ra,+8 (call to 0x100c) ; ret ; ret
    let call = disassemble(
        DecoderArch::RiscV64,
        &[0x13, 0x05, 0x10, 0x00, 0xEF, 0x00, 0x80, 0x00, 0x67, 0x80, 0x00, 0x00],
        Address::Virtual(0x1000),
        8,
    )
    .unwrap();
    assert!(matches!(
        call[1].control_flow,
        ControlFlow::Call {
            target: Target::Direct(Address::Virtual(0x100c))
        }
    ));
    // jal x0,+8 is an unconditional branch, not a call.
    let branch = disassemble(
        DecoderArch::RiscV64,
        &[0x6F, 0x00, 0x80, 0x00],
        Address::Virtual(0x1000),
        8,
    )
    .unwrap();
    assert!(matches!(
        branch[0].control_flow,
        ControlFlow::Branch {
            target: Target::Direct(Address::Virtual(0x1008)),
            ..
        }
    ));
}

#[test]
fn clr_decodes_nop_and_ret() {
    let insns = disassemble(
        DecoderArch::Clr,
        &[0x00, 0x2A],
        Address::MethodOffset(0x100),
        8,
    )
    .unwrap();
    assert_eq!(insns.len(), 2);
    assert_eq!(insns[0].iset, InstructionSet::Clr);
    assert_eq!(syntax(&insns[0]).unwrap(), "nop");
    assert_eq!(syntax(&insns[1]).unwrap(), "ret");
}

#[test]
fn jvm_decodes_nop_and_return() {
    let insns = disassemble(
        DecoderArch::Jvm,
        &[0x00, 0xA9, 0x00],
        Address::MethodOffset(0x100),
        8,
    )
    .unwrap();
    assert_eq!(insns.len(), 2);
    assert_eq!(insns[0].iset, InstructionSet::Jvm);
    assert_eq!(syntax(&insns[0]).unwrap(), "nop");
    assert_eq!(syntax(&insns[1]).unwrap(), "return");
}

#[test]
fn max_instructions_limits_output() {
    let insns = disassemble(
        DecoderArch::X86_64,
        &[0x90, 0x90, 0x90, 0x90],
        Address::Virtual(0),
        2,
    )
    .unwrap();
    assert_eq!(insns.len(), 2);
}
