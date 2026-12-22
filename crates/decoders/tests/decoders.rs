//! Decoder integration tests for the standalone `inst-decoders` crate.

use inst_decoders::{disassemble, syntax, DecoderArch};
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
