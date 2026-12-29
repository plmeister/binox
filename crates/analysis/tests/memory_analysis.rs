//! Decoder-backed memory/pointer analysis tests (BIN-016).
//!
//! Uses small in-memory synthetic byte sequences; no compiled binaries are
//! checked in.

use inst_analysis::{Confidence, MemoryRegion, PointerTarget, analyze_memory};
use inst_decoders::{DecoderArch, disassemble};
use inst_model::{Address, DataOperation};

fn decode(arch: DecoderArch, bytes: &[u8], base: u64) -> Vec<inst_model::Instruction> {
    disassemble(arch, bytes, Address::Virtual(base), 128).expect("decode")
}

#[test]
fn decoders_mark_pointer_arithmetic_operations() {
    // x86-64: lea rax, [rip + 0x10]; add rax, 0x10; sub rax, 4
    let x86 = decode(
        DecoderArch::X86_64,
        &[
            0x48, 0x8D, 0x05, 0x10, 0x00, 0x00, 0x00, //
            0x48, 0x83, 0xC0, 0x10, //
            0x48, 0x83, 0xE8, 0x04,
        ],
        0x401000,
    );
    let operations: Vec<DataOperation> = x86.iter().map(|insn| insn.operation).collect();
    assert_eq!(
        operations,
        vec![
            DataOperation::AddressOf,
            DataOperation::Add,
            DataOperation::Subtract
        ]
    );

    // AArch64: sub sp, sp, #16; add x1, sp, #8
    let arm64 = decode(
        DecoderArch::Arm64,
        &[
            0xFF, 0x43, 0x00, 0xD1, //
            0xE1, 0x23, 0x00, 0x91,
        ],
        0x401000,
    );
    let operations: Vec<DataOperation> = arm64.iter().map(|insn| insn.operation).collect();
    assert_eq!(operations, vec![DataOperation::Subtract, DataOperation::Add]);

    // RISC-V 64: addi sp, sp, -16; addi a0, sp, 8
    let riscv = decode(
        DecoderArch::RiscV64,
        &[
            0x13, 0x01, 0x01, 0xFF, //
            0x13, 0x05, 0x81, 0x00,
        ],
        0x401000,
    );
    let operations: Vec<DataOperation> = riscv.iter().map(|insn| insn.operation).collect();
    assert_eq!(operations, vec![DataOperation::Add, DataOperation::Add]);
}

#[test]
fn managed_decoders_mark_data_operations() {
    let clr = decode(
        DecoderArch::Clr,
        &[0x17, 0x58, 0x59, 0x5A, 0x5F, 0x62],
        0x401000,
    );
    let operations: Vec<DataOperation> = clr.iter().map(|insn| insn.operation).collect();
    assert_eq!(
        operations,
        vec![
            DataOperation::Move,
            DataOperation::Add,
            DataOperation::Subtract,
            DataOperation::Multiply,
            DataOperation::Bitwise,
            DataOperation::Shift,
        ]
    );

    let jvm = decode(
        DecoderArch::Jvm,
        &[0x04, 0x60, 0x64, 0x68, 0x7E, 0x78],
        0x401000,
    );
    let operations: Vec<DataOperation> = jvm.iter().map(|insn| insn.operation).collect();
    assert_eq!(
        operations,
        vec![
            DataOperation::Move,
            DataOperation::Add,
            DataOperation::Subtract,
            DataOperation::Multiply,
            DataOperation::Bitwise,
            DataOperation::Shift,
        ]
    );

    let wasm = decode(
        DecoderArch::Wasm,
        &[
            0x20, 0x00, // local.get 0
            0x41, 0x01, // i32.const 1
            0x6A, // i32.add
            0x6B, // i32.sub
            0x6C, // i32.mul
            0x71, // i32.and
            0x74, // i32.shl
        ],
        0x401000,
    );
    let operations: Vec<DataOperation> = wasm.iter().map(|insn| insn.operation).collect();
    assert_eq!(
        operations,
        vec![
            DataOperation::Move,
            DataOperation::Move,
            DataOperation::Add,
            DataOperation::Subtract,
            DataOperation::Multiply,
            DataOperation::Bitwise,
            DataOperation::Shift,
        ]
    );
}

#[test]
fn x86_stack_locals_and_global_pointer_flow() {
    let bytes = [
        0x55, // push rbp
        0x48, 0x89, 0xE5, // mov rbp, rsp
        0x48, 0x83, 0xEC, 0x20, // sub rsp, 0x20
        0x48, 0x8D, 0x05, 0x10, 0x00, 0x00, 0x00, // lea rax, [rip + 0x10]
        0x48, 0x8B, 0x50, 0x08, // mov rdx, [rax + 8]
        0x48, 0x89, 0x45, 0xF8, // mov [rbp - 8], rax
        0x48, 0x8B, 0x4D, 0xF0, // mov rcx, [rbp - 0x10]
        0x48, 0x89, 0x4D, 0xE8, // mov [rbp - 0x18], rcx
        0xC3, // ret
    ];
    let instructions = decode(DecoderArch::X86_64, &bytes, 0x401000);
    let analysis = analyze_memory(&instructions);

    let lea_fact = analysis
        .pointers
        .iter()
        .find(|fact| fact.instruction == 3)
        .expect("lea pointer fact");
    assert_eq!(lea_fact.value.confidence, Confidence::Proven);
    // lea at 0x401008, length 7, displacement 0x10.
    assert_eq!(
        lea_fact.value.target,
        PointerTarget::Global { address: 0x40101F }
    );

    let global = analysis
        .references
        .iter()
        .find(|reference| reference.instruction == 4)
        .expect("global load reference");
    assert_eq!(
        global.region,
        MemoryRegion::Global { address: 0x401027 }
    );
    assert_eq!(global.confidence, Confidence::Proven);

    let stack_offsets: Vec<i64> = analysis
        .references
        .iter()
        .filter(|reference| reference.instruction > 4)
        .filter_map(|reference| match reference.region {
            MemoryRegion::Stack { offset } => Some(offset),
            _ => None,
        })
        .collect();
    assert_eq!(stack_offsets, vec![-16, -24, -32]);
    assert!(
        analysis
            .references
            .iter()
            .filter(|reference| reference.instruction > 4)
            .all(|reference| reference.confidence == Confidence::Proven)
    );
}

#[test]
fn arm64_and_riscv_stack_references_resolve_from_decoded_facts() {
    // AArch64: sub sp, sp, #16; add x1, sp, #8; str x0, [x1]; ldr x2, [sp, #8]; ret
    let arm64 = decode(
        DecoderArch::Arm64,
        &[
            0xFF, 0x43, 0x00, 0xD1, //
            0xE1, 0x23, 0x00, 0x91, //
            0x20, 0x00, 0x00, 0xF9, //
            0xE2, 0x07, 0x40, 0xF9, //
            0xC0, 0x03, 0x5F, 0xD6,
        ],
        0x401000,
    );
    let analysis = analyze_memory(&arm64);
    let offsets: Vec<i64> = analysis
        .references
        .iter()
        .filter_map(|reference| match reference.region {
            MemoryRegion::Stack { offset } => Some(offset),
            _ => None,
        })
        .collect();
    assert_eq!(offsets, vec![-8, -8]);
    assert!(
        analysis
            .references
            .iter()
            .all(|reference| reference.confidence == Confidence::Proven)
    );

    // RISC-V 64: addi sp, sp, -16; addi a0, sp, 8; sd a0, 8(sp); ld a1, 8(sp); ret
    let riscv = decode(
        DecoderArch::RiscV64,
        &[
            0x13, 0x01, 0x01, 0xFF, //
            0x13, 0x05, 0x81, 0x00, //
            0x23, 0x34, 0xA1, 0x00, //
            0x83, 0x35, 0x81, 0x00, //
            0x67, 0x80, 0x00, 0x00,
        ],
        0x401000,
    );
    let analysis = analyze_memory(&riscv);
    let offsets: Vec<i64> = analysis
        .references
        .iter()
        .filter_map(|reference| match reference.region {
            MemoryRegion::Stack { offset } => Some(offset),
            _ => None,
        })
        .collect();
    assert_eq!(offsets, vec![-8, -8]);
    assert!(
        analysis
            .pointers
            .iter()
            .any(|fact| fact.instruction == 1
                && fact.value.target == PointerTarget::Stack { offset: -8 })
    );
}
