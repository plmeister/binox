//! ARM/Thumb execution-state discovery tests (BIN-015).
//!
//! These tests decode synthetic byte buffers with `inst-decoders` and drive
//! the public mixed-state discovery API in `inst-analysis`. No compiled
//! binaries are committed to the repository.

use std::collections::BTreeSet;

use inst_analysis::{DiscoverSeed, Endian, FunctionOrigin, discover_functions_with_state};
use inst_decoders::{DecoderArch, disassemble_with_state};
use inst_model::{Address, ExecutionState};

const BASE: u64 = 0x1000;

fn mixed_image() -> Vec<u8> {
    let mut image = vec![0u8; 0x1004];
    // 0x1000 (ARM): movw r0, #0x2001
    image[0..4].copy_from_slice(&[0x01, 0x00, 0x02, 0xE3]);
    // 0x1004 (ARM): bx r0
    image[4..8].copy_from_slice(&[0x10, 0xFF, 0x2F, 0xE1]);
    // 0x2000 (Thumb): movs r0, #1 ; bx lr
    image[0x1000..0x1002].copy_from_slice(&[0x01, 0x20]);
    image[0x1002..0x1004].copy_from_slice(&[0x70, 0x47]);
    image
}

#[test]
fn discovers_mixed_arm_thumb_functions_through_known_indirect_branch() {
    let image = mixed_image();
    let decode_image = image.clone();
    let decode = move |address: u64, state: ExecutionState, _it| {
        let offset = address.checked_sub(BASE)? as usize;
        let bytes = decode_image.get(offset..)?;
        let arch = match state {
            ExecutionState::Arm => DecoderArch::Arm,
            ExecutionState::Thumb => DecoderArch::Thumb,
            ExecutionState::Unknown => return None,
        };
        disassemble_with_state(
            arch,
            bytes,
            Address::Virtual(address),
            state,
            1,
            Default::default(),
        )
        .ok()?
        .into_iter()
        .next()
    };
    let read_memory = |address: u64, len: usize| {
        let offset = address.checked_sub(BASE)? as usize;
        image.get(offset..offset.checked_add(len)?).map(<[u8]>::to_vec)
    };
    let seeds = [
        DiscoverSeed::new(0x1000, FunctionOrigin::EntryPoint)
            .with_execution_state(ExecutionState::Arm),
    ];
    let result = discover_functions_with_state(
        &seeds,
        &Default::default(),
        decode,
        read_memory,
        Endian::Little,
        64,
    );
    let decoded: BTreeSet<(u64, ExecutionState)> = result
        .instructions
        .iter()
        .map(|instruction| {
            let address = match instruction.address {
                Address::Virtual(value) => value,
                other => panic!("unexpected address {other:?}"),
            };
            (address, instruction.execution_state)
        })
        .collect();

    assert!(decoded.contains(&(0x1000, ExecutionState::Arm)), "{decoded:?}");
    assert!(decoded.contains(&(0x1004, ExecutionState::Arm)), "{decoded:?}");
    // BX r0 targets the odd address 0x2001; the Thumb target is decoded at
    // 0x2000 and its 16-bit instructions are decoded in Thumb state.
    assert!(decoded.contains(&(0x2000, ExecutionState::Thumb)), "{decoded:?}");
    assert!(decoded.contains(&(0x2002, ExecutionState::Thumb)), "{decoded:?}");
    assert!(!decoded.contains(&(0x2000, ExecutionState::Arm)), "{decoded:?}");
}
