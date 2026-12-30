//! Binary patch helpers: architecture-specific NOP fills and overwrite plans.
//!
//! Both the console (`patch`, `nop`, `save`) and disassembly UI use these
//! helpers so patched bytes are generated consistently.

use crate::buffer::DocumentBuffer;
use crate::disasm::Arch;

/// An architecture's instruction NOP encoding and width in bytes.
pub fn nop_encoding(arch: Arch) -> (&'static [u8], usize) {
    match arch {
        Arch::X86_16 | Arch::X86_32 | Arch::X86_64 => (&[0x90], 1),
        Arch::Arm => (&[0x00, 0xF0, 0x20, 0xE3], 4),
        Arch::Thumb => (&[0x00, 0xBF], 2),
        Arch::Arm64 => (&[0x1F, 0x20, 0x03, 0xD5], 4),
        Arch::RiscV32 | Arch::RiscV64 => (&[0x13, 0x00, 0x00, 0x00], 4),
        Arch::Clr | Arch::Jvm => (&[0x00], 1),
        Arch::Dex => (&[0x00, 0x00], 2),
        Arch::Wasm => (&[0x01], 1),
    }
}

/// Build `len` bytes of architecture NOPs.
///
/// Fixed-width instruction sets require `len` to be zero or a multiple of the
/// instruction width; x86 and bytecode architectures fill any byte count.
pub fn nop_fill(arch: Arch, len: u64) -> Result<Vec<u8>, String> {
    let (encoding, width) = nop_encoding(arch);
    if len == 0 {
        return Ok(Vec::new());
    }
    if len % width as u64 != 0 {
        return Err(format!(
            "{} NOPs are {width} bytes wide; patch length {len} is not a multiple of {width}",
            arch.label()
        ));
    }
    let mut out = Vec::with_capacity(len as usize);
    while (out.len() as u64) < len {
        out.extend_from_slice(encoding);
    }
    Ok(out)
}

/// Overwrite bytes in a buffer and return the number of bytes written.
pub fn apply_overwrite(
    buffer: &mut DocumentBuffer,
    offset: u64,
    bytes: &[u8],
) -> Result<usize, String> {
    if bytes.is_empty() {
        return Err("patch needs at least one byte".into());
    }
    buffer
        .overwrite(offset, bytes)
        .map_err(|err| err.to_string())?;
    Ok(bytes.len())
}

/// Overwrite `len` bytes at `offset` with NOP instructions.
pub fn apply_nop(
    buffer: &mut DocumentBuffer,
    arch: Arch,
    offset: u64,
    len: u64,
) -> Result<Vec<u8>, String> {
    let bytes = nop_fill(arch, len)?;
    apply_overwrite(buffer, offset, &bytes)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nop_fills_match_arch_widths() {
        assert_eq!(nop_fill(Arch::X86_64, 3).unwrap(), [0x90, 0x90, 0x90]);
        assert_eq!(
            nop_fill(Arch::Arm64, 4).unwrap(),
            [0x1F, 0x20, 0x03, 0xD5]
        );
        assert_eq!(nop_fill(Arch::Thumb, 4).unwrap(), [0x00, 0xBF, 0x00, 0xBF]);
        assert_eq!(
            nop_fill(Arch::RiscV64, 4).unwrap(),
            [0x13, 0x00, 0x00, 0x00]
        );
        assert!(nop_fill(Arch::Arm64, 3).is_err());
        assert!(nop_fill(Arch::Thumb, 1).is_err());
        assert!(nop_fill(Arch::Jvm, 0).unwrap().is_empty());
        assert_eq!(nop_fill(Arch::Dex, 2).unwrap(), [0x00, 0x00]);
        assert!(nop_fill(Arch::Dex, 3).is_err());
        assert_eq!(nop_fill(Arch::Wasm, 3).unwrap(), [0x01, 0x01, 0x01]);
    }

    #[test]
    fn patch_overwrite_is_undoable_and_bounds_checked() {
        let mut buffer = DocumentBuffer::empty();
        buffer.insert(0, b"ABCDEF").unwrap();
        let bytes = apply_nop(&mut buffer, Arch::X86_64, 2, 2).unwrap();
        assert_eq!(bytes, [0x90, 0x90]);
        assert_eq!(buffer.slice(0, 6), b"AB\x90\x90EF");
        assert!(apply_overwrite(&mut buffer, 5, &[1, 2]).is_err());
        assert!(apply_overwrite(&mut buffer, 0, &[]).is_err());
        buffer.undo();
        assert_eq!(buffer.slice(0, 6), b"ABCDEF");
    }
}
