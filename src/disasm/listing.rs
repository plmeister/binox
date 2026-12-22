//! Disassembly listings: decode a byte range and annotate branch targets with
//! labels plus user-supplied labels/notes.

use std::collections::{BTreeMap, BTreeSet};

use crate::annotations::{Annotations, Location};

use super::{Arch, Instruction, disassemble};

#[derive(Clone, Debug)]
pub struct ListingRow {
    pub instruction: Instruction,
    /// Label shown at this address (user label wins over the auto label).
    pub label: Option<String>,
    pub note: Option<String>,
    pub is_branch: bool,
    pub target: Option<u64>,
    /// Label of the branch target, when known.
    pub target_label: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct Listing {
    pub rows: Vec<ListingRow>,
    /// All labels in effect for this listing (address -> text).
    #[allow(dead_code)]
    pub labels: BTreeMap<u64, String>,
}

impl Listing {
    #[allow(dead_code)]
    pub fn label_at(&self, address: u64) -> Option<&str> {
        self.labels.get(&address).map(String::as_str)
    }
}

/// Build a listing for `bytes` mapped at `address`.
pub fn build(
    arch: Arch,
    bytes: &[u8],
    address: u64,
    max_instructions: usize,
    annotations: &Annotations,
) -> Result<Listing, String> {
    let instructions = disassemble(arch, bytes, address, max_instructions)?;
    let end = address.saturating_add(bytes.len() as u64);

    // First pass: collect in-range branch targets.
    let mut targets = BTreeSet::new();
    let mut branches = Vec::with_capacity(instructions.len());
    for insn in &instructions {
        let target = if is_branch_mnemonic(&insn.mnemonic) {
            branch_target(insn)
        } else {
            None
        };
        if let Some(target) = target
            && target >= address
            && target < end
        {
            targets.insert(target);
        }
        branches.push(target);
    }

    // Auto labels for branch targets; user labels override them.
    let mut labels: BTreeMap<u64, String> = targets
        .iter()
        .map(|&target| (target, format!("loc_{target:X}")))
        .collect();
    for (address, label) in annotations.virtual_labels() {
        labels.insert(address, label.to_string());
    }

    let rows = instructions
        .into_iter()
        .zip(branches)
        .map(|(instruction, target)| {
            let addr = instruction.address;
            ListingRow {
                label: labels.get(&addr).cloned(),
                note: annotations.note(Location::va(addr)).map(str::to_string),
                target_label: target.and_then(|target| labels.get(&target).cloned()),
                is_branch: target.is_some(),
                target,
                instruction,
            }
        })
        .collect();

    Ok(Listing { rows, labels })
}

pub(crate) fn is_branch_mnemonic(mnemonic: &str) -> bool {
    let m = mnemonic.to_ascii_lowercase();
    m.starts_with('j')
        || m.starts_with('b')
        || m.starts_with("call")
        || m.starts_with("loop")
        || m.starts_with("cb")
        || m.starts_with("tb")
}

/// Candidate addresses referenced by an instruction's operands.
///
/// This is a heuristic over the rendered operand text: hex immediates
/// (`0x...`, `#0x...`) are taken as absolute addresses, and x86 RIP-relative
/// operands (`[rip + 0x2f]` / `[rip - 0x10]`) are resolved against the end of
/// the instruction. Displacements behind other base registers are ignored, as
/// are decimal immediates (only `#`-prefixed forms are considered).
pub fn referenced_addresses(instruction: &Instruction) -> Vec<u64> {
    let lower = instruction.operands.to_ascii_lowercase();
    let mut out: Vec<u64> = Vec::new();
    let mut skip: Vec<(usize, usize)> = Vec::new();

    // RIP-relative memory operands: resolve `rip +/- disp` to an address.
    let mut search = 0;
    while let Some(found) = lower[search..].find("rip") {
        let start = search + found;
        search = start + 3;
        let prev_ok = start == 0 || !lower.as_bytes()[start - 1].is_ascii_alphanumeric();
        let next_ok = search >= lower.len() || !lower.as_bytes()[search].is_ascii_alphanumeric();
        if !prev_ok || !next_ok {
            continue;
        }
        let segment_end = lower[search..]
            .find(|c| c == ']' || c == ',')
            .map(|ix| search + ix)
            .unwrap_or(lower.len());
        skip.push((start, segment_end));
        let rest = lower[search..segment_end].trim_start();
        let (sign, rest) = if let Some(rest) = rest.strip_prefix('+') {
            (1i64, rest)
        } else if let Some(rest) = rest.strip_prefix('-') {
            (-1i64, rest)
        } else {
            continue;
        };
        if let Some(displacement) = hex_prefix(rest.trim_start()) {
            let next = instruction.address.saturating_add(instruction.bytes.len() as u64);
            out.push(if sign > 0 {
                next.wrapping_add(displacement)
            } else {
                next.wrapping_sub(displacement)
            });
        }
    }

    // Absolute hex immediates, e.g. `mov edi, 0x402000` or `[0x402000]`.
    let bytes = lower.as_bytes();
    let mut ix = 0;
    while ix + 1 < bytes.len() {
        if bytes[ix] == b'0' && bytes[ix + 1] == b'x' {
            let end = hex_digits_end(&lower, ix + 2);
            if end > ix + 2 {
                if let Ok(value) = u64::from_str_radix(&lower[ix + 2..end], 16)
                    && !in_ranges(ix, &skip)
                {
                    out.push(value);
                }
            }
            ix = end.max(ix + 2);
            continue;
        }
        ix += 1;
    }

    let mut seen = BTreeSet::new();
    out.retain(|value| seen.insert(*value));
    out
}

/// End index (exclusive) of the hex digits starting at `start`.
fn hex_digits_end(text: &str, start: usize) -> usize {
    let bytes = text.as_bytes();
    let mut end = start;
    while end < bytes.len() && bytes[end].is_ascii_hexdigit() {
        end += 1;
    }
    end
}

fn hex_prefix(text: &str) -> Option<u64> {
    let text = text.trim_start_matches(|c: char| c == '#' || c.is_whitespace());
    let hex = text.strip_prefix("0x")?;
    let end = hex_digits_end(hex, 0);
    if end == 0 {
        return None;
    }
    u64::from_str_radix(&hex[..end], 16).ok()
}

fn in_ranges(index: usize, ranges: &[(usize, usize)]) -> bool {
    ranges
        .iter()
        .any(|&(start, end)| index >= start && index < end)
}

/// Extract the first hex immediate (`0x...` or `#0x...`) from the operands.
pub(crate) fn branch_target(instruction: &Instruction) -> Option<u64> {
    for token in instruction.operands.split(|c: char| c.is_whitespace() || c == ',') {
        let token = token.trim_start_matches('#').trim();
        let Some(hex) = token.strip_prefix("0x").or_else(|| token.strip_prefix("0X")) else {
            continue;
        };
        if let Ok(value) = u64::from_str_radix(hex.trim_end_matches(')'), 16) {
            return Some(value);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn branch_targets_get_auto_labels_and_user_labels_override() {
        // x86-64: jmp +3 ; nop ; nop ; nop ; ret  -> target 0x1005
        let bytes = [0xEB, 0x03, 0x90, 0x90, 0x90, 0xC3];
        let listing = build(Arch::X86_64, &bytes, 0x1000, 16, &Annotations::default()).unwrap();
        assert_eq!(listing.rows.len(), 5);
        let jump = &listing.rows[0];
        assert!(jump.is_branch);
        assert_eq!(jump.target, Some(0x1005));
        assert_eq!(jump.target_label.as_deref(), Some("loc_1005"));
        assert_eq!(listing.rows[4].label.as_deref(), Some("loc_1005"));

        let mut annotations = Annotations::default();
        annotations.set_label(Location::va(0x1005), "done");
        annotations.set_note(Location::va(0x1005), "falls through to the epilogue");
        let annotated =
            build(Arch::X86_64, &bytes, 0x1000, 16, &annotations).unwrap();
        assert_eq!(annotated.rows[0].target_label.as_deref(), Some("done"));
        assert_eq!(annotated.rows[4].label.as_deref(), Some("done"));
        assert_eq!(
            annotated.rows[4].note.as_deref(),
            Some("falls through to the epilogue")
        );
    }

    #[test]
    fn out_of_range_branch_targets_are_not_labelled() {
        // jmp 0x2000 while the listing covers 0x1000..0x1006
        let bytes = [0xE9, 0xFB, 0x0F, 0x00, 0x00, 0xC3];
        let listing = build(Arch::X86_64, &bytes, 0x1000, 16, &Annotations::default()).unwrap();
        assert_eq!(listing.rows[0].target, Some(0x2000));
        assert_eq!(listing.rows[0].target_label, None);
        assert!(listing.labels.is_empty());
    }

    #[test]
    fn referenced_addresses_resolves_rip_relative_and_immediates() {
        // lea rdi, [rip + 0x10] at 0x1000 -> next 0x1007 + 0x10 = 0x1017.
        let lea = disassemble(Arch::X86_64, &[0x48, 0x8D, 0x3D, 0x10, 0x00, 0x00, 0x00], 0x1000, 4)
            .unwrap()
            .remove(0);
        assert_eq!(referenced_addresses(&lea), [0x1017]);

        // lea rdi, [rip - 0x10] -> 0x1007 - 0x10 = 0xFF7.
        let back = disassemble(Arch::X86_64, &[0x48, 0x8D, 0x3D, 0xF0, 0xFF, 0xFF, 0xFF], 0x1000, 4)
            .unwrap()
            .remove(0);
        assert_eq!(referenced_addresses(&back), [0xFF7]);

        // movabs rax, 0x402000 -> absolute immediate.
        let mov = disassemble(
            Arch::X86_64,
            &[0x48, 0xB8, 0x00, 0x20, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00],
            0x1000,
            4,
        )
        .unwrap()
        .remove(0);
        assert_eq!(referenced_addresses(&mov), [0x402000]);

        // The RIP displacement alone must not also be reported as absolute.
        assert!(!referenced_addresses(&lea).contains(&0x10));
    }

    #[test]
    fn arm64_branch_target_parsing() {
        // b #0x1008 (AArch64): imm26=2 -> 02 00 00 14 little-endian
        let bytes = [0x02, 0x00, 0x00, 0x14];
        let listing = build(Arch::Arm64, &bytes, 0x1000, 8, &Annotations::default()).unwrap();
        assert_eq!(listing.rows[0].target, Some(0x1008));
        assert!(listing.rows[0].is_branch);
    }
}
