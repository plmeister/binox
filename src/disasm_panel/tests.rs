use super::index_refs;
use crate::binary::raw_section;
use crate::disasm::listing::ListingRow;
use crate::disasm::Instruction;


fn row(address: u64, target: Option<u64>) -> ListingRow {
    ListingRow {
        instruction: Instruction {
            address,
            bytes: Vec::new(),
            mnemonic: "jmp".into(),
            operands: target.map(|t| format!("0x{t:X}")).unwrap_or_default(),
        },
        label: None,
        note: None,
        is_branch: target.is_some(),
        target,
        target_label: None,
    }
}

#[test]
fn refs_index_groups_branches_by_target() {
    let rows = vec![
        row(0x1000, Some(0x1010)),
        row(0x1004, Some(0x1020)),
        row(0x1008, Some(0x1010)),
        row(0x1010, None),
    ];
    let refs = index_refs(&rows);
    assert_eq!(refs.get(&0x1010), Some(&vec![0, 2]));
    assert_eq!(refs.get(&0x1020), Some(&vec![1]));
    assert_eq!(refs.get(&0x1000), None);
}

#[test]
fn instruction_at_target_lists_multiple_referrers() {
    // Two branches to 0x1010: the references view for that address shows
    // both rows, and the address itself has no incoming references.
    let rows = vec![row(0x1000, Some(0x1010)), row(0x1008, Some(0x1010))];
    let refs = index_refs(&rows);
    assert_eq!(refs[&0x1010].len(), 2);
    assert!(refs.get(&0x1000).is_none());
}

#[test]
fn raw_section_spans_the_whole_document() {
    let section = raw_section(1234);
    assert_eq!(section.offset, 0);
    assert_eq!(section.size, 1234);
    assert!(section.executable);
    assert_eq!(section.end(), 1234);
}
