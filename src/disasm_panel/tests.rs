use super::analysis::{analyze_rows, index_refs};
use crate::binary::raw_section;
use crate::disasm::Instruction;
use crate::disasm::listing::ListingRow;
use crate::source_map::SourceMap;
use inst_model::{Address, Condition, ControlFlow, InstructionSet, Target};

fn row(address: u64, target: Option<u64>) -> ListingRow {
    let flow = match target {
        Some(t) => ControlFlow::Branch {
            target: Target::Direct(Address::Virtual(t)),
            condition: Condition::Always,
        },
        None => ControlFlow::Sequential,
    };
    ListingRow {
        instruction: Instruction::new(
            Address::Virtual(address),
            2,
            InstructionSet::X86_64,
            "jmp",
            0,
        )
        .with_control_flow(flow),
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

#[test]
fn analyze_rows_produces_categories_stack_and_function_overlays() {
    use inst_model::InstructionFlags;
    let rows = vec![
        ListingRow {
            instruction: Instruction::new(
                Address::Virtual(0x1000),
                4,
                InstructionSet::X86_64,
                "push",
                0,
            )
            .with_flags(InstructionFlags::STACK_OPERATION)
            .with_flags(InstructionFlags::STACK_PUSH),
            label: None,
            note: None,
            is_branch: false,
            target: None,
            target_label: None,
        },
        row(0x1004, None),
    ];
    let source_map = SourceMap::default();
    let (overlays, bins) = analyze_rows(
        &rows,
        0x1000,
        0x10,
        &std::collections::BTreeMap::new(),
        &source_map,
    );
    assert_eq!(overlays.len(), 2);
    assert!(
        overlays[0]
            .categories
            .contains(&inst_analysis::Category::Stack)
    );
    assert_eq!(overlays[0].stack_depth, Some(-8));
    assert!(overlays[0].function.is_some());
    assert_eq!(bins.len(), 64);
}

#[test]
fn analyze_rows_attaches_dwarf_source_locations() {
    use crate::binary::dwarf::{DwarfFunction, DwarfInfo, LineEntry};
    use crate::source_map::SourceMap;
    let rows = vec![row(0x1000, None), row(0x1004, None)];
    let dwarf = DwarfInfo {
        source: None,
        files: vec!["/src/test.c".into()],
        lines: vec![
            LineEntry {
                address: 0x1000,
                end: 0x1004,
                file: "/src/test.c".into(),
                line: 7,
                column: 1,
            },
            LineEntry {
                address: 0x1004,
                end: 0x1008,
                file: "/src/test.c".into(),
                line: 8,
                column: 3,
            },
        ],
        functions: vec![DwarfFunction {
            name: "foo".into(),
            linkage_name: None,
            low_pc: 0x1000,
            high_pc: 0x1008,
            decl_file: Some("/src/test.c".into()),
            decl_line: Some(5),
        }],
        inlines: Vec::new(),
    };
    let source_map = SourceMap::from_dwarf(&dwarf);
    let (overlays, _) = analyze_rows(
        &rows,
        0x1000,
        8,
        &std::collections::BTreeMap::new(),
        &source_map,
    );
    assert_eq!(overlays.len(), 2);
    let first = overlays[0].source.as_ref().expect("line at 0x1000");
    assert_eq!(first.file, "/src/test.c");
    assert_eq!(first.line, 7);
    assert_eq!(overlays[1].source.as_ref().unwrap().line, 8);
    assert_eq!(overlays[0].function.as_deref(), Some("foo"));
}
