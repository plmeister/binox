//! Function-level control-flow/call graph view for the disassembly tab.
//!
//! The graph is focused on one function from the section's call graph and
//! shows its callers/callees up to a configurable depth. Each function can be
//! collapsed to a summary card or expanded to show its basic-block listings.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ops::Range;

use gpui_kit::component::scroll::ScrollableElement as _;
use super::*;
use crate::disasm::listing::ListingRow;
use inst_analysis::{BlockId, CallGraph, EdgeKind, build_cfg};

const NODE_WIDTH: f32 = 330.0;
const BLOCK_HEADER_HEIGHT: f32 = 18.0;
const LINE_HEIGHT: f32 = 14.0;
const BLOCK_PAD: f32 = 6.0;
const COL_GAP: f32 = 72.0;
const ROW_GAP: f32 = 16.0;
const MARGIN: f32 = 20.0;
const MAX_LINES: usize = 26;

const FUNCTION_COLLAPSED_WIDTH: f32 = 280.0;
const FUNCTION_HEADER_HEIGHT: f32 = 24.0;
const FUNCTION_COLLAPSED_BODY: f32 = 38.0;
const FUNCTION_BODY_PAD: f32 = 10.0;
const FUNCTION_COL_GAP: f32 = 96.0;
const FUNCTION_ROW_GAP: f32 = 30.0;
const MAX_VIEW_FUNCTIONS: usize = 96;

mod layout;
mod render;

pub(crate) use layout::*;

#[cfg(test)]
mod tests {
    use super::{SectionGraph, build_view};
    use crate::annotations::Annotations;
    use crate::disasm::listing;
    use crate::disasm::Arch;
    use std::collections::{BTreeMap, BTreeSet};

    fn sample_graph() -> (SectionGraph, Vec<listing::ListingRow>) {
        // nop; je +2; nop; ret
        let bytes = [0x90, 0x74, 0x02, 0x90, 0xC3];
        let rows = listing::build(Arch::X86_64, &bytes, 0x1000, 16, &Annotations::default())
            .unwrap()
            .rows;
        let model = SectionGraph::build(&rows, &BTreeMap::new()).expect("model");
        (model, rows)
    }

    #[test]
    fn builds_layered_function_graph_with_expandable_blocks() {
        let (model, rows) = sample_graph();
        let focus = model.function_at(0x1000).expect("focus");
        let mut expanded = BTreeSet::new();
        expanded.insert(focus);
        let graph = build_view(&model, &rows, Some(focus), 2, &expanded, false, None)
            .expect("graph");
        assert!(!graph.functions.is_empty());
        let function = graph.function(focus).expect("focus function");
        assert!(function.expanded);
        assert_eq!(function.blocks.len(), function.block_count);
        assert!(graph.width > 0.0 && graph.height > 0.0);
        for edge in &graph.edges {
            assert!(edge.points.len() >= 2);
        }
        // Collapsing hides the block listing but keeps the function card.
        let graph = build_view(&model, &rows, Some(focus), 2, &BTreeSet::new(), false, None)
            .expect("collapsed graph");
        let function = graph.function(focus).expect("focus function");
        assert!(!function.expanded);
        assert!(function.blocks.is_empty());
    }

    #[test]
    fn trace_coverage_marks_executed_and_unexecuted_blocks() {
        let (model, rows) = sample_graph();
        let focus = model.function_at(0x1000).expect("focus");
        let instructions: Vec<_> = rows
            .iter()
            .map(|row| row.instruction.clone())
            .collect();
        let mut trace = inst_analysis::TraceData::default();
        trace.add_instruction(0x1000, 3);
        let coverage =
            inst_analysis::build_trace_coverage(&instructions, &trace);
        let mut expanded = BTreeSet::new();
        expanded.insert(focus);
        let graph = build_view(
            &model,
            &rows,
            Some(focus),
            2,
            &expanded,
            false,
            Some(&coverage),
        )
        .expect("graph");
        let function = graph.function(focus).expect("focus function");
        assert!(function.trace_total_blocks.unwrap_or(0) > 0);
        assert!(function.trace_executed_blocks.unwrap_or(0) > 0);
        assert!(function.trace_execution_count.unwrap_or(0) > 0);
        let counts: Vec<_> = function
            .blocks
            .iter()
            .map(|block| block.execution_count.expect("trace count"))
            .collect();
        assert!(counts.contains(&3), "{counts:?}");
        assert!(counts.contains(&0), "{counts:?}");
    }

    fn call_row(address: u64, target: u64) -> listing::ListingRow {
        use inst_model::{Address, ControlFlow, Instruction, InstructionSet, Target};
        listing::ListingRow {
            instruction: Instruction::new(
                Address::Virtual(address),
                5,
                InstructionSet::X86_64,
                "call",
                0,
            )
            .with_control_flow(ControlFlow::Call {
                target: Target::Direct(Address::Virtual(target)),
            }),
            label: None,
            note: None,
            is_branch: true,
            target: Some(target),
            target_label: None,
        }
    }

    fn ret_row(address: u64) -> listing::ListingRow {
        use inst_model::{Address, ControlFlow, Instruction, InstructionSet};
        listing::ListingRow {
            instruction: Instruction::new(
                Address::Virtual(address),
                1,
                InstructionSet::X86_64,
                "ret",
                0,
            )
            .with_control_flow(ControlFlow::Return),
            label: None,
            note: None,
            is_branch: false,
            target: None,
            target_label: None,
        }
    }

    #[test]
    fn depth_and_caller_filters_limit_functions_and_draw_call_edges() {
        let rows = vec![
            call_row(0x1000, 0x1010),
            ret_row(0x1005),
            call_row(0x1010, 0x1020),
            ret_row(0x1015),
            ret_row(0x1020),
        ];
        let model = SectionGraph::build(&rows, &BTreeMap::new()).expect("model");
        let focus = model.function_at(0x1000).expect("focus");
        let mut expanded = BTreeSet::new();
        expanded.insert(focus);

        let depth1 = build_view(&model, &rows, Some(focus), 1, &expanded, false, None)
            .expect("depth 1 graph");
        assert_eq!(depth1.functions.len(), 2);
        assert_eq!(depth1.call_edges.len(), 1);
        assert!(depth1.functions.iter().any(|f| f.start == 0x1010 && !f.expanded));
        assert_eq!(
            depth1
                .function(focus)
                .map(|f| f.callee_count)
                .unwrap_or(0),
            1
        );

        let depth2 = build_view(&model, &rows, Some(focus), 2, &expanded, false, None)
            .expect("depth 2 graph");
        assert_eq!(depth2.functions.len(), 3);
        assert_eq!(depth2.call_edges.len(), 2);

        let with_callers = build_view(&model, &rows, Some(focus), 1, &expanded, true, None)
            .expect("caller graph");
        let focus_function = with_callers.function(focus).expect("focus");
        assert_eq!(focus_function.caller_count, 0);
        let callee_id = model.function_at(0x1010).expect("callee id");
        assert!(with_callers
            .call_edges
            .iter()
            .any(|edge| edge.from == focus && edge.to == callee_id));
        // Expand a callee too: both listings are present while the remaining
        // function stays collapsed.
        let mut expanded_edges = expanded.clone();
        let callee = model.function_at(0x1010).expect("callee");
        expanded_edges.insert(callee);
        let expanded_graph = build_view(&model, &rows, Some(focus), 2, &expanded_edges, false, None)
            .expect("expanded graph");
        assert_eq!(
            expanded_graph
                .functions
                .iter()
                .filter(|function| function.expanded && !function.blocks.is_empty())
                .count(),
            2
        );
        assert!(expanded_graph.functions.iter().any(|function| {
            !function.expanded && function.block_count == 1
        }));
        for edge in &expanded_graph.call_edges {
            assert!(edge.points.len() >= 2);
        }
    }

    #[test]
    fn branch_snippets_name_target_block() {
        // jmp +0 (targets the next instruction); ret
        let bytes = [0xEB, 0x00, 0xC3];
        let rows = listing::build(
            Arch::X86_64,
            &bytes,
            0x1000,
            16,
            &Annotations::default(),
        )
        .unwrap()
        .rows;
        let model = SectionGraph::build(&rows, &BTreeMap::new()).expect("model");
        let focus = model.function_at(0x1000).expect("focus");
        let mut expanded = BTreeSet::new();
        expanded.insert(focus);
        let graph = build_view(&model, &rows, Some(focus), 2, &expanded, false, None)
            .expect("graph");
        let function = graph.function(focus).expect("focus function");
        let lines: Vec<&str> = function
            .blocks
            .iter()
            .flat_map(|block| block.lines.iter())
            .map(String::as_str)
            .collect();
        assert!(
            lines.iter().any(|line| {
                line.contains("→ block #") || line.contains("→ fn ")
            }),
            "branch snippet missing block/function target: {lines:?}"
        );
    }

    #[test]
    fn empty_rows_produce_no_graph() {
        assert!(SectionGraph::build(&[], &BTreeMap::new()).is_none());
    }
}
