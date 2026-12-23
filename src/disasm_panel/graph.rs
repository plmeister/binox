//! Control-flow graph view for the disassembly tab.
//!
//! Renders each basic block as a box containing its assembly instructions,
//! linked by edges for branches and fallthrough. Layout is a simple layered
//! left-to-right rank assignment over `inst-analysis::cfg::build_cfg`, with
//! back edges routed below the graph.

use std::collections::BTreeSet;

use gpui_kit::component::scroll::ScrollableElement as _;
use super::*;
use crate::disasm::listing::ListingRow;
use inst_analysis::{BlockId, EdgeKind, build_cfg};

const NODE_WIDTH: f32 = 350.0;
const HEADER_HEIGHT: f32 = 20.0;
const LINE_HEIGHT: f32 = 14.0;
const PAD: f32 = 6.0;
const COL_GAP: f32 = 82.0;
const ROW_GAP: f32 = 18.0;
const MARGIN: f32 = 20.0;
const MAX_LINES: usize = 26;

#[derive(Clone, Debug)]
pub(crate) struct GraphNode {
    pub block: BlockId,
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
    pub start_address: u64,
    pub end_address: u64,
    pub rows: std::ops::Range<usize>,
    pub lines: Vec<String>,
    pub function: Option<String>,
}

impl GraphNode {
    fn right(&self) -> f32 {
        self.x + self.width
    }

    fn bottom(&self) -> f32 {
        self.y + self.height
    }

    fn center_y(&self) -> f32 {
        self.y + self.height * 0.5
    }
}

#[derive(Clone, Debug)]
pub(crate) struct GraphEdge {
    pub from: BlockId,
    pub to: BlockId,
    pub kind: EdgeKind,
    /// Polyline points in graph coordinates.
    pub points: Vec<(f32, f32)>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct CfgGraph {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub width: f32,
    pub height: f32,
}

impl CfgGraph {
    pub fn node(&self, block: BlockId) -> Option<&GraphNode> {
        self.nodes.get(block)
    }
}

fn find_back_edges(adjacency: &[Vec<BlockId>]) -> BTreeSet<(BlockId, BlockId)> {
    fn visit(
        node: BlockId,
        adjacency: &[Vec<BlockId>],
        state: &mut [u8],
        back: &mut BTreeSet<(BlockId, BlockId)>,
    ) {
        state[node] = 1;
        for &next in &adjacency[node] {
            match state[next] {
                1 => {
                    back.insert((node, next));
                }
                0 => visit(next, adjacency, state, back),
                _ => {}
            }
        }
        state[node] = 2;
    }

    let mut state = vec![0u8; adjacency.len()];
    let mut back = BTreeSet::new();
    for node in 0..adjacency.len() {
        if state[node] == 0 {
            visit(node, adjacency, &mut state, &mut back);
        }
    }
    back
}

fn compute_ranks(
    adjacency: &[Vec<BlockId>],
    back_edges: &BTreeSet<(BlockId, BlockId)>,
) -> Vec<usize> {
    let count = adjacency.len();
    let mut indegree = vec![0usize; count];
    for (from, targets) in adjacency.iter().enumerate() {
        for &to in targets {
            if !back_edges.contains(&(from, to)) {
                indegree[to] += 1;
            }
        }
    }
    let mut ranks = vec![0usize; count];
    let mut queue: Vec<BlockId> = (0..count).filter(|&b| indegree[b] == 0).collect();
    let mut head = 0;
    while head < queue.len() {
        let node = queue[head];
        head += 1;
        for &next in &adjacency[node] {
            if back_edges.contains(&(node, next)) {
                continue;
            }
            if ranks[node] + 1 > ranks[next] {
                ranks[next] = ranks[node] + 1;
            }
            indegree[next] = indegree[next].saturating_sub(1);
            if indegree[next] == 0 {
                queue.push(next);
            }
        }
    }
    ranks
}

fn sample_cubic(
    p0: (f32, f32),
    p1: (f32, f32),
    p2: (f32, f32),
    p3: (f32, f32),
    steps: usize,
) -> Vec<(f32, f32)> {
    (0..=steps)
        .map(|step| {
            let t = step as f32 / steps as f32;
            let u = 1.0 - t;
            let x = u * u * u * p0.0
                + 3.0 * u * u * t * p1.0
                + 3.0 * u * t * t * p2.0
                + t * t * t * p3.0;
            let y = u * u * u * p0.1
                + 3.0 * u * u * t * p1.1
                + 3.0 * u * t * t * p2.1
                + t * t * t * p3.1;
            (x, y)
        })
        .collect()
}

/// Build the graph model for a listing's decoded rows.
pub(crate) fn build_graph(
    rows: &[ListingRow],
    symbol_names: &std::collections::BTreeMap<u64, String>,
) -> Option<CfgGraph> {
    if rows.is_empty() {
        return None;
    }
    let instructions: Vec<_> = rows.iter().map(|row| row.instruction.clone()).collect();
    let cfg = build_cfg(&instructions);
    if cfg.blocks.is_empty() {
        return None;
    }
    let functions = inst_analysis::identify_functions_with_names(&instructions, symbol_names);

    let block_count = cfg.blocks.len();
    let mut adjacency: Vec<Vec<BlockId>> = vec![Vec::new(); block_count];
    for edge in &cfg.edges {
        if !adjacency[edge.from].contains(&edge.to) {
            adjacency[edge.from].push(edge.to);
        }
    }
    let back_edges = find_back_edges(&adjacency);
    let ranks = compute_ranks(&adjacency, &back_edges);

    let mut columns: BTreeMap<usize, Vec<BlockId>> = BTreeMap::new();
    for block in &cfg.blocks {
        columns
            .entry(ranks[block.id])
            .or_default()
            .push(block.id);
    }

    let mut nodes: Vec<GraphNode> = Vec::with_capacity(block_count);
    for block in &cfg.blocks {
        let range = block.instructions.clone();
        let start_address = rows.get(range.start).map_or(0, |row| row.instruction.address_u64());
        let last_index = range.end.saturating_sub(1).max(range.start);
        let last_row = rows.get(last_index);
        let end_address = last_row.map_or(start_address, |row| {
            row.instruction.address_u64() + row.instruction.size as u64
        });
        let mut lines: Vec<String> = range
            .clone()
            .filter_map(|index| rows.get(index))
            .map(|row| {
                format!("{:08X}  {}", row.instruction.address_u64(), row.instruction.text())
            })
            .collect();
        let extra = lines.len().saturating_sub(MAX_LINES);
        if extra > 0 {
            lines.truncate(MAX_LINES);
            lines.push(format!("… +{extra} more instructions"));
        }
        let height = HEADER_HEIGHT + lines.len() as f32 * LINE_HEIGHT + PAD * 2.0 + 2.0;
        let function = functions
            .iter()
            .find(|f| start_address >= f.start && start_address <= f.end)
            .map(|f| f.name.clone());
        nodes.push(GraphNode {
            block: block.id,
            x: 0.0,
            y: 0.0,
            width: NODE_WIDTH,
            height,
            start_address,
            end_address,
            rows: range,
            lines,
            function,
        });
    }

    // Position columns top-to-bottom.
    let mut max_bottom = MARGIN;
    let mut max_right = MARGIN;
    for (rank, blocks) in &columns {
        let x = MARGIN + *rank as f32 * (NODE_WIDTH + COL_GAP);
        let mut y = MARGIN;
        for &block in blocks {
            let node = &mut nodes[block];
            node.x = x;
            node.y = y;
            y += node.height + ROW_GAP;
            max_bottom = max_bottom.max(node.bottom());
            max_right = max_right.max(node.right());
        }
    }

    // Route edges.
    let mut edges = Vec::new();
    let mut back_edge_index = 0usize;
    for edge in &cfg.edges {
        let Some(source) = nodes.get(edge.from) else {
            continue;
        };
        let Some(target) = nodes.get(edge.to) else {
            continue;
        };
        let points = if edge.from == edge.to {
            let right = source.right();
            let cy = source.center_y();
            vec![
                (right, cy - 6.0),
                (right + 26.0, cy - 6.0),
                (right + 26.0, cy + 6.0),
                (right, cy + 6.0),
            ]
        } else if target.x > source.x {
            let start = (source.right(), source.center_y());
            let end = (target.x, target.center_y());
            let mid_x = start.0 + COL_GAP * 0.5;
            if (start.1 - end.1).abs() < 0.5 {
                vec![start, end]
            } else {
                vec![start, (mid_x, start.1), (mid_x, end.1), end]
            }
        } else {
            // Back edge: arc below the graph.
            let lane = back_edge_index;
            back_edge_index += 1;
            let dip = max_bottom + 30.0 + lane as f32 * 18.0;
            let start = (source.x + source.width * 0.5, source.bottom());
            let end = (target.x + target.width * 0.5, target.bottom());
            sample_cubic(
                start,
                (start.0, dip),
                (end.0, dip),
                end,
                14,
            )
        };
        edges.push(GraphEdge {
            from: edge.from,
            to: edge.to,
            kind: edge.kind,
            points,
        });
    }

    let height = if back_edge_index > 0 {
        max_bottom + 50.0 + back_edge_index as f32 * 18.0
    } else {
        max_bottom + MARGIN
    };
    let width = max_right + MARGIN;
    Some(CfgGraph {
        nodes,
        edges,
        width,
        height,
    })
}

fn edge_color(kind: EdgeKind) -> u32 {
    match kind {
        EdgeKind::Branch => theme::DIRTY,
        EdgeKind::Fallthrough => theme::MUTED,
    }
}

fn stroke_polyline(window: &mut Window, points: &[(f32, f32)], color: u32, dashed: bool) {
    if points.len() < 2 {
        return;
    }
    let mut builder = PathBuilder::stroke(px(1.5));
    if dashed {
        builder = builder.dash_array(&[px(5.0), px(3.0)]);
    }
    builder.move_to(point(px(points[0].0), px(points[0].1)));
    for &(x, y) in &points[1..] {
        builder.line_to(point(px(x), px(y)));
    }
    if let Ok(path) = builder.build() {
        window.paint_path(path, rgb(color));
    }
}

fn arrow_head(points: &[(f32, f32)]) -> Option<[(f32, f32); 3]> {
    let (end, prev) = (points.last()?, points.get(points.len().checked_sub(2)?)?);
    let dx = end.0 - prev.0;
    let dy = end.1 - prev.1;
    let length = (dx * dx + dy * dy).sqrt();
    if length < 0.01 {
        return None;
    }
    let ux = dx / length;
    let uy = dy / length;
    let size = 7.0;
    let base = (end.0 - ux * size, end.1 - uy * size);
    let left = (base.0 - uy * size * 0.55, base.1 + ux * size * 0.55);
    let right = (base.0 + uy * size * 0.55, base.1 - ux * size * 0.55);
    Some([*end, left, right])
}

impl DisasmPanel {
    /// Render the CFG graph view for the current section.
    pub(super) fn render_graph(&self, cx: &mut Context<Self>) -> AnyElement {
        let Some(graph) = (*self.graph).clone() else {
            return div()
                .p_3()
                .text_size(px(11.0))
                .text_color(rgb(theme::MUTED))
                .child("No instructions decoded to build a graph.")
                .into_any_element();
        };
        let mono = cx.theme().mono_font_family.clone();
        let graph_width = graph.width.max(1.0);
        let graph_height = graph.height.max(1.0);
        let edges = graph.edges.clone();
        let selected_row = self.selected_row;

        let canvas_edges = canvas(
            move |_, _, _| {},
            move |_bounds, _, window, _cx| {
                for edge in &edges {
                    let color = edge_color(edge.kind);
                    let dashed = edge.kind == EdgeKind::Fallthrough;
                    stroke_polyline(window, &edge.points, color, dashed);
                    if let Some(triangle) = arrow_head(&edge.points) {
                        let mut builder = PathBuilder::fill();
                        builder.add_polygon(&triangle.map(|(x, y)| point(px(x), px(y))), true);
                        if let Ok(path) = builder.build() {
                            window.paint_path(path, rgb(color));
                        }
                    }
                }
            },
        )
        .w(px(graph_width))
        .h(px(graph_height));

        let canvas_layer = div()
            .absolute()
            .left_0()
            .top_0()
            .w(px(graph_width))
            .h(px(graph_height))
            .child(canvas_edges);

        let nodes = graph
            .nodes
            .iter()
            .map(|node| {
                let highlighted = node.rows.contains(&selected_row);
                let first_row = node.rows.start;
                let header_label = format!(
                    "block #{} · {:#X}..{:#X}",
                    node.block, node.start_address, node.end_address
                );
                let function = node.function.clone().unwrap_or_default();
                let body = node
                    .lines
                    .iter()
                    .map(|line| {
                        div()
                            .h(px(LINE_HEIGHT))
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_size(px(9.0))
                            .text_color(rgb(theme::HEX_TEXT))
                            .child(line.clone())
                    });
                let border = if highlighted {
                    theme::ACCENT
                } else {
                    theme::BORDER
                };
                let weak = cx.entity().downgrade();
                div()
                    .id(("cfg-node", node.block))
                    .absolute()
                    .left(px(node.x))
                    .top(px(node.y))
                    .w(px(node.width))
                    .h(px(node.height))
                    .rounded_sm()
                    .border_1()
                    .border_color(rgb(border))
                    .bg(rgb(theme::CARD_BG))
                    .overflow_hidden()
                    .cursor_pointer()
                    .child(
                        h_flex()
                            .h(px(HEADER_HEIGHT))
                            .px_1p5()
                            .gap_2()
                            .items_center()
                            .bg(rgb(theme::BAR_BG))
                            .border_b_1()
                            .border_color(rgb(theme::BORDER))
                            .text_size(px(9.0))
                            .font_family(mono.clone())
                            .child(
                                div()
                                    .text_color(rgb(theme::ACCENT))
                                    .child(header_label),
                            )
                            .when(!function.is_empty(), |el| {
                                el.child(
                                    div()
                                        .flex_1()
                                        .text_right()
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .text_color(rgb(theme::SUCCESS))
                                        .child(function),
                                )
                            }),
                    )
                    .child(
                        v_flex()
                            .px_1p5()
                            .py_1()
                            .font_family(mono.clone())
                            .children(body),
                    )
                    .on_click(move |_, _window, cx| {
                        if let Some(panel) = weak.upgrade() {
                            panel.update(cx, |panel, cx| {
                                panel.show_graph = false;
                                panel.selected_row = first_row;
                                panel
                                    .scroll
                                    .scroll_to_item(first_row, ScrollStrategy::Top);
                                cx.notify();
                            });
                        }
                    })
            })
            .collect::<Vec<_>>();

        let graph_canvas = div()
            .id("disasm-cfg-canvas")
            .relative()
            .w(px(graph_width))
            .h(px(graph_height))
            .child(canvas_layer)
            .children(nodes);

        let legend = h_flex()
            .gap_3()
            .items_center()
            .px_2()
            .py_1()
            .text_size(px(9.0))
            .text_color(rgb(theme::MUTED))
            .child("boxes = basic blocks · click a block to jump to its listing")
            .child(div().text_color(rgb(theme::DIRTY)).child("—— branch"))
            .child(div().text_color(rgb(theme::MUTED)).child("-- fallthrough"));

        v_flex()
            .size_full()
            .child(legend)
            .child(
                div()
                    .id("disasm-cfg-scroll")
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_scrollbar()
                    .child(graph_canvas),
            )
            .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::build_graph;
    use crate::annotations::Annotations;
    use crate::disasm::listing;
    use crate::disasm::Arch;

    #[test]
    fn builds_layered_graph_for_branching_code() {
        // nop; je +2; nop; ret
        let bytes = [0x90, 0x74, 0x02, 0x90, 0xC3];
        let listing =
            listing::build(Arch::X86_64, &bytes, 0x1000, 16, &Annotations::default()).unwrap();
        let graph = build_graph(&listing.rows, &std::collections::BTreeMap::new()).expect("graph");
        assert!(!graph.nodes.is_empty());
        assert!(!graph.edges.is_empty());
        assert!(graph.width > 0.0 && graph.height > 0.0);
        // Edges reference valid blocks and have at least two points.
        for edge in &graph.edges {
            assert!(graph.node(edge.from).is_some());
            assert!(graph.node(edge.to).is_some());
            assert!(edge.points.len() >= 2);
        }
    }

    #[test]
    fn empty_rows_produce_no_graph() {
        assert!(build_graph(&[], &std::collections::BTreeMap::new()).is_none());
    }
}
