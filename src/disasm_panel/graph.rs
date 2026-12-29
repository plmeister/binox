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

/// One identified function plus the slice of section rows it covers.
#[derive(Clone, Debug)]
pub(crate) struct FunctionMeta {
    pub id: u64,
    pub name: String,
    pub start: u64,
    pub end: u64,
    pub instruction_count: usize,
    pub block_count: usize,
    pub rows: Range<usize>,
    pub origin: inst_analysis::FunctionOrigin,
    pub confidence: u8,
}

/// Call graph and function boundaries for the current section listing.
#[derive(Clone, Debug, Default)]
pub(crate) struct SectionGraph {
    pub functions: Vec<FunctionMeta>,
    by_id: BTreeMap<u64, usize>,
    callers: BTreeMap<u64, Vec<u64>>,
    callees: BTreeMap<u64, Vec<u64>>,
}

impl SectionGraph {
    pub fn build(
        rows: &[ListingRow],
        symbol_names: &BTreeMap<u64, String>,
    ) -> Option<Self> {
        if rows.is_empty() {
            return None;
        }
        let instructions: Vec<_> = rows.iter().map(|row| row.instruction.clone()).collect();
        let graph = CallGraph::build_with_names(&instructions, symbol_names);
        if graph.functions.is_empty() {
            return None;
        }
        let addresses: Vec<u64> = rows
            .iter()
            .map(|row| row.instruction.address_u64())
            .collect();
        let mut functions = Vec::new();
        let mut by_id = BTreeMap::new();
        for function in &graph.functions {
            let start = addresses.partition_point(|&address| address < function.start);
            let end = addresses.partition_point(|&address| address <= function.end);
            if start >= end {
                continue;
            }
            let instructions: Vec<_> = rows[start..end]
                .iter()
                .map(|row| row.instruction.clone())
                .collect();
            let block_count = build_cfg(&instructions).blocks.len();
            by_id.insert(function.id, functions.len());
            functions.push(FunctionMeta {
                id: function.id,
                name: function.name.clone(),
                start: function.start,
                end: function.end,
                instruction_count: function.instruction_count,
                block_count,
                rows: start..end,
                origin: function.origin,
                confidence: function.confidence,
            });
        }
        if functions.is_empty() {
            return None;
        }
        Some(Self {
            functions,
            by_id,
            callers: graph.callers,
            callees: graph.callees,
        })
    }

    pub fn function(&self, id: u64) -> Option<&FunctionMeta> {
        self.by_id
            .get(&id)
            .and_then(|&index| self.functions.get(index))
    }

    pub fn function_at(&self, address: u64) -> Option<u64> {
        self.functions
            .iter()
            .find(|function| address >= function.start && address <= function.end)
            .map(|function| function.id)
    }

    pub fn callers_of(&self, id: u64) -> &[u64] {
        self.callers.get(&id).map_or(&[], Vec::as_slice)
    }

    pub fn callees_of(&self, id: u64) -> &[u64] {
        self.callees.get(&id).map_or(&[], Vec::as_slice)
    }
}

#[derive(Clone, Debug)]
pub(crate) struct GraphBlock {
    /// Globally unique block id in this graph view.
    pub id: usize,
    /// Block id within its function's local CFG.
    pub block: BlockId,
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
    pub start_address: u64,
    pub end_address: u64,
    /// Section row indices covered by the block.
    pub rows: Range<usize>,
    pub lines: Vec<String>,
    /// Trace execution count when a trace is loaded (None without a trace).
    pub execution_count: Option<u64>,
}

impl GraphBlock {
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
pub(crate) struct GraphFunction {
    pub id: u64,
    pub name: String,
    pub start: u64,
    pub end: u64,
    pub depth: usize,
    pub is_focus: bool,
    pub expanded: bool,
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
    pub blocks: Vec<GraphBlock>,
    pub block_count: usize,
    pub instruction_count: usize,
    pub caller_count: usize,
    pub callee_count: usize,
    pub origin: inst_analysis::FunctionOrigin,
    pub confidence: u8,
    /// Executed blocks in this function when a trace is loaded.
    pub trace_executed_blocks: Option<usize>,
    /// Total blocks in this function when a trace is loaded.
    pub trace_total_blocks: Option<usize>,
    /// Dynamic block hits in this function when a trace is loaded.
    pub trace_execution_count: Option<u64>,
}

impl GraphFunction {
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
    /// Global block ids.
    pub from: usize,
    pub to: usize,
    pub kind: EdgeKind,
    /// Polyline points in graph coordinates.
    pub points: Vec<(f32, f32)>,
}

#[derive(Clone, Debug)]
pub(crate) struct GraphCallEdge {
    pub from: u64,
    pub to: u64,
    /// Polyline points in graph coordinates.
    pub points: Vec<(f32, f32)>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct CfgGraph {
    pub functions: Vec<GraphFunction>,
    pub edges: Vec<GraphEdge>,
    pub call_edges: Vec<GraphCallEdge>,
    pub width: f32,
    pub height: f32,
    pub focus: Option<u64>,
    pub truncated: bool,
}

impl CfgGraph {
    pub fn function(&self, id: u64) -> Option<&GraphFunction> {
        self.functions.iter().find(|function| function.id == id)
    }
}

#[derive(Clone, Debug, Default)]
struct LocalLayout {
    blocks: Vec<GraphBlock>,
    edges: Vec<GraphEdge>,
    width: f32,
    height: f32,
}

struct DraftFunction {
    meta: FunctionMeta,
    depth: usize,
    column: i32,
    is_focus: bool,
    expanded: bool,
    local: LocalLayout,
    width: f32,
    height: f32,
    x: f32,
    y: f32,
    caller_count: usize,
    callee_count: usize,
    trace_stats: Option<(usize, usize, u64)>,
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

fn layout_function_blocks(
    meta: &FunctionMeta,
    rows: &[ListingRow],
    model: &SectionGraph,
    coverage: Option<&inst_analysis::TraceCoverage>,
) -> LocalLayout {
    let slice = &rows[meta.rows.clone()];
    if slice.is_empty() {
        return LocalLayout::default();
    }
    let instructions: Vec<_> = slice.iter().map(|row| row.instruction.clone()).collect();
    let cfg = build_cfg(&instructions);
    if cfg.blocks.is_empty() {
        return LocalLayout::default();
    }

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
        columns.entry(ranks[block.id]).or_default().push(block.id);
    }

    let block_label_for = |target: u64| -> Option<String> {
        for local in &cfg.blocks {
            let range = (meta.rows.start + local.instructions.start)
                ..(meta.rows.start + local.instructions.end);
            if range.start >= range.end {
                continue;
            }
            let start = rows.get(range.start).map(|row| row.instruction.address_u64())?;
            let last = rows
                .get(range.end - 1)
                .map(|row| row.instruction.address_u64() + row.instruction.size as u64)?;
            if target >= start && target < last {
                return Some(format!("block #{}", local.id));
            }
        }
        None
    };

    let mut blocks: Vec<GraphBlock> = Vec::with_capacity(block_count);
    for block in &cfg.blocks {
        let local_range = block.instructions.clone();
        let row_range = (meta.rows.start + local_range.start)
            ..(meta.rows.start + local_range.end);
        let start_address = rows
            .get(row_range.start)
            .map_or(meta.start, |row| row.instruction.address_u64());
        let last_index = row_range.end.saturating_sub(1).max(row_range.start);
        let end_address = rows.get(last_index).map_or(start_address, |row| {
            row.instruction.address_u64() + row.instruction.size as u64
        });
        let mut lines: Vec<String> = row_range
            .clone()
            .filter_map(|index| rows.get(index))
            .map(|row| {
                let mut text = format!(
                    "{:08X}  {}",
                    row.instruction.address_u64(),
                    row.instruction.text()
                );
                if let Some(target) = row.target {
                    let is_call = matches!(
                        row.instruction.control_flow,
                        inst_model::ControlFlow::Call { .. }
                    );
                    let function_label = || {
                        model
                            .function_at(target)
                            .and_then(|id| model.function(id))
                            .map(|function| format!("fn {}", function.name))
                    };
                    let target_label = if is_call {
                        function_label()
                            .or_else(|| block_label_for(target))
                            .or_else(|| row.target_label.clone())
                    } else {
                        block_label_for(target)
                            .or_else(function_label)
                            .or_else(|| row.target_label.clone())
                    }
                    .unwrap_or_else(|| format!("{target:#X}"));
                    text.push_str(&format!("  → {target_label}"));
                }
                text
            })
            .collect();
        let extra = lines.len().saturating_sub(MAX_LINES);
        if extra > 0 {
            lines.truncate(MAX_LINES);
            lines.push(format!("… +{extra} more instructions"));
        }
        let height = BLOCK_HEADER_HEIGHT + lines.len() as f32 * LINE_HEIGHT + BLOCK_PAD * 2.0;
        let execution_count = coverage.map(|coverage| {
            coverage
                .block_count_for_range(start_address, end_address)
                .unwrap_or(0)
        });
        blocks.push(GraphBlock {
            id: block.id,
            block: block.id,
            x: 0.0,
            y: 0.0,
            width: NODE_WIDTH,
            height,
            start_address,
            end_address,
            rows: row_range,
            lines,
            execution_count,
        });
    }

    let mut max_bottom = FUNCTION_HEADER_HEIGHT + FUNCTION_BODY_PAD;
    let mut max_right = FUNCTION_BODY_PAD;
    for (rank, blocks_in_column) in &columns {
        let x = FUNCTION_BODY_PAD + *rank as f32 * (NODE_WIDTH + COL_GAP);
        let mut y = FUNCTION_HEADER_HEIGHT + FUNCTION_BODY_PAD;
        for &block in blocks_in_column {
            let node = &mut blocks[block];
            node.x = x;
            node.y = y;
            y += node.height + ROW_GAP;
            max_bottom = max_bottom.max(node.bottom());
            max_right = max_right.max(node.right());
        }
    }

    let mut edges = Vec::new();
    let mut back_edge_index = 0usize;
    for edge in &cfg.edges {
        let Some(source) = blocks.get(edge.from) else {
            continue;
        };
        let Some(target) = blocks.get(edge.to) else {
            continue;
        };
        let points = if edge.from == edge.to {
            let right = source.right();
            let cy = source.center_y();
            vec![
                (right, cy - 6.0),
                (right + 24.0, cy - 6.0),
                (right + 24.0, cy + 6.0),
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
            let lane = back_edge_index;
            back_edge_index += 1;
            let dip = max_bottom + 26.0 + lane as f32 * 16.0;
            let start = (source.x + source.width * 0.5, source.bottom());
            let end = (target.x + target.width * 0.5, target.bottom());
            sample_cubic(start, (start.0, dip), (end.0, dip), end, 14)
        };
        edges.push(GraphEdge {
            from: edge.from,
            to: edge.to,
            kind: edge.kind,
            points,
        });
    }

    let mut extent_x = max_right;
    let mut extent_y = max_bottom;
    for edge in &edges {
        for &(x, y) in &edge.points {
            extent_x = extent_x.max(x);
            extent_y = extent_y.max(y);
        }
    }
    LocalLayout {
        blocks,
        edges,
        width: extent_x + FUNCTION_BODY_PAD,
        height: extent_y + FUNCTION_BODY_PAD,
    }
}

fn call_neighbors(model: &SectionGraph, start: u64, depth: usize, callers: bool) -> BTreeMap<u64, usize> {
    let mut distances = BTreeMap::new();
    let mut queue = VecDeque::new();
    distances.insert(start, 0usize);
    queue.push_back(start);
    while let Some(id) = queue.pop_front() {
        let distance = distances[&id];
        if distance >= depth {
            continue;
        }
        let neighbors = if callers {
            model.callers_of(id)
        } else {
            model.callees_of(id)
        };
        for &next in neighbors {
            if model.function(next).is_none() || distances.contains_key(&next) {
                continue;
            }
            distances.insert(next, distance + 1);
            queue.push_back(next);
        }
    }
    distances
}

/// Build a focused, depth-limited graph from the section's call graph.
pub(crate) fn build_view(
    model: &SectionGraph,
    rows: &[ListingRow],
    focus: Option<u64>,
    depth: usize,
    expanded: &BTreeSet<u64>,
    include_callers: bool,
    coverage: Option<&inst_analysis::TraceCoverage>,
) -> Option<CfgGraph> {
    if rows.is_empty() || model.functions.is_empty() {
        return None;
    }
    let focus_id = focus
        .filter(|id| model.function(*id).is_some())
        .unwrap_or(model.functions[0].id);

    // Follow outgoing calls separately from incoming calls so callers sit to
    // the left of the focus and callees to the right.
    let forward = call_neighbors(model, focus_id, depth, false);
    let backward = if include_callers {
        call_neighbors(model, focus_id, depth, true)
    } else {
        BTreeMap::new()
    };
    let mut selected: BTreeMap<u64, (i32, usize)> = BTreeMap::new();
    for (&id, &distance) in &forward {
        selected.insert(id, (distance as i32, distance));
    }
    if include_callers {
        for (&id, &distance) in &backward {
            selected.entry(id).or_insert((-(distance as i32), distance));
        }
    }

    let mut ranked: Vec<(u64, i32, usize, u64)> = selected
        .iter()
        .filter_map(|(&id, &(column, distance))| {
            model
                .function(id)
                .map(|meta| (id, column, distance, meta.start))
        })
        .collect();
    ranked.sort_by_key(|&(_, column, distance, start)| (distance, column, start));
    let truncated = ranked.len() > MAX_VIEW_FUNCTIONS;
    ranked.truncate(MAX_VIEW_FUNCTIONS);

    let mut columns: BTreeMap<i32, Vec<u64>> = BTreeMap::new();
    let mut depths: BTreeMap<u64, usize> = BTreeMap::new();
    for (id, column, distance, _) in ranked {
        columns.entry(column).or_default().push(id);
        depths.insert(id, distance);
    }
    for ids in columns.values_mut() {
        ids.sort_by_key(|id| {
            model
                .function(*id)
                .map(|meta| (depths.get(id).copied().unwrap_or(0), meta.start))
                .unwrap_or((usize::MAX, u64::MAX))
        });
    }

    let mut drafts: BTreeMap<u64, DraftFunction> = BTreeMap::new();
    for (column, ids) in &columns {
        for &id in ids {
            let Some(meta) = model.function(id).cloned() else {
                continue;
            };
            let is_focus = id == focus_id;
            let is_expanded = expanded.contains(&id);
            let local = if is_expanded {
                layout_function_blocks(&meta, rows, model, coverage)
            } else {
                LocalLayout::default()
            };
            let (width, height) = if is_expanded && !local.blocks.is_empty() {
                (
                    local.width.max(FUNCTION_COLLAPSED_WIDTH),
                    local
                        .height
                        .max(FUNCTION_HEADER_HEIGHT + FUNCTION_COLLAPSED_BODY),
                )
            } else {
                (
                    FUNCTION_COLLAPSED_WIDTH,
                    FUNCTION_HEADER_HEIGHT + FUNCTION_COLLAPSED_BODY,
                )
            };
            let trace_stats = coverage.map(|coverage| {
                let (executed, total, hits) = coverage.block_summary(meta.start, meta.end);
                (executed, if total > 0 { total } else { meta.block_count }, hits)
            });
            drafts.insert(
                id,
                DraftFunction {
                    meta,
                    depth: depths.get(&id).copied().unwrap_or(0),
                    column: *column,
                    is_focus,
                    expanded: is_expanded && !local.blocks.is_empty(),
                    local,
                    width,
                    height,
                    x: 0.0,
                    y: 0.0,
                    caller_count: model.callers_of(id).len(),
                    callee_count: model.callees_of(id).len(),
                    trace_stats,
                },
            );
        }
    }

    // Place columns left-to-right (callers, focus, callees).
    let mut x = MARGIN;
    let mut max_bottom = MARGIN;
    for ids in columns.values() {
        let column_width = ids
            .iter()
            .filter_map(|id| drafts.get(id).map(|draft| draft.width))
            .fold(FUNCTION_COLLAPSED_WIDTH, f32::max);
        let mut y = MARGIN;
        for id in ids {
            let Some(draft) = drafts.get_mut(id) else {
                continue;
            };
            draft.x = x;
            draft.y = y;
            y += draft.height + FUNCTION_ROW_GAP;
            max_bottom = max_bottom.max(draft.y + draft.height);
        }
        x += column_width + FUNCTION_COL_GAP;
    }

    let mut functions = Vec::with_capacity(drafts.len());
    let mut edges = Vec::new();
    let mut block_base = 0usize;
    let mut drafts_in_order: Vec<DraftFunction> = drafts.into_values().collect();
    drafts_in_order.sort_by(|a, b| {
        a.column
            .cmp(&b.column)
            .then_with(|| a.y.total_cmp(&b.y))
            .then_with(|| a.meta.start.cmp(&b.meta.start))
    });
    for mut draft in drafts_in_order {
        let mut blocks = Vec::new();
        if draft.expanded {
            let base = block_base;
            for mut block in std::mem::take(&mut draft.local.blocks) {
                block.id = base + block.id;
                block.x += draft.x;
                block.y += draft.y;
                blocks.push(block);
            }
            for edge in std::mem::take(&mut draft.local.edges) {
                edges.push(GraphEdge {
                    from: base + edge.from,
                    to: base + edge.to,
                    kind: edge.kind,
                    points: edge
                        .points
                        .into_iter()
                        .map(|(px, py)| (px + draft.x, py + draft.y))
                        .collect(),
                });
            }
            block_base += blocks.len();
        }
        functions.push(GraphFunction {
            id: draft.meta.id,
            name: draft.meta.name,
            start: draft.meta.start,
            end: draft.meta.end,
            depth: draft.depth,
            is_focus: draft.is_focus,
            expanded: draft.expanded,
            x: draft.x,
            y: draft.y,
            width: draft.width,
            height: draft.height,
            block_count: draft.meta.block_count,
            blocks,
            instruction_count: draft.meta.instruction_count,
            caller_count: draft.caller_count,
            callee_count: draft.callee_count,
            origin: draft.meta.origin,
            confidence: draft.meta.confidence,
            trace_executed_blocks: draft.trace_stats.map(|stats| stats.0),
            trace_total_blocks: draft.trace_stats.map(|stats| stats.1),
            trace_execution_count: draft.trace_stats.map(|stats| stats.2),
        });
    }

    let mut call_edges = Vec::new();
    let mut back_lane = 0usize;
    for source in &functions {
        for &callee in model.callees_of(source.id) {
            let Some(target) = functions.iter().find(|function| function.id == callee) else {
                continue;
            };
            let points = if source.id == target.id {
                let right = source.right();
                let cy = source.center_y();
                vec![
                    (right, cy - 6.0),
                    (right + 22.0, cy - 6.0),
                    (right + 22.0, cy + 6.0),
                    (right, cy + 6.0),
                ]
            } else if target.x > source.x {
                let start = (source.right(), source.center_y());
                let end = (target.x, target.center_y());
                let mid_x = start.0 + (end.0 - start.0) * 0.5;
                if (start.1 - end.1).abs() < 0.5 {
                    vec![start, end]
                } else {
                    vec![start, (mid_x, start.1), (mid_x, end.1), end]
                }
            } else {
                let lane = back_lane;
                back_lane += 1;
                let dip = max_bottom + 28.0 + lane as f32 * 16.0;
                let start = (source.x + source.width * 0.5, source.bottom());
                let end = (target.x + target.width * 0.5, target.bottom());
                sample_cubic(start, (start.0, dip), (end.0, dip), end, 14)
            };
            call_edges.push(GraphCallEdge {
                from: source.id,
                to: target.id,
                points,
            });
        }
    }

    let mut max_right = functions
        .iter()
        .map(GraphFunction::right)
        .fold(MARGIN, f32::max);
    let mut max_y = functions
        .iter()
        .map(GraphFunction::bottom)
        .fold(MARGIN, f32::max);
    for edge in &call_edges {
        for &(ex, ey) in &edge.points {
            max_right = max_right.max(ex);
            max_y = max_y.max(ey);
        }
    }

    Some(CfgGraph {
        functions,
        edges,
        call_edges,
        width: max_right + MARGIN,
        height: max_y + MARGIN,
        focus: Some(focus_id),
        truncated,
    })
}

fn edge_color(kind: EdgeKind) -> u32 {
    match kind {
        EdgeKind::Branch => theme::DIRTY,
        EdgeKind::Fallthrough => theme::MUTED,
    }
}

fn stroke_polyline(
    window: &mut Window,
    origin: Point<Pixels>,
    points: &[(f32, f32)],
    color: u32,
    dashed: bool,
    width: f32,
) {
    if points.len() < 2 {
        return;
    }
    let at = |x: f32, y: f32| point(origin.x + px(x), origin.y + px(y));
    let mut builder = PathBuilder::stroke(px(width));
    if dashed {
        builder = builder.dash_array(&[px(5.0), px(3.0)]);
    }
    builder.move_to(at(points[0].0, points[0].1));
    for &(x, y) in &points[1..] {
        builder.line_to(at(x, y));
    }
    if let Ok(path) = builder.build() {
        window.paint_path(path, rgb(color));
    }
}

fn arrow_head(points: &[(f32, f32)]) -> Option<[(f32, f32); 3]> {
    let (end, prev) = (
        points.last()?,
        points.get(points.len().checked_sub(2)?)?,
    );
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

fn paint_arrow(
    window: &mut Window,
    origin: Point<Pixels>,
    points: &[(f32, f32)],
    color: u32,
) {
    let Some(triangle) = arrow_head(points) else {
        return;
    };
    let mut builder = PathBuilder::fill();
    builder.add_polygon(
        &triangle.map(|(x, y)| point(origin.x + px(x), origin.y + px(y))),
        true,
    );
    if let Ok(path) = builder.build() {
        window.paint_path(path, rgb(color));
    }
}

impl DisasmPanel {
    pub(super) fn rebuild_graph(&mut self) {
        self.hovered_block = None;
        let view = match self.graph_model.as_ref().as_ref() {
            Some(model) => build_view(
                model,
                &self.rows,
                self.graph_focus,
                self.graph_depth,
                &self.graph_expanded,
                self.graph_include_callers,
                self.trace_coverage.as_ref().as_ref(),
            ),
            None => None,
        };
        self.graph = Rc::new(view);
    }

    pub(super) fn set_graph_depth(&mut self, depth: usize, cx: &mut Context<Self>) {
        if self.graph_depth == depth {
            return;
        }
        self.graph_depth = depth;
        self.rebuild_graph();
        cx.notify();
    }

    pub(super) fn toggle_graph_callers(&mut self, cx: &mut Context<Self>) {
        self.graph_include_callers = !self.graph_include_callers;
        self.rebuild_graph();
        cx.notify();
    }

    pub(super) fn toggle_graph_function(&mut self, function_id: u64, cx: &mut Context<Self>) {
        if !self.graph_expanded.remove(&function_id) {
            self.graph_expanded.insert(function_id);
        }
        self.rebuild_graph();
        cx.notify();
    }

    pub(super) fn focus_graph_function(&mut self, function_id: u64, cx: &mut Context<Self>) {
        if self.graph_focus != Some(function_id) {
            self.graph_focus = Some(function_id);
            self.graph_expanded.clear();
            self.graph_expanded.insert(function_id);
        }
        self.rebuild_graph();
        cx.notify();
    }

    pub(super) fn focus_graph_address(&mut self, address: u64, cx: &mut Context<Self>) -> bool {
        let Some(function_id) = self
            .graph_model
            .as_ref()
            .as_ref()
            .and_then(|model| model.function_at(address))
        else {
            return false;
        };
        self.focus_graph_function(function_id, cx);
        true
    }

    pub(super) fn enter_graph(&mut self, cx: &mut Context<Self>) {
        self.show_graph = true;
        if self.graph_focus.is_none() {
            if let Some(function_id) = self
                .rows
                .get(self.selected_row)
                .and_then(|row| {
                    self.graph_model
                        .as_ref()
                        .as_ref()
                        .and_then(|model| model.function_at(row.instruction.address_u64()))
                })
            {
                self.graph_focus = Some(function_id);
                self.graph_expanded.clear();
                self.graph_expanded.insert(function_id);
            }
        }
        self.rebuild_graph();
        cx.notify();
    }

    /// Render the focused function/call graph view.
    pub(super) fn render_graph(&self, cx: &mut Context<Self>) -> AnyElement {
        let Some(graph) = (*self.graph).clone() else {
            return div()
                .p_3()
                .text_size(px(11.0))
                .text_color(rgb(theme::MUTED))
                .child("No functions decoded to build a graph.")
                .into_any_element();
        };
        let mono = cx.theme().mono_font_family.clone();
        let graph_width = graph.width.max(1.0);
        let graph_height = graph.height.max(1.0);
        let edges = graph.edges.clone();
        let call_edges = graph.call_edges.clone();
        let selected_row = self.selected_row;
        let hovered_block = self.hovered_block;
        let doc_id = self.doc_id;
        let section_action = self
            .sections
            .get(self.selected_section)
            .map(|section| (section.offset, section.name.clone()));
        let reveal_root = self.root.clone();

        let focus_label = graph
            .focus
            .and_then(|id| graph.function(id))
            .map(|function| {
                format!(
                    "{} [{} {}%]",
                    function.name,
                    function.origin.as_str(),
                    function.confidence
                )
            })
            .unwrap_or_else(|| "(no function)".into());

        let info = h_flex()
            .flex_wrap()
            .gap_2()
            .items_center()
            .px_2()
            .py_1()
            .border_b_1()
            .border_color(rgb(theme::BORDER))
            .text_size(px(9.0))
            .text_color(rgb(theme::MUTED))
            .child(
                div()
                    .font_semibold()
                    .text_color(rgb(theme::FAINT))
                    .child("FOCUS"),
            )
            .child(
                div()
                    .font_family(mono.clone())
                    .text_color(rgb(theme::ACCENT))
                    .child(focus_label.clone()),
            )
            .child(format!("· {} function(s)", graph.functions.len()))
            .child(format!("· depth {}", self.graph_depth))
            .when(self.graph_include_callers, |el| el.child("· callers"))
            .when(graph.truncated, |el| {
                el.child(
                    div()
                        .text_color(rgb(theme::DIRTY))
                        .child("· truncated to first 96 functions"),
                )
            })
            .when(self.trace.is_some(), |el| {
                el.child(
                    div()
                        .text_color(rgb(theme::SUCCESS))
                        .child("· trace overlay active"),
                )
            });

        // Call edges sit behind function cards so they only show in the gaps
        // and around the outside of the layout.
        let call_canvas = canvas(
            move |_, _, _| {},
            move |bounds, _, window, _cx| {
                let origin = bounds.origin;
                for edge in &call_edges {
                    stroke_polyline(window, origin, &edge.points, theme::ACCENT, false, 1.5);
                    paint_arrow(window, origin, &edge.points, theme::ACCENT);
                }
            },
        )
        .w(px(graph_width))
        .h(px(graph_height));
        let call_canvas_layer = div()
            .absolute()
            .left_0()
            .top_0()
            .w(px(graph_width))
            .h(px(graph_height))
            .child(call_canvas);

        let block_canvas = canvas(
            move |_, _, _| {},
            move |bounds, _, window, _cx| {
                let origin = bounds.origin;
                for edge in &edges {
                    if hovered_block == Some(edge.to) {
                        continue;
                    }
                    let color = edge_color(edge.kind);
                    let dashed = edge.kind == EdgeKind::Fallthrough;
                    stroke_polyline(window, origin, &edge.points, color, dashed, 1.5);
                    paint_arrow(window, origin, &edge.points, color);
                }
                // Draw the hovered block's incoming edges last so they stay
                // on top of every other edge.
                for edge in &edges {
                    if hovered_block != Some(edge.to) {
                        continue;
                    }
                    stroke_polyline(
                        window,
                        origin,
                        &edge.points,
                        theme::ACCENT,
                        edge.kind == EdgeKind::Fallthrough,
                        2.75,
                    );
                    paint_arrow(window, origin, &edge.points, theme::ACCENT);
                }
            },
        )
        .w(px(graph_width))
        .h(px(graph_height));
        let block_canvas_layer = div()
            .absolute()
            .left_0()
            .top_0()
            .w(px(graph_width))
            .h(px(graph_height))
            .child(block_canvas);

        let mut backgrounds: Vec<AnyElement> = Vec::new();
        let mut overlays: Vec<AnyElement> = Vec::new();
        for function in &graph.functions {
            let border = if function.is_focus {
                theme::ACCENT
            } else {
                match function.trace_execution_count {
                    Some(0) => theme::FAINT,
                    Some(_) => theme::SUCCESS,
                    None => theme::BORDER,
                }
            };
            backgrounds.push(
                div()
                    .absolute()
                    .left(px(function.x))
                    .top(px(function.y))
                    .w(px(function.width))
                    .h(px(function.height))
                    .rounded_sm()
                    .border_1()
                    .border_color(rgb(border))
                    .bg(rgb(theme::CARD_BG))
                    .into_any_element(),
            );

            let weak = cx.entity().downgrade();
            let focus_weak = cx.entity().downgrade();
            let function_id = function.id;
            let expanded = function.expanded;
            let is_focus = function.is_focus;
            let header = h_flex()
                .id(("cfg-fn-header", function.id))
                .absolute()
                .left(px(function.x))
                .top(px(function.y))
                .w(px(function.width))
                .h(px(FUNCTION_HEADER_HEIGHT))
                .px_1p5()
                .gap_1p5()
                .items_center()
                .rounded_t_sm()
                .bg(rgb(theme::BAR_BG))
                .border_b_1()
                .border_color(rgb(theme::BORDER))
                .font_family(mono.clone())
                .text_size(px(9.0))
                .cursor_pointer()
                .child(
                    div()
                        .text_color(rgb(theme::MUTED))
                        .child(if expanded { "▾" } else { "▸" }),
                )
                .child(
                    div()
                        .text_color(rgb(if is_focus {
                            theme::ACCENT
                        } else {
                            theme::SUCCESS
                        }))
                        .font_semibold()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .child(function.name.clone()),
                )
                .when(is_focus, |el| {
                    el.child(
                        div()
                            .px(px(4.0))
                            .rounded_sm()
                            .bg(rgb(theme::ACCENT_SOFT))
                            .text_color(rgb(theme::ACCENT))
                            .text_size(px(8.0))
                            .child("FOCUS"),
                    )
                })
                .when(!is_focus, |el| {
                    el.child(
                        div()
                            .id(("cfg-fn-focus", function.id))
                            .px(px(4.0))
                            .rounded_sm()
                            .border_1()
                            .border_color(rgb(theme::BORDER))
                            .text_color(rgb(theme::MUTED))
                            .text_size(px(8.0))
                            .cursor_pointer()
                            .child("focus")
                            .on_click(move |_, _, cx| {
                                cx.stop_propagation();
                                if let Some(panel) = focus_weak.upgrade() {
                                    panel.update(cx, |panel, cx| {
                                        panel.focus_graph_function(function_id, cx);
                                    });
                                }
                            }),
                    )
                })
                .child(
                    div()
                        .text_size(px(8.5))
                        .text_color(rgb(theme::FAINT))
                        .child(format!("{:#X}..{:#X}", function.start, function.end)),
                )
                .when(function.origin != inst_analysis::FunctionOrigin::Symbol, |el| {
                    el.child(
                        div()
                            .text_size(px(8.0))
                            .text_color(rgb(if function.origin
                                == inst_analysis::FunctionOrigin::Heuristic
                            {
                                theme::DIRTY
                            } else {
                                theme::MUTED
                            }))
                            .child(format!(
                                "{} {}%",
                                function.origin.as_str(),
                                function.confidence
                            )),
                    )
                })
                .when_some(
                    function
                        .trace_executed_blocks
                        .zip(function.trace_total_blocks),
                    |el, (executed, total)| {
                        let hits = function.trace_execution_count.unwrap_or(0);
                        el.child(
                            div()
                                .text_size(px(8.5))
                                .text_color(rgb(if hits > 0 {
                                    theme::SUCCESS
                                } else {
                                    theme::MUTED
                                }))
                                .child(format!(
                                    "{} {executed}/{total} blocks · {hits} hits",
                                    if hits > 0 { "trace" } else { "not executed" }
                                )),
                        )
                    },
                )
                .child(div().flex_1())
                .child(
                    div()
                        .text_size(px(8.5))
                        .text_color(rgb(theme::MUTED))
                        .child(if expanded {
                            "Hide listing"
                        } else {
                            "Show listing"
                        }),
                )
                .on_click(move |_, _, cx| {
                    if let Some(panel) = weak.upgrade() {
                        panel.update(cx, |panel, cx| {
                            panel.toggle_graph_function(function_id, cx);
                        });
                    }
                });
            overlays.push(header.into_any_element());

            if expanded {
                for block in &function.blocks {
                    let hover_weak = cx.entity().downgrade();
                    let block_id = block.id;
                    let highlighted = block.rows.contains(&selected_row);
                    let target_address = block.start_address;
                    let reveal_root = reveal_root.clone();
                    let section_action = section_action.clone();
                    let trace_count = block.execution_count;
                    let executed = trace_count.map(|count| count > 0);
                    let block_border = if highlighted {
                        theme::ACCENT
                    } else {
                        match executed {
                            Some(true) => theme::SUCCESS,
                            Some(false) => theme::FAINT,
                            None => theme::BORDER,
                        }
                    };
                    let block_bg = match executed {
                        Some(true) => theme::TRACE_EXECUTED_BG,
                        Some(false) => theme::TRACE_UNEXECUTED_BG,
                        None => theme::CARD_BG,
                    };
                    let line_color = if executed == Some(false) {
                        theme::MUTED
                    } else {
                        theme::HEX_TEXT
                    };
                    let body = block.lines.iter().map(|line| {
                        div()
                            .h(px(LINE_HEIGHT))
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_size(px(9.0))
                            .text_color(rgb(line_color))
                            .child(line.clone())
                    });
                    let block_element = v_flex()
                        .id(("cfg-block", block.id))
                        .absolute()
                        .left(px(block.x))
                        .top(px(block.y))
                        .w(px(block.width))
                        .h(px(block.height))
                        .rounded_sm()
                        .border_1()
                        .border_color(rgb(block_border))
                        .bg(rgb(block_bg))
                        .overflow_hidden()
                        .cursor_pointer()
                        .child(
                            h_flex()
                                .h(px(BLOCK_HEADER_HEIGHT))
                                .px_1p5()
                                .gap_2()
                                .items_center()
                                .bg(rgb(theme::BAR_BG))
                                .border_b_1()
                                .border_color(rgb(theme::BORDER))
                                .text_size(px(8.5))
                                .font_family(mono.clone())
                                .child(
                                    div()
                                        .text_color(rgb(theme::ACCENT))
                                        .child(format!(
                                            "block #{} · {:#X}..{:#X}",
                                            block.block, block.start_address, block.end_address
                                        )),
                                )
                                .when_some(trace_count, |el, count| {
                                    el.child(
                                        div()
                                            .flex_1()
                                            .text_color(rgb(if count > 0 {
                                                theme::SUCCESS
                                            } else {
                                                theme::MUTED
                                            }))
                                            .child(if count > 0 {
                                                format!("executed {count}x")
                                            } else {
                                                "not executed".to_string()
                                            }),
                                    )
                                }),
                        )
                        .child(
                            v_flex()
                                .px(px(BLOCK_PAD))
                                .py(px(BLOCK_PAD))
                                .font_family(mono.clone())
                                .children(body),
                        )
                        .on_hover(move |hovered, _window, cx| {
                            if let Some(panel) = hover_weak.upgrade() {
                                panel.update(cx, |panel, cx| {
                                    let changed = if *hovered {
                                        panel.hovered_block != Some(block_id)
                                    } else {
                                        panel.hovered_block == Some(block_id)
                                    };
                                    if changed {
                                        panel.hovered_block =
                                            hovered.then_some(block_id);
                                        cx.notify();
                                    }
                                });
                            }
                        })
                        .on_click(move |_, window, cx| {
                            let Some((section_offset, section_name)) = section_action.clone()
                            else {
                                return;
                            };
                            if let Some(root) = reveal_root.upgrade() {
                                root.update(cx, |root, cx| {
                                    root.reveal_disasm(
                                        doc_id,
                                        section_offset,
                                        section_name,
                                        target_address,
                                        window,
                                        cx,
                                    );
                                });
                            }
                        });
                    overlays.push(block_element.into_any_element());
                }
            } else {
                let detail = v_flex()
                    .absolute()
                    .left(px(function.x + 8.0))
                    .top(px(function.y + FUNCTION_HEADER_HEIGHT + 5.0))
                    .w(px(function.width - 16.0))
                    .gap_0p5()
                    .child(
                        div()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_size(px(9.5))
                            .text_color(rgb(theme::TEXT))
                            .child(format!(
                                "{} blocks · {} instructions",
                                function.block_count, function.instruction_count
                            )),
                    )
                    .child(
                        div()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_size(px(8.5))
                            .text_color(rgb(theme::MUTED))
                            .child(format!(
                                "depth {} · callers {} · callees {}",
                                function.depth, function.caller_count, function.callee_count
                            )),
                    )
                    .when_some(
                        function
                            .trace_executed_blocks
                            .zip(function.trace_total_blocks),
                        |el, (executed, total)| {
                            let hits = function.trace_execution_count.unwrap_or(0);
                            el.child(
                                div()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_size(px(8.5))
                                    .text_color(rgb(if hits > 0 {
                                        theme::SUCCESS
                                    } else {
                                        theme::MUTED
                                    }))
                                    .child(format!(
                                        "trace: {executed}/{total} blocks · {hits} hits"
                                    )),
                            )
                        },
                    );
                overlays.push(detail.into_any_element());
            }
        }

        let graph_canvas = div()
            .id("disasm-cfg-canvas")
            .relative()
            .w(px(graph_width))
            .h(px(graph_height))
            .child(call_canvas_layer)
            .children(backgrounds)
            .child(block_canvas_layer)
            .children(overlays);

        let legend = h_flex()
            .flex_wrap()
            .gap_3()
            .items_center()
            .px_2()
            .py_1()
            .text_size(px(9.0))
            .text_color(rgb(theme::MUTED))
            .child("Disassembly menu: graph depth, callers and listing collapse · click a header to show/hide its listing · click a block to jump to its listing · hover a block to highlight its incoming edges")
            .child(div().text_color(rgb(theme::DIRTY)).child("—— branch"))
            .child(div().text_color(rgb(theme::MUTED)).child("-- fallthrough"))
            .child(div().text_color(rgb(theme::ACCENT)).child("—— call"))
            .when(self.trace.is_some(), |el| {
                el.child(
                    div()
                        .text_color(rgb(theme::SUCCESS))
                        .child("green block = executed"),
                )
                .child(
                    div()
                        .text_color(rgb(theme::FAINT))
                        .child("dim block = unexecuted"),
                )
            });

        v_flex()
            .size_full()
            .child(info)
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
