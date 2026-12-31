use super::*;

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
    #[allow(dead_code)]
    pub from: u64,
    #[allow(dead_code)]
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
