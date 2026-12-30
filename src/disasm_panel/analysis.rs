use super::*;

/// Map each branch target address to the listing rows that reference it.
pub(super) fn index_refs(rows: &[ListingRow]) -> BTreeMap<u64, Vec<usize>> {
    let mut refs: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for (ix, row) in rows.iter().enumerate() {
        if let Some(target) = row.target {
            refs.entry(target).or_default().push(ix);
        }
    }
    refs
}

pub(super) fn symbol_names(symbols: &[Symbol]) -> BTreeMap<u64, String> {
    let mut names = BTreeMap::new();
    for symbol in symbols {
        names
            .entry(symbol.address)
            .or_insert_with(|| symbol.display_name().into_owned());
    }
    names
}

/// Derive per-row analysis overlays and an instruction-density heatmap once
/// per section, so all views reuse the same indexed results.
pub(super) fn analyze_rows(
    rows: &[ListingRow],
    base: u64,
    len: u64,
    symbol_names: &BTreeMap<u64, String>,
    source_map: &SourceMap,
) -> (Vec<RowOverlay>, Vec<DensityBin>) {
    let instructions: Vec<_> = rows.iter().map(|row| row.instruction.clone()).collect();
    let summary = ProgramSummary::build_with_names(&instructions, symbol_names);
    let overlays = rows
        .iter()
        .enumerate()
        .map(|(ix, row)| {
            let instruction = &row.instruction;
            let address = match instruction.address {
                inst_model::Address::Virtual(v) | inst_model::Address::FileOffset(v) => v,
                inst_model::Address::MethodOffset(v) => v as u64,
            };
            let mut stack_depth = None;
            let mut depth = 0i32;
            let mut known = true;
            for effect in summary.stack_effects.iter().take(ix + 1) {
                match effect.delta {
                    Some(delta) => depth = depth.saturating_add(delta),
                    None => known = false,
                }
            }
            if known {
                stack_depth = Some(depth);
            }
            let function = summary
                .call_graph
                .functions
                .iter()
                .find(|f| address >= f.start && address <= f.end)
                .map(|f| f.name.clone())
                .filter(|name| !name.starts_with("sub_"))
                .or_else(|| {
                    source_map
                        .function_name(address)
                        .map(str::to_string)
                })
                .or_else(|| {
                    summary
                        .call_graph
                        .functions
                        .iter()
                        .find(|f| address >= f.start && address <= f.end)
                        .map(|f| f.name.clone())
                });
            let source = source_map.line_for(address);
            RowOverlay {
                categories: inst_analysis::classify_instruction(instruction).categories,
                function,
                stack_depth,
                source,
            }
        })
        .collect();
    let bins = density_heatmap(&instructions, base, base.saturating_add(len), 64);
    (overlays, bins)
}
