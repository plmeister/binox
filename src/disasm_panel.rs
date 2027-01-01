//! Center-dock Disassembly tab.
//!
//! Opens on a parsed binary, lists its sections (executable ones first), decodes
//! a chosen section in full through the common-model decoders, and lets the
//! user label addresses and write notes about how code is used. Labels are keyed by virtual address so
//! every branch that reaches the address shows the same label; annotations are
//! saved beside the original file as `<file>.binox.json`. A CFG graph view
//! renders basic blocks as boxes linked by branch/fallthrough edges.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::rc::Rc;

use gpui_kit::component::dock::{BasePanel, Panel, PanelEvent, PanelId};
use gpui_kit::component::{
    ActiveTheme as _, Sizable as _, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::{Input, InputEvent, InputState},
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::annotations::{Annotations, Location};
use crate::app_model::{AppModel, PanelSlot};
use crate::binary::dwarf::SourceLocation;
use crate::binary::{BinaryFormat, Section, Symbol, raw_section};
use crate::dependencies::{
    DependencyHighlights, DependencySnapshot, highlights_for, snapshot_with_flow,
};
use crate::disasm::listing::{self, ListingRow};
use crate::disasm::{Arch, DisasmOptions, InstructionExt};
use crate::document::Document;
use crate::interpretations::InterpretationSet;
use crate::patch;
use crate::selection::{
    AddressSpace, DocumentLocation, SelectionRange, SelectionState, next_selection_source,
};
use crate::source_map::SourceMap;
use crate::strings;
use crate::theme;
use crate::util::{hex_offset, human_size};
use crate::workspace_view::Workspace;
use crate::xrefs::StringIndex;
use inst_analysis::{Category, DensityBin, ProgramSummary, density_heatmap};

const MAX_SECTION_BYTES: u64 = 8 * 1024 * 1024;
const MAX_INSTRUCTIONS: usize = 50_000;
/// Prefix of the document scanned to resolve string references in operands.
const MAX_STRING_SCAN_BYTES: u64 = 32 * 1024 * 1024;
const ROW_HEIGHT: f32 = 18.0;

/// A branch to the selected address found outside the current section.
#[derive(Clone, Debug)]
struct ExternalRef {
    section: usize,
    address: u64,
    text: String,
}

/// Per-row analysis facts computed once per section rebuild.
#[derive(Clone, Debug, Default)]
struct RowOverlay {
    categories: Vec<Category>,
    function: Option<String>,
    stack_depth: Option<i32>,
    source: Option<SourceLocation>,
}

pub struct DisasmPanel {
    focus_handle: FocusHandle,
    doc_id: u64,
    doc_name: SharedString,
    doc_path: Option<PathBuf>,
    doc: Entity<Document>,
    /// Document generation the cached sections/rows were produced from.
    doc_generation: u64,
    /// Metadata revision the cached sections/rows were produced from.
    doc_metadata_revision: u64,
    app: Entity<AppModel>,
    root: WeakEntity<Workspace>,
    arch: Arch,
    /// Rendering options (for example ARM push/pop vs stm/ldm forms).
    options: DisasmOptions,
    format: Option<BinaryFormat>,
    image_base: u64,
    sections: Vec<Section>,
    /// Named functions/objects imported from the binary's symbol table.
    symbols: Vec<Symbol>,
    /// DWARF/PDB source-line lookup for the open binary.
    source_map: SourceMap,
    selected_section: usize,
    address: u64,
    bytes: Rc<Vec<u8>>,
    section_size: u64,
    rows: Rc<Vec<ListingRow>>,
    /// Strings referenced by each listing row's operands (parallel to `rows`).
    row_strings: Rc<Vec<Option<crate::xrefs::StringRef>>>,
    /// String locations in the document, used to resolve operands to strings.
    string_index: StringIndex,
    /// Listing rows that branch to each address, for the references view.
    refs: Rc<BTreeMap<u64, Vec<usize>>>,
    /// Indexed analysis results per listing row (shared by every overlay).
    overlays: Rc<Vec<RowOverlay>>,
    /// Instructions decoded for the current section (parallel to `rows`).
    instructions: Rc<Vec<inst_model::Instruction>>,
    /// CFG-aware register def-use / reaching-definition analysis.
    dataflow: Rc<inst_analysis::DataFlow>,
    /// Imported execution trace mapped to this binary, if any.
    trace: Option<crate::trace::TraceImport>,
    /// Coverage computed from the trace for the current decoded section.
    trace_coverage: Rc<Option<inst_analysis::TraceCoverage>>,
    /// Instruction-density bins for the current section.
    density_bins: Rc<Vec<DensityBin>>,
    /// Function-level call/CFG model for the current section.
    graph_model: Rc<Option<graph::SectionGraph>>,
    /// Cached filtered control-flow graph for the current section.
    graph: Rc<Option<graph::CfgGraph>>,
    /// Function id (from the section call graph) focused in the graph view.
    graph_focus: Option<u64>,
    /// Call-graph depth around the focused function.
    graph_depth: usize,
    /// Function ids whose basic-block listings are expanded in the graph.
    graph_expanded: BTreeSet<u64>,
    /// Whether the graph depth filter also follows callers.
    graph_include_callers: bool,
    /// Block currently hovered in the CFG graph, if any.
    hovered_block: Option<usize>,
    show_graph: bool,
    show_categories: bool,
    show_stack_depth: bool,
    show_functions: bool,
    show_source: bool,
    show_density: bool,
    /// References to the selected address found in *other* sections, filled by
    /// the user-triggered scan.
    external_refs: Vec<ExternalRef>,
    external_refs_target: Option<u64>,
    /// True when the selected section was longer than the decode byte cap.
    bytes_truncated: bool,
    /// True when decoding reached the instruction-count cap.
    instructions_truncated: bool,
    annotations: Annotations,
    /// Verification state of the project sidecar loaded for this document.
    project_status: crate::project::ProjectStatus,
    selected_row: usize,
    /// Identity used when publishing shared selections.
    selection_source: u64,
    /// Document selection revision reflected in `shared_highlights`.
    selection_revision: u64,
    /// Ranges published by other views, converted to instruction addresses.
    shared_highlights: Rc<Vec<(u64, u64)>>,
    /// Competing decode interpretations of regions in this document.
    interpretations: InterpretationSet,
    /// Interpretation currently displayed, when the view was loaded from one.
    displayed_interpretation: Option<u64>,
    /// Per-row flag: another interpretation decodes overlapping bytes.
    overlap_rows: Rc<Vec<bool>>,
    label_input: Entity<InputState>,
    note_input: Entity<InputState>,
    tags_input: Entity<InputState>,
    scroll: UniformListScrollHandle,
    error: Option<String>,
    status: SharedString,
    _subscriptions: Vec<Subscription>,
}

/// One function referenced by a [`FunctionSummary`].
#[derive(Clone, Debug)]
pub(crate) struct FunctionRef {
    pub name: String,
    pub start: u64,
    pub end: u64,
}

/// Selected-function summary derived from the section call graph and rows.
#[derive(Clone, Debug)]
pub(crate) struct FunctionSummary {
    pub name: String,
    pub start: u64,
    pub end: u64,
    pub origin: &'static str,
    pub confidence: u8,
    pub instruction_count: usize,
    pub block_count: usize,
    pub callers: Vec<FunctionRef>,
    pub callees: Vec<FunctionRef>,
    /// Unique string operands referenced by instructions in the function.
    pub strings: Vec<(u64, String)>,
    pub section_offset: u64,
    pub section_name: String,
    pub filtered: bool,
}

/// Snapshot of the options shown in the application's Disassembly menu.
#[derive(Clone, Debug)]
pub(crate) struct DisasmMenuState {
    /// Display labels for every section, in the same order as `sections`.
    pub sections: Vec<String>,
    pub selected_section: usize,
    pub arch: Arch,
    pub arm_push_pop_aliases: bool,
    pub show_graph: bool,
    pub show_categories: bool,
    pub show_stack_depth: bool,
    pub show_functions: bool,
    pub show_source: bool,
    pub show_density: bool,
    pub graph_depth: usize,
    pub graph_include_callers: bool,
    pub graph_has_functions: bool,
    pub graph_has_expanded: bool,
    pub interpretation_count: usize,
    pub active_interpretation: Option<String>,
    pub trace_loaded: bool,
    pub trace_status: Option<String>,
}

/// Menu command applied to the active disassembly tab.
#[derive(Clone, Debug)]
pub(crate) enum DisasmMenuAction {
    SelectSection(usize),
    SelectArch(Arch),
    SetArmPushPopAliases(bool),
    ShowListing,
    ShowGraph,
    ToggleCategories,
    ToggleStackDepth,
    ToggleFunctions,
    ToggleSource,
    ToggleDensity,
    Reload,
    DecreaseGraphDepth,
    IncreaseGraphDepth,
    ToggleGraphCallers,
    CollapseGraphListings,
    AddInterpretation,
    NextInterpretation,
    PreviousInterpretation,
    ImportTrace,
    ClearTrace,
}

mod actions;
mod analysis;
mod editor;
mod graph;
mod render;
mod state;
#[cfg(test)]
mod tests;

impl EventEmitter<PanelEvent> for DisasmPanel {}

impl Focusable for DisasmPanel {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl BasePanel for DisasmPanel {
    fn panel_name(&self) -> &'static str {
        "DisasmPanel"
    }

    fn closable(&self, _: &App) -> bool {
        true
    }

    fn zoomable(&self, _: &App) -> bool {
        true
    }

    fn set_active(&mut self, active: bool, _window: &mut Window, cx: &mut Context<Self>) {
        if active {
            let panel_id = PanelId::from(cx.entity().entity_id());
            let doc_id = self.doc_id;
            self.app.update(cx, |app, cx| {
                app.set_active_panel(doc_id, PanelSlot::Disasm, panel_id);
                cx.notify();
            });
        }
    }

    fn on_removed(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let panel_id = PanelId::from(cx.entity().entity_id());
        let doc_id = self.doc_id;
        self.app.update(cx, |app, cx| {
            app.clear_active_panel(doc_id, PanelSlot::Disasm, panel_id);
            cx.notify();
        });
    }
}

impl Panel for DisasmPanel {
    fn tab_name(&self, _: &App) -> Option<SharedString> {
        Some(format!("disasm: {}", self.doc_name).into())
    }

    fn title(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        h_flex()
            .gap_1p5()
            .items_center()
            .child(
                div()
                    .text_size(px(10.0))
                    .font_semibold()
                    .text_color(rgb(theme::ACCENT))
                    .child("ASM"),
            )
            .child(self.doc_name.clone())
    }

    fn inner_padding(&self, _: &App) -> bool {
        false
    }
}
