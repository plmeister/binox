//! Center-dock Disassembly tab.
//!
//! Opens on an ELF/PE binary, lists its sections (executable ones first), decodes
//! a chosen section in full with Capstone, and lets the user label addresses and
//! write notes about how code is used. Labels are keyed by virtual address so
//! every branch that reaches the address shows the same label; annotations are
//! saved beside the original file as `<file>.binox.json`. A CFG graph view
//! renders basic blocks as boxes linked by branch/fallthrough edges.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::rc::Rc;

use gpui_kit::component::dock::{BasePanel, Panel, PanelEvent, PanelId};
use gpui_kit::component::{
    ActiveTheme as _, Selectable as _, Sizable as _, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::{Input, InputEvent, InputState},
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::annotations::{Annotations, Location};
use crate::app_model::AppModel;
use crate::binary::dwarf::{DwarfInfo, SourceLocation};
use crate::binary::{self, BinaryFormat, Section, Symbol, raw_section};
use crate::disasm::listing::{self, ListingRow};
use crate::disasm::{disassemble, Arch, InstructionExt};
use crate::file_panel::FilePanel;
use crate::patch;
use crate::strings;
use crate::theme;
use crate::util::{hex_offset, human_size};
use crate::workspace::Binox;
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
    file_panel: WeakEntity<FilePanel>,
    app: Entity<AppModel>,
    root: WeakEntity<Binox>,
    arch: Arch,
    format: Option<BinaryFormat>,
    image_base: u64,
    sections: Vec<Section>,
    /// Named functions/objects imported from the binary's symbol table.
    symbols: Vec<Symbol>,
    /// DWARF line tables/functions when the binary carries debug info.
    dwarf: Option<DwarfInfo>,
    show_all_sections: bool,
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
    /// Instruction-density bins for the current section.
    density_bins: Rc<Vec<DensityBin>>,
    /// Cached control-flow graph for the current section, when viewing graph.
    graph: Rc<Option<graph::CfgGraph>>,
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
    annotations: Annotations,
    selected_row: usize,
    label_input: Entity<InputState>,
    note_input: Entity<InputState>,
    tags_input: Entity<InputState>,
    scroll: UniformListScrollHandle,
    error: Option<String>,
    status: SharedString,
    _subscriptions: Vec<Subscription>,
}

impl DisasmPanel {
    pub fn new(
        doc_id: u64,
        file_panel: Entity<FilePanel>,
        app: Entity<AppModel>,
        root: WeakEntity<Binox>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let (doc_name, doc_path, arch) = {
            let panel = file_panel.read(cx);
            let meta = panel.doc_meta();
            let app = app.read(cx);
            (meta.name, meta.path, app.disasm_arch)
        };
        let label_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Label (e.g. main)")
        });
        let note_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Note")
        });
        let tags_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("tag1, tag2")
        });
        let label_sub = cx.subscribe(&label_input, |_, _, _: &InputEvent, cx| cx.notify());
        let note_sub = cx.subscribe(&note_input, |_, _, _: &InputEvent, cx| cx.notify());
        let tags_sub = cx.subscribe(&tags_input, |_, _, _: &InputEvent, cx| cx.notify());
        let annotations = doc_path
            .as_deref()
            .map(Annotations::load)
            .unwrap_or_default();

        let mut this = Self {
            focus_handle: cx.focus_handle(),
            doc_id,
            doc_name,
            doc_path,
            file_panel: file_panel.downgrade(),
            app,
            root,
            arch,
            format: None,
            image_base: 0,
            sections: Vec::new(),
            symbols: Vec::new(),
            dwarf: None,
            show_all_sections: false,
            selected_section: 0,
            address: 0,
            bytes: Rc::new(Vec::new()),
            section_size: 0,
            rows: Rc::new(Vec::new()),
            row_strings: Rc::new(Vec::new()),
            string_index: StringIndex::default(),
            refs: Rc::new(BTreeMap::new()),
            overlays: Rc::new(Vec::new()),
            density_bins: Rc::new(Vec::new()),
            graph: Rc::new(None),
            show_graph: false,
            show_categories: false,
            show_stack_depth: false,
            show_functions: true,
            show_source: true,
            show_density: false,
            external_refs: Vec::new(),
            external_refs_target: None,
            annotations,
            selected_row: 0,
            label_input,
            note_input,
            tags_input,
            scroll: UniformListScrollHandle::new(),
            error: None,
            status: "Loaded annotations".into(),
            _subscriptions: vec![label_sub, note_sub, tags_sub],
        };
        this.parse_document(cx);
        this
    }

    /// Inspect the document for ELF/PE sections; plain files become one raw
    /// pseudo-section spanning the whole document.
    fn parse_document(&mut self, cx: &mut Context<Self>) {
        let parsed = match self.file_panel.upgrade() {
            Some(panel) => {
                let buffer = panel.read(cx).buffer();
                binary::parse_file(buffer.len(), &|off, len| buffer.slice(off, len as usize))
            }
            None => {
                self.error = Some("The source document is no longer open".into());
                return;
            }
        };
        match parsed {
            Ok(Some(info)) => {
                self.format = Some(info.format);
                self.image_base = info.image_base;
                self.dwarf = info.dwarf;
                let mut symbols = info.symbols;
                for import in &info.imports {
                    for address in [import.slot, import.stub].into_iter().flatten() {
                        if !symbols.iter().any(|symbol| symbol.address == address) {
                            symbols.push(Symbol {
                                name: import.name.clone(),
                                address,
                                size: 0,
                                kind: import.kind,
                            });
                        }
                    }
                }
                self.symbols = symbols;
                let mut sections: Vec<Section> = info
                    .sections
                    .into_iter()
                    .filter(|section| section.size > 0)
                    .collect();
                sections.sort_by_key(|section| (!section.executable, section.offset));
                if sections.is_empty() {
                    self.sections = vec![raw_section(self.document_len(cx))];
                } else {
                    self.sections = sections;
                }
            }
            Ok(None) => {
                self.format = None;
                self.image_base = 0;
                self.symbols = Vec::new();
                self.dwarf = None;
                self.sections = vec![raw_section(self.document_len(cx))];
            }
            Err(err) => {
                self.format = None;
                self.image_base = 0;
                self.symbols = Vec::new();
                self.dwarf = None;
                self.error = Some(err);
                self.sections = vec![raw_section(self.document_len(cx))];
            }
        }
        self.selected_section = 0;
        self.string_index = self.scan_strings(cx);
        self.load_section(cx);
    }

    /// Index strings in the first `MAX_STRING_SCAN_BYTES` of the document so
    /// instruction operands can be resolved to their string values.
    fn scan_strings(&self, cx: &App) -> StringIndex {
        let Some(panel) = self.file_panel.upgrade() else {
            return StringIndex::default();
        };
        let panel = panel.read(cx);
        let buffer = panel.buffer();
        let len = buffer.len().min(MAX_STRING_SCAN_BYTES);
        if len == 0 {
            return StringIndex::default();
        }
        let hits = strings::scan(
            len,
            &|offset, read_len| buffer.slice(offset, read_len),
            4,
        )
        .unwrap_or_default();
        StringIndex::from_hits(&hits, &self.sections)
    }

    fn document_len(&self, cx: &App) -> u64 {
        self.file_panel
            .upgrade()
            .map(|panel| panel.read(cx).buffer().len())
            .unwrap_or(0)
    }

    /// Copy the selected section's bytes (capped) and disassemble them.
    fn load_section(&mut self, cx: &mut Context<Self>) {
        let Some(section) = self.sections.get(self.selected_section).cloned() else {
            self.rows = Rc::new(Vec::new());
            return;
        };
        self.address = if section.address != 0 {
            section.address
        } else {
            section.offset
        };
        self.section_size = section.size;
        let take = section.size.min(MAX_SECTION_BYTES) as usize;
        self.bytes = Rc::new(
            self.file_panel
                .upgrade()
                .map(|panel| panel.read(cx).buffer().slice(section.offset, take))
                .unwrap_or_default(),
        );
        self.selected_row = 0;
        self.scroll.scroll_to_item(0, ScrollStrategy::Top);
        self.rebuild();
    }

    /// Re-decode the cached section bytes with the current arch and annotations.
    fn rebuild(&mut self) {
        match listing::build_with_symbols(
            self.arch,
            self.bytes.as_slice(),
            self.address,
            MAX_INSTRUCTIONS,
            &self.annotations,
            &self.symbols,
        ) {
            Ok(listing) => {
                let rows = listing.rows;
                let row_strings = rows
                    .iter()
                    .map(|row| self.string_index.for_instruction(&row.instruction).cloned())
                    .collect();
                self.row_strings = Rc::new(row_strings);
                self.rows = Rc::new(rows);
                self.refs = Rc::new(index_refs(&self.rows));
                let symbol_names = symbol_names(&self.symbols);
                let (overlays, bins) = analyze_rows(
                    &self.rows,
                    self.address,
                    self.bytes.len() as u64,
                    &symbol_names,
                    self.dwarf.as_ref(),
                );
                self.overlays = Rc::new(overlays);
                self.density_bins = Rc::new(bins);
                self.graph = Rc::new(graph::build_graph(&self.rows, &symbol_names));
                self.error = None;
                if self.selected_row >= self.rows.len() {
                    self.selected_row = 0;
                }
            }
            Err(err) => {
                self.rows = Rc::new(Vec::new());
                self.error = Some(err);
            }
        }
    }

    fn reload(&mut self, cx: &mut Context<Self>) {
        self.parse_document(cx);
        self.status = "Reloaded sections from the document".into();
        cx.notify();
    }

    fn set_section(&mut self, index: usize, cx: &mut Context<Self>) {
        if index == self.selected_section || index >= self.sections.len() {
            return;
        }
        self.selected_section = index;
        self.status = format!("Section: {}", self.sections[index].name).into();
        self.load_section(cx);
        cx.notify();
    }

    fn set_arch(&mut self, arch: Arch, cx: &mut Context<Self>) {
        if arch == self.arch {
            return;
        }
        self.arch = arch;
        self.app.update(cx, |app, cx| {
            app.disasm_arch = arch;
            cx.notify();
        });
        self.rebuild();
        self.status = format!("Architecture: {}", arch.description()).into();
        cx.notify();
    }

    pub fn doc_id(&self) -> u64 {
        self.doc_id
    }

    pub fn doc_name(&self) -> &SharedString {
        &self.doc_name
    }

}

/// Map each branch target address to the listing rows that reference it.
fn index_refs(rows: &[ListingRow]) -> BTreeMap<u64, Vec<usize>> {
    let mut refs: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for (ix, row) in rows.iter().enumerate() {
        if let Some(target) = row.target {
            refs.entry(target).or_default().push(ix);
        }
    }
    refs
}

fn symbol_names(symbols: &[Symbol]) -> BTreeMap<u64, String> {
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
fn analyze_rows(
    rows: &[ListingRow],
    base: u64,
    len: u64,
    symbol_names: &BTreeMap<u64, String>,
    dwarf: Option<&DwarfInfo>,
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
                    dwarf
                        .and_then(|dwarf| dwarf.function_for(address))
                        .map(|function| function.name.clone())
                })
                .or_else(|| {
                    summary
                        .call_graph
                        .functions
                        .iter()
                        .find(|f| address >= f.start && address <= f.end)
                        .map(|f| f.name.clone())
                });
            let source = dwarf
                .and_then(|dwarf| dwarf.line_for(address))
                .map(|line| SourceLocation {
                    file: line.file.clone(),
                    line: line.line,
                    column: line.column,
                });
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


mod actions;
mod editor;
mod graph;
mod render;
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
            self.app.update(cx, |app, cx| {
                app.active_disasm = Some(panel_id);
                app.active_strings = None;
                app.active_map = None;
                cx.notify();
            });
        }
    }

    fn on_removed(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let panel_id = PanelId::from(cx.entity().entity_id());
        self.app.update(cx, |app, cx| {
            if app.active_disasm == Some(panel_id) {
                app.active_disasm = None;
            }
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
