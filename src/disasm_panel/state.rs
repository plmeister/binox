use super::analysis::{analyze_rows, index_refs, symbol_names};
use super::*;

impl DisasmPanel {
    pub fn new(
        doc: Entity<Document>,
        app: Entity<AppModel>,
        root: WeakEntity<Workspace>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        Self::new_with_mode(doc, app, root, window, cx, false)
    }

    /// Create a CFG graph tab, separate from the assembly listing tab.
    pub fn new_graph(
        doc: Entity<Document>,
        app: Entity<AppModel>,
        root: WeakEntity<Workspace>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        Self::new_with_mode(doc, app, root, window, cx, true)
    }

    pub(super) fn new_with_mode(
        doc: Entity<Document>,
        app: Entity<AppModel>,
        root: WeakEntity<Workspace>,
        window: &mut Window,
        cx: &mut Context<Self>,
        graph_mode: bool,
    ) -> Self {
        let doc_id = doc.read(cx).id;
        let (doc_name, doc_path, doc_generation, doc_metadata_revision, arch, options) = {
            let doc_ref = doc.read(cx);
            let app = app.read(cx);
            (
                doc_ref.name.clone(),
                doc_ref.path.clone(),
                doc_ref.generation,
                doc_ref.metadata_revision,
                app.disasm_arch,
                app.disasm_options,
            )
        };
        let doc_sub = cx.observe(&doc, |this, doc, cx| {
            let (name, path, generation, metadata_revision, revision, highlights, source) = {
                let doc = doc.read(cx);
                let mut highlights: Vec<(u64, u64)> = doc
                    .selection_ranges_in(AddressSpace::Virtual)
                    .into_iter()
                    .chain(doc.selection_ranges_in(AddressSpace::FileOffset))
                    .chain(doc.selection_ranges_in(AddressSpace::MethodOffset))
                    .map(|range| (range.start, range.end()))
                    .collect();
                highlights.sort_unstable();
                highlights.dedup();
                (
                    doc.name.clone(),
                    doc.path.clone(),
                    doc.generation,
                    doc.metadata_revision,
                    doc.selection_revision,
                    highlights,
                    doc.selection_source,
                )
            };
            let _ = source;
            this.doc_name = name;
            this.doc_path = path;
            if this.selection_revision != revision {
                this.selection_revision = revision;
                this.shared_highlights = Rc::new(highlights);
            }
            if this.doc_generation != generation || this.doc_metadata_revision != metadata_revision
            {
                this.doc_generation = generation;
                this.doc_metadata_revision = metadata_revision;
                this.refresh_after_edit(cx);
            }
            cx.notify();
        });
        let selection_source = next_selection_source();
        let label_input = cx.new(|cx| InputState::new(window, cx).placeholder("Label (e.g. main)"));
        let note_input = cx.new(|cx| InputState::new(window, cx).placeholder("Note"));
        let tags_input = cx.new(|cx| InputState::new(window, cx).placeholder("tag1, tag2"));
        let label_sub = cx.subscribe(&label_input, |_, _, _: &InputEvent, cx| cx.notify());
        let note_sub = cx.subscribe(&note_input, |_, _, _: &InputEvent, cx| cx.notify());
        let tags_sub = cx.subscribe(&tags_input, |_, _, _: &InputEvent, cx| cx.notify());
        let (annotations, project_status) = doc_path
            .as_deref()
            .map(Annotations::load_checked)
            .unwrap_or((
                Annotations::default(),
                crate::project::ProjectStatus::Missing,
            ));

        let mut this = Self {
            focus_handle: cx.focus_handle(),
            doc_id,
            doc_name,
            doc_path,
            doc,
            doc_generation,
            doc_metadata_revision,
            app,
            root,
            arch,
            options,
            format: None,
            image_base: 0,
            sections: Vec::new(),
            symbols: Vec::new(),
            source_map: SourceMap::default(),
            selected_section: 0,
            address: 0,
            bytes: Rc::new(Vec::new()),
            section_size: 0,
            rows: Rc::new(Vec::new()),
            row_strings: Rc::new(Vec::new()),
            string_index: StringIndex::default(),
            refs: Rc::new(BTreeMap::new()),
            overlays: Rc::new(Vec::new()),
            instructions: Rc::new(Vec::new()),
            dataflow: Rc::new(inst_analysis::DataFlow::default()),
            trace: None,
            trace_coverage: Rc::new(None),
            density_bins: Rc::new(Vec::new()),
            graph_model: Rc::new(None),
            graph: Rc::new(None),
            graph_focus: None,
            graph_depth: 2,
            graph_expanded: BTreeSet::new(),
            graph_include_callers: false,
            hovered_block: None,
            show_graph: graph_mode,
            show_categories: false,
            show_stack_depth: false,
            show_functions: true,
            show_source: true,
            show_density: false,
            external_refs: Vec::new(),
            external_refs_target: None,
            bytes_truncated: false,
            instructions_truncated: false,
            annotations,
            project_status,
            selected_row: 0,
            selection_source,
            selection_revision: 0,
            shared_highlights: Rc::new(Vec::new()),
            interpretations: InterpretationSet::new(),
            displayed_interpretation: None,
            overlap_rows: Rc::new(Vec::new()),
            label_input,
            note_input,
            tags_input,
            scroll: UniformListScrollHandle::new(),
            error: None,
            status: "Loaded annotations".into(),
            _subscriptions: vec![label_sub, note_sub, tags_sub, doc_sub],
        };
        this.parse_document(true, cx);
        this.status = match this.project_status.warning() {
            Some(warning) => warning.into(),
            None if !this.interpretations.is_empty() => format!(
                "Loaded annotations · {} interpretation(s)",
                this.interpretations.len()
            )
            .into(),
            None => "Loaded annotations".into(),
        };
        this
    }

    /// Inspect the document for ELF/PE sections; plain files become one raw
    /// pseudo-section spanning the whole document.
    pub(super) fn parse_document(&mut self, restore_project: bool, cx: &mut Context<Self>) {
        let (info, doc_len, generation, metadata_revision) = {
            let doc = self.doc.read(cx);
            (
                doc.binary_info.clone(),
                doc.buffer.len(),
                doc.generation,
                doc.metadata_revision,
            )
        };
        self.doc_generation = generation;
        self.doc_metadata_revision = metadata_revision;
        match info {
            Some(mut info) => {
                crate::binary::attach_sibling_pdb(&mut info, self.doc_path.as_deref());
                self.source_map = SourceMap::from_binary(&info);
                self.format = Some(info.format);
                self.image_base = info.image_base;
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
                    self.sections = vec![raw_section(doc_len)];
                } else {
                    self.sections = sections;
                }
            }
            None => {
                self.format = None;
                self.image_base = 0;
                self.symbols = Vec::new();
                self.source_map = SourceMap::default();
                self.sections = vec![raw_section(doc_len)];
            }
        }
        self.selected_section = 0;
        self.string_index = self.scan_strings(cx);
        if restore_project {
            self.restore_interpretations(cx);
        }
        self.load_section(cx);
    }

    /// Re-decode saved interpretations from the verified project sidecar.
    pub(super) fn restore_interpretations(&mut self, cx: &App) {
        let saved = self.annotations.interpretations().clone();
        if saved.is_empty() {
            self.interpretations.clear();
            return;
        }
        let sections = self.sections.clone();
        let buffer = &self.doc.read(cx).buffer;
        let base_of = |section: &Section| {
            if section.address != 0 {
                section.address
            } else {
                section.offset
            }
        };
        let source: Vec<Option<Vec<u8>>> = saved
            .items
            .iter()
            .map(|item| {
                let section = sections.iter().find(|section| {
                    let base = base_of(section);
                    item.range_start >= base && item.range_start < base.saturating_add(section.size)
                })?;
                let base = base_of(section);
                let offset_in_section = item.range_start - base;
                let take = item
                    .range_len
                    .min(section.size.saturating_sub(offset_in_section))
                    .min(MAX_SECTION_BYTES) as usize;
                let file_offset = section.offset.saturating_add(offset_in_section);
                Some(buffer.slice(file_offset, take))
            })
            .collect();
        self.interpretations.restore(&saved, &source);
    }

    /// Update the sidecar's saved interpretations from the live set.
    pub(super) fn persist_interpretations(&mut self) -> Option<String> {
        self.annotations
            .set_interpretations(self.interpretations.snapshot());
        let path = self.doc_path.as_deref()?;
        self.annotations.save(path).err().map(|err| err.to_string())
    }

    /// Index strings in the first `MAX_STRING_SCAN_BYTES` of the document so
    /// instruction operands can be resolved to their string values.
    pub(super) fn scan_strings(&self, cx: &App) -> StringIndex {
        let doc = self.doc.read(cx);
        let buffer = &doc.buffer;
        let len = buffer.len().min(MAX_STRING_SCAN_BYTES);
        if len == 0 {
            return StringIndex::default();
        }
        let hits = strings::scan(len, &|offset, read_len| buffer.slice(offset, read_len), 4)
            .unwrap_or_default();
        StringIndex::from_hits(&hits, &self.sections)
    }

    /// Copy the selected section's bytes (capped) and disassemble them.
    pub(super) fn load_section(&mut self, cx: &mut Context<Self>) {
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
        self.bytes_truncated = section.size > MAX_SECTION_BYTES;
        self.instructions_truncated = false;
        self.bytes = Rc::new(self.doc.read(cx).buffer.slice(section.offset, take));
        self.selected_row = 0;
        self.graph_focus = None;
        self.graph_expanded.clear();
        self.scroll.scroll_to_item(0, ScrollStrategy::Top);
        self.rebuild();
    }

    /// Re-decode the cached section bytes with the current arch and annotations.
    pub(super) fn rebuild(&mut self) {
        match listing::build_with_symbols_and_options(
            self.arch,
            self.bytes.as_slice(),
            self.address,
            MAX_INSTRUCTIONS,
            &self.annotations,
            &self.symbols,
            self.options,
        ) {
            Ok(listing) => {
                let rows = listing.rows;
                self.instructions_truncated = rows.len() >= MAX_INSTRUCTIONS;
                let row_strings = rows
                    .iter()
                    .map(|row| self.string_index.for_instruction(&row.instruction).cloned())
                    .collect();
                self.row_strings = Rc::new(row_strings);
                let instructions: Vec<inst_model::Instruction> =
                    rows.iter().map(|row| row.instruction.clone()).collect();
                self.dataflow = Rc::new(inst_analysis::analyze_dataflow(&instructions));
                self.trace_coverage = Rc::new(
                    self.trace
                        .as_ref()
                        .map(|trace| trace.coverage(&instructions)),
                );
                self.instructions = Rc::new(instructions);
                self.rows = Rc::new(rows);
                let active = self.displayed_interpretation;
                self.overlap_rows = Rc::new(
                    self.rows
                        .iter()
                        .map(|row| {
                            self.interpretations.has_alternative_overlap(
                                active,
                                row.instruction.address_u64(),
                                row.instruction.size as u64,
                            )
                        })
                        .collect(),
                );
                self.refs = Rc::new(index_refs(&self.rows));
                let symbol_names = symbol_names(&self.symbols);
                let (overlays, bins) = analyze_rows(
                    &self.rows,
                    self.address,
                    self.bytes.len() as u64,
                    &symbol_names,
                    &self.source_map,
                );
                self.overlays = Rc::new(overlays);
                self.density_bins = Rc::new(bins);
                if self.selected_row >= self.rows.len() {
                    self.selected_row = 0;
                }
                let model = graph::SectionGraph::build(&self.rows, &symbol_names);
                if let Some(model) = &model {
                    let valid_focus = self
                        .graph_focus
                        .is_some_and(|id| model.function(id).is_some());
                    if !valid_focus {
                        self.graph_focus = self
                            .rows
                            .get(self.selected_row)
                            .and_then(|row| model.function_at(row.instruction.address_u64()));
                        self.graph_expanded.clear();
                        if let Some(focus) = self.graph_focus {
                            self.graph_expanded.insert(focus);
                        }
                    }
                    self.graph_expanded
                        .retain(|id| model.function(*id).is_some());
                } else {
                    self.graph_focus = None;
                    self.graph_expanded.clear();
                }
                self.graph_model = Rc::new(model);
                self.rebuild_graph();
                self.error = None;
            }
            Err(err) => {
                self.instructions_truncated = false;
                self.rows = Rc::new(Vec::new());
                self.instructions = Rc::new(Vec::new());
                self.dataflow = Rc::new(inst_analysis::DataFlow::default());
                self.trace_coverage = Rc::new(None);
                self.graph_model = Rc::new(None);
                self.graph = Rc::new(None);
                self.graph_focus = None;
                self.graph_expanded.clear();
                self.error = Some(err);
            }
        }
    }

    pub(super) fn reload(&mut self, cx: &mut Context<Self>) {
        self.displayed_interpretation = None;
        if let Some(path) = self.doc_path.clone() {
            let (annotations, status) = Annotations::load_checked(&path);
            self.annotations = annotations;
            self.project_status = status;
        }
        self.parse_document(true, cx);
        self.status = match self.project_status.warning() {
            Some(warning) => format!("Reloaded sections · {warning}").into(),
            None => "Reloaded sections from the document".into(),
        };
        cx.notify();
    }

    /// Rebuild metadata, section bytes and derived analysis after the shared
    /// document changed (edit/undo/redo). Keeps the current section and row
    /// address when they still exist.
    pub(super) fn refresh_after_edit(&mut self, cx: &mut Context<Self>) {
        let previous_section = self
            .sections
            .get(self.selected_section)
            .map(|section| (section.offset, section.name.clone()));
        let previous_address = self
            .rows
            .get(self.selected_row)
            .map(|row| row.instruction.address_u64());
        self.interpretations.clear();
        self.displayed_interpretation = None;
        self.parse_document(false, cx);
        if let Some((offset, name)) = previous_section
            && let Some(index) = self
                .sections
                .iter()
                .position(|section| section.offset == offset && section.name == name)
                .or_else(|| {
                    self.sections
                        .iter()
                        .position(|section| section.offset == offset)
                })
        {
            self.selected_section = index;
            self.load_section(cx);
            if let Some(address) = previous_address
                && let Some(row) = self
                    .rows
                    .iter()
                    .position(|row| row.instruction.address_u64() == address)
            {
                self.selected_row = row;
            }
        }
        self.status = format!(
            "Document changed (generation {}) · analysis refreshed",
            self.doc_generation
        )
        .into();
        cx.notify();
    }

    pub(super) fn set_section(&mut self, index: usize, cx: &mut Context<Self>) {
        if index == self.selected_section || index >= self.sections.len() {
            return;
        }
        self.selected_section = index;
        self.displayed_interpretation = None;
        self.status = format!("Section: {}", self.sections[index].name).into();
        self.load_section(cx);
        cx.notify();
    }

    /// Byte range of the selected section and the document bytes for it.
    pub(super) fn section_region(&self, cx: &mut Context<Self>) -> Option<(u64, Vec<u8>)> {
        let section = self.sections.get(self.selected_section)?.clone();
        let take = section.size.min(MAX_SECTION_BYTES) as usize;
        let bytes = self.doc.read(cx).buffer.slice(section.offset, take);
        let base = if section.address != 0 {
            section.address
        } else {
            section.offset
        };
        Some((base, bytes))
    }

    /// Add a competing interpretation over the current section, decoded from
    /// `entry` with `arch`, and make it the displayed interpretation.
    pub(crate) fn add_interpretation(
        &mut self,
        arch: Arch,
        entry: u64,
        cx: &mut Context<Self>,
    ) -> Option<u64> {
        let (range_start, bytes) = self.section_region(cx)?;
        let range_end = range_start.saturating_add(bytes.len() as u64);
        if entry < range_start || entry >= range_end {
            self.status = format!(
                "Entry {} is outside the selected section",
                hex_offset(entry)
            )
            .into();
            cx.notify();
            return None;
        }
        let options = self.options;
        let id =
            self.interpretations
                .add_with_label(arch, range_start, &bytes, entry, options, None);
        self.activate_interpretation(id, cx);
        Some(id)
    }

    /// Load a saved interpretation, switching architecture and entry point
    /// while leaving all competing interpretations intact.
    pub(crate) fn activate_interpretation(&mut self, id: u64, cx: &mut Context<Self>) -> bool {
        let Some(interpretation) = self.interpretations.get(id).cloned() else {
            return false;
        };
        // Find the source section that contains the interpretation's original
        // byte range so the document offset can be recomputed after edits.
        let base_of = |section: &Section| {
            if section.address != 0 {
                section.address
            } else {
                section.offset
            }
        };
        let Some(section) = self
            .sections
            .iter()
            .find(|section| {
                let base = base_of(section);
                interpretation.range_start >= base
                    && interpretation.range_start < base.saturating_add(section.size)
            })
            .cloned()
        else {
            self.status = "Interpretation's section is no longer available".into();
            cx.notify();
            return false;
        };
        let section_base = base_of(&section);
        let offset_in_section = interpretation.range_start - section_base;
        let skip = interpretation
            .entry
            .saturating_sub(interpretation.range_start);
        let file_offset = section
            .offset
            .saturating_add(offset_in_section)
            .saturating_add(skip);
        let take = interpretation
            .range_len
            .saturating_sub(skip)
            .min(MAX_SECTION_BYTES) as usize;
        let bytes = self.doc.read(cx).buffer.slice(file_offset, take);
        self.arch = interpretation.arch;
        self.options = interpretation.options;
        self.address = interpretation.entry;
        self.section_size = interpretation.range_len;
        self.bytes_truncated = interpretation.range_len > MAX_SECTION_BYTES;
        self.bytes = Rc::new(bytes);
        self.selected_row = 0;
        self.graph_focus = None;
        self.graph_expanded.clear();
        self.graph = Rc::new(None);
        self.displayed_interpretation = Some(id);
        self.scroll.scroll_to_item(0, ScrollStrategy::Top);
        self.rebuild();
        self.status = format!(
            "Interpretation {}: {} ({})",
            id + 1,
            interpretation.label,
            interpretation.arch.label()
        )
        .into();
        if let Some(err) = self.persist_interpretations() {
            self.status = format!("{} · project save failed: {err}", self.status).into();
        }
        cx.notify();
        true
    }

    /// Cycle through saved interpretations (forward or backward).
    pub(crate) fn cycle_interpretation(&mut self, next: bool, cx: &mut Context<Self>) {
        if self.interpretations.is_empty() {
            self.status = "No alternative interpretations yet".into();
            cx.notify();
            return;
        }
        let id = if next {
            self.interpretations.select_next()
        } else {
            self.interpretations.select_previous()
        };
        if let Some(id) = id {
            self.activate_interpretation(id, cx);
        }
    }

    /// Add an interpretation at the selected row's address using the current
    /// architecture.
    pub(crate) fn add_interpretation_at_selection(&mut self, cx: &mut Context<Self>) {
        let entry = self
            .rows
            .get(self.selected_row)
            .map(|row| row.instruction.address_u64())
            .or_else(|| {
                self.sections.get(self.selected_section).map(|section| {
                    if section.address != 0 {
                        section.address
                    } else {
                        section.offset
                    }
                })
            });
        let Some(entry) = entry else {
            return;
        };
        let arch = self.arch;
        self.add_interpretation(arch, entry, cx);
    }

    pub(crate) fn set_arch(&mut self, arch: Arch, cx: &mut Context<Self>) {
        if arch == self.arch {
            return;
        }
        self.arch = arch;
        self.displayed_interpretation = None;
        self.app.update(cx, |app, cx| {
            app.disasm_arch = arch;
            cx.notify();
        });
        self.rebuild();
        self.status = format!("Architecture: {}", arch.description()).into();
        cx.notify();
    }

    /// Update rendering options (used by the Disassembly menu); the common
    /// model and analysis results stay unchanged, only the listing text changes.
    pub(crate) fn set_options(&mut self, options: DisasmOptions, cx: &mut Context<Self>) {
        if options == self.options {
            return;
        }
        self.options = options;
        self.app.update(cx, |app, cx| {
            app.disasm_options = options;
            cx.notify();
        });
        self.rebuild();
        self.status = if options.arm_push_pop_aliases {
            "ARM syntax: push/pop aliases".into()
        } else {
            "ARM syntax: stmfd/ldmfd forms".into()
        };
        cx.notify();
    }

    /// Capture the current disassembly options for the application menu.
    pub(crate) fn menu_state(&self) -> DisasmMenuState {
        let sections = self
            .sections
            .iter()
            .map(|section| {
                let mut label = format!("{} · {}", section.name, human_size(section.size));
                if section.executable {
                    label.push_str("  (code)");
                }
                label
            })
            .collect();
        DisasmMenuState {
            sections,
            selected_section: self.selected_section,
            arch: self.arch,
            arm_push_pop_aliases: self.options.arm_push_pop_aliases,
            show_graph: self.show_graph,
            show_categories: self.show_categories,
            show_stack_depth: self.show_stack_depth,
            show_functions: self.show_functions,
            show_source: self.show_source,
            show_density: self.show_density,
            graph_depth: self.graph_depth,
            graph_include_callers: self.graph_include_callers,
            graph_has_functions: self.graph_model.as_ref().is_some(),
            graph_has_expanded: !self.graph_expanded.is_empty(),
            interpretation_count: self.interpretations.len(),
            active_interpretation: self
                .displayed_interpretation
                .and_then(|id| self.interpretations.get(id))
                .map(|interpretation| interpretation.label.clone()),
            trace_loaded: self.trace.is_some(),
            trace_status: self.trace.as_ref().map(|trace| trace.status_line()),
        }
    }

    /// Apply a command chosen from the application menu.
    pub(crate) fn apply_menu_action(&mut self, action: DisasmMenuAction, cx: &mut Context<Self>) {
        match action {
            DisasmMenuAction::SelectSection(index) => self.set_section(index, cx),
            DisasmMenuAction::SelectArch(arch) => self.set_arch(arch, cx),
            DisasmMenuAction::SetArmPushPopAliases(enabled) => {
                let mut options = self.options;
                options.arm_push_pop_aliases = enabled;
                self.set_options(options, cx);
            }
            // Tabs are opened/focused by the workspace; the panel itself does
            // not switch between listing and graph views.
            DisasmMenuAction::ShowListing | DisasmMenuAction::ShowGraph => {}
            DisasmMenuAction::ToggleCategories => {
                self.show_categories = !self.show_categories;
                cx.notify();
            }
            DisasmMenuAction::ToggleStackDepth => {
                self.show_stack_depth = !self.show_stack_depth;
                cx.notify();
            }
            DisasmMenuAction::ToggleFunctions => {
                self.show_functions = !self.show_functions;
                cx.notify();
            }
            DisasmMenuAction::ToggleSource => {
                self.show_source = !self.show_source;
                cx.notify();
            }
            DisasmMenuAction::ToggleDensity => {
                self.show_density = !self.show_density;
                cx.notify();
            }
            DisasmMenuAction::Reload => self.reload(cx),
            DisasmMenuAction::DecreaseGraphDepth => {
                self.set_graph_depth(self.graph_depth.saturating_sub(1), cx);
            }
            DisasmMenuAction::IncreaseGraphDepth => {
                self.set_graph_depth((self.graph_depth + 1).min(8), cx);
            }
            DisasmMenuAction::ToggleGraphCallers => self.toggle_graph_callers(cx),
            DisasmMenuAction::CollapseGraphListings => {
                if !self.graph_expanded.is_empty() {
                    self.graph_expanded.clear();
                    self.rebuild_graph();
                    cx.notify();
                }
            }
            DisasmMenuAction::AddInterpretation => {
                self.add_interpretation_at_selection(cx);
                cx.notify();
            }
            DisasmMenuAction::NextInterpretation => {
                self.cycle_interpretation(true, cx);
                cx.notify();
            }
            DisasmMenuAction::PreviousInterpretation => {
                self.cycle_interpretation(false, cx);
                cx.notify();
            }
            DisasmMenuAction::ImportTrace => {}
            DisasmMenuAction::ClearTrace => self.clear_trace(cx),
        }
    }

    /// Parse a trace JSON file and map it through this panel's binary
    /// sections and image base.
    pub(crate) fn import_trace_file(
        &mut self,
        path: &std::path::Path,
        cx: &mut Context<Self>,
    ) -> Result<(), String> {
        let contents = std::fs::read_to_string(path)
            .map_err(|err| format!("Could not read trace {}: {err}", path.display()))?;
        let parsed = crate::trace::ParsedTrace::parse(&contents)?;
        let import = crate::trace::map_trace(&parsed, &self.sections, self.image_base);
        self.apply_trace_import(import, cx);
        Ok(())
    }

    pub(crate) fn trace_status(&self) -> Option<String> {
        self.trace.as_ref().map(|trace| trace.status_line())
    }

    /// Apply a trace already mapped to this binary's section addresses.
    pub(crate) fn apply_trace_import(
        &mut self,
        trace: crate::trace::TraceImport,
        cx: &mut Context<Self>,
    ) {
        let status = trace.status_line();
        self.trace = Some(trace);
        self.rebuild();
        self.status = status.into();
        cx.notify();
    }

    pub(crate) fn clear_trace(&mut self, cx: &mut Context<Self>) {
        if self.trace.take().is_none() {
            self.status = "No execution trace loaded".into();
            cx.notify();
            return;
        }
        self.rebuild();
        self.status = "Cleared execution trace".into();
        cx.notify();
    }

    #[allow(dead_code)]
    pub fn doc_id(&self) -> u64 {
        self.doc_id
    }

    #[allow(dead_code)]
    pub fn doc_name(&self) -> &SharedString {
        &self.doc_name
    }

    pub(crate) fn is_graph(&self) -> bool {
        self.show_graph
    }

    pub(crate) fn selected_section_ref(&self) -> Option<(u64, String)> {
        self.sections
            .get(self.selected_section)
            .map(|section| (section.offset, section.name.clone()))
    }

    pub(crate) fn selected_address(&self) -> Option<u64> {
        self.rows
            .get(self.selected_row)
            .map(|row| row.instruction.address_u64())
    }

    /// Register dependency snapshot for the selected instruction, optionally
    /// filtered to one canonical register family.
    pub(crate) fn dependency_snapshot(&self, filter: Option<&str>) -> Option<DependencySnapshot> {
        if self.rows.is_empty() {
            return None;
        }
        snapshot_with_flow(
            &self.instructions,
            &self.dataflow,
            self.selected_row,
            filter,
        )
    }

    /// Rows to highlight in the listing for the selected instruction's
    /// register dependencies and overwritten definitions.
    pub(crate) fn dependency_highlights(&self) -> DependencyHighlights {
        if self.rows.is_empty() {
            return DependencyHighlights::default();
        }
        highlights_for(&self.dataflow, self.selected_row)
    }

    /// Publish the selected instruction as a shared virtual-addressed range.
    pub(super) fn publish_selected_instruction(&self, cx: &mut Context<Self>) {
        let Some(row) = self.rows.get(self.selected_row) else {
            return;
        };
        let location = DocumentLocation::from_model_address(row.instruction.address);
        let source = self.selection_source;
        let mut state = SelectionState::default();
        let range =
            SelectionRange::new(location.space, location.value, row.instruction.size as u64);
        if range.len == 0 {
            state.select_point(location, source);
        } else {
            state.select_range(range, source);
        }
        let doc = self.doc.clone();
        doc.update(cx, |doc, cx| {
            if doc.publish_selection(source, state) {
                cx.notify();
            }
        });
    }
}
