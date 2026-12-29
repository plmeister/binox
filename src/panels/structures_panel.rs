//! Structures panel: parse user-defined declarative structures alongside the
//! hex view and highlight individual field ranges.
//!
//! Definitions live in the document's `.binox.json` sidecar (shared with
//! annotations and console `struct add`). A JSON definition file can also be
//! loaded directly from this panel. Field rows are clickable: selecting one
//! publishes a file-offset range to the shared document selection, which the
//! hex view highlights; pointer/reference fields can jump to their resolved
//! target.

use std::path::PathBuf;
use std::rc::Rc;

use gpui_kit::base::{Scrollbar, ScrollbarMode};
use gpui_kit::component::dock::{BasePanel, Panel, PanelEvent};
use gpui_kit::component::{
    ActiveTheme as _, Selectable as _, Sizable as _, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::{Input, InputEvent, InputState},
    v_flex,
};
use gpui_kit::*;

use crate::annotations::Annotations;
use crate::document::Document;
use crate::structures::{
    self, ParsedField, ParsedStructure, ReferenceSpace, StructureDef,
};
use crate::theme;
use crate::util::{hex_offset, parse_offset, resolve_path};
use crate::workspace_view::Workspace;

const ROW_HEIGHT: f32 = 21.0;

#[derive(Clone)]
struct RowData {
    depth: usize,
    offset: u64,
    size: u64,
    selection: Option<(u64, u64)>,
    type_name: String,
    name: String,
    display: String,
    reference: Option<(ReferenceSpace, u64, Option<u64>)>,
    truncated: bool,
    error: Option<String>,
}

fn collect_rows(fields: &[ParsedField], depth: usize, file_len: u64, out: &mut Vec<RowData>) {
    for field in fields {
        out.push(RowData {
            depth,
            offset: field.offset,
            size: field.size,
            selection: field.selection_range(file_len),
            type_name: field.type_name.clone(),
            name: field.name.clone(),
            display: field.display.clone(),
            reference: field
                .reference
                .as_ref()
                .map(|reference| (reference.space, reference.target, reference.resolved_offset)),
            truncated: field.truncated,
            error: field.error.clone(),
        });
        if !field.children.is_empty() {
            collect_rows(&field.children, depth + 1, file_len, out);
        }
    }
}

pub struct StructuresPanel {
    focus_handle: FocusHandle,
    doc: Entity<Document>,
    root: WeakEntity<Workspace>,
    definitions: Vec<StructureDef>,
    selected: usize,
    base_input: Entity<InputState>,
    json_path_input: Entity<InputState>,
    status: SharedString,
    error: Option<String>,
    loaded_path: Option<PathBuf>,
    scroll: UniformListScrollHandle,
    _subscriptions: Vec<Subscription>,
}

impl StructuresPanel {
    pub fn new(
        doc: Entity<Document>,
        root: WeakEntity<Workspace>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let base_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Base offset (0x...)")
                .default_value("0")
        });
        let json_path_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Path to structure definition JSON")
        });
        let base_sub = cx.subscribe_in(
            &base_input,
            window,
            |_, _, ev: &InputEvent, _, cx| {
                if matches!(ev, InputEvent::Change | InputEvent::PressEnter { .. }) {
                    cx.notify();
                }
            },
        );
        let path_sub = cx.subscribe_in(
            &json_path_input,
            window,
            |this, state, ev: &InputEvent, _window, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    let raw = state.read(cx).value().to_string();
                    this.load_structures_path(&raw, cx);
                }
            },
        );
        let doc_sub = cx.observe(&doc, |this, doc, cx| {
            let path = doc.read(cx).path.clone();
            if this.loaded_path != path {
                this.loaded_path = path;
                this.reload_from_sidecar(cx);
            }
            cx.notify();
        });
        let mut this = Self {
            focus_handle: cx.focus_handle(),
            doc,
            root,
            definitions: Vec::new(),
            selected: 0,
            base_input,
            json_path_input,
            status: "No structures loaded".into(),
            error: None,
            loaded_path: None,
            scroll: UniformListScrollHandle::new(),
            _subscriptions: vec![base_sub, path_sub, doc_sub],
        };
        this.loaded_path = this.doc.read(cx).path.clone();
        this.reload_from_sidecar(cx);
        this
    }

    fn reload_from_sidecar(&mut self, cx: &mut Context<Self>) {
        let path = self.doc.read(cx).path.clone();
        match path {
            Some(path) => {
                let (annotations, status) = Annotations::load_checked(&path);
                if !status.applied() {
                    self.definitions.clear();
                    self.error = status.warning();
                    self.clamp_selection();
                    self.status = "Project not applied".into();
                    self.scroll.scroll_to_item(0, ScrollStrategy::Top);
                    cx.notify();
                    return;
                }
                match annotations.structure_defs() {
                    Ok(defs) => {
                        self.definitions = defs;
                        self.error = None;
                        self.clamp_selection();
                        self.set_status_from_definitions();
                    }
                    Err(err) => {
                        self.definitions.clear();
                        self.error = Some(err);
                        self.clamp_selection();
                        self.status = "Structure sidecar error".into();
                    }
                }
            }
            None => {
                // Untitled documents keep definitions in memory only.
                self.clamp_selection();
                self.error = None;
            }
        }
        self.scroll.scroll_to_item(0, ScrollStrategy::Top);
        cx.notify();
    }

    fn clamp_selection(&mut self) {
        if self.definitions.is_empty() {
            self.selected = 0;
        } else if self.selected >= self.definitions.len() {
            self.selected = self.definitions.len() - 1;
        }
    }

    fn set_status_from_definitions(&mut self) {
        self.status = if self.definitions.is_empty() {
            "No structures loaded".into()
        } else {
            format!(
                "{} structure definition(s) · {} selected",
                self.definitions.len(),
                self.definitions[self.selected].name
            )
            .into()
        };
    }

    fn load_structures_path(&mut self, raw: &str, cx: &mut Context<Self>) {
        let raw = raw.trim();
        if raw.is_empty() {
            self.error = Some("Enter a path to a structure definition JSON file".into());
            cx.notify();
            return;
        }
        let path = match resolve_path(raw) {
            Ok(path) => path,
            Err(err) => {
                self.error = Some(err);
                cx.notify();
                return;
            }
        };
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(err) => {
                self.error = Some(format!("Could not read {}: {err}", path.display()));
                cx.notify();
                return;
            }
        };
        let defs = match structures::parse_structure_json(&text) {
            Ok(defs) => defs,
            Err(err) => {
                self.error = Some(err);
                cx.notify();
                return;
            }
        };
        let doc_path = self.doc.read(cx).path.clone();
        match doc_path {
            Some(doc_path) => {
                let mut annotations = Annotations::load(&doc_path);
                let mut changed = false;
                for def in &defs {
                    changed |= annotations.set_structure(def);
                }
                if changed {
                    if let Err(err) = annotations.save(&doc_path) {
                        self.error = Some(format!("Could not save annotations: {err}"));
                        cx.notify();
                        return;
                    }
                }
                let selected_name = defs.first().map(|def| def.name.clone());
                self.reload_from_sidecar(cx);
                if let Some(name) = selected_name
                    && let Some(index) = self.definitions.iter().position(|def| def.name == name)
                {
                    self.selected = index;
                }
                self.set_status_from_definitions();
                self.error = None;
                self.scroll.scroll_to_item(0, ScrollStrategy::Top);
            }
            None => {
                for def in &defs {
                    if let Some(existing) = self
                        .definitions
                        .iter_mut()
                        .find(|existing| existing.name == def.name)
                    {
                        *existing = def.clone();
                    } else {
                        self.definitions.push(def.clone());
                    }
                }
                if self.definitions.len() == 1 {
                    self.selected = 0;
                }
                self.clamp_selection();
                self.set_status_from_definitions();
                self.error = None;
                self.status = format!(
                    "{} · loaded from {} (untitled: not persisted)",
                    self.status,
                    path.display()
                )
                .into();
                self.scroll.scroll_to_item(0, ScrollStrategy::Top);
            }
        }
        cx.notify();
    }

    fn set_base_at_cursor(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let cursor = self
            .root
            .upgrade()
            .and_then(|root| root.read(cx).active_hex_snapshot(cx))
            .map(|(_, cursor)| cursor);
        if let Some(cursor) = cursor {
            self.base_input
                .update(cx, |input, cx| input.set_value(format!("{cursor:#x}"), window, cx));
        }
        cx.notify();
    }

    fn parse_selected(&self, cx: &App, base: u64) -> Option<ParsedStructure> {
        let def = self.definitions.get(self.selected)?;
        let doc = self.doc.read(cx);
        let len = doc.buffer.len();
        let info = doc.binary_info.as_ref();
        let resolver = |space: ReferenceSpace, target: u64| {
            structures::resolve_reference(info, len, None, space, target)
        };
        Some(structures::parse_structure_with(
            def,
            base,
            len,
            |offset, read_len| {
                let end = offset.checked_add(read_len as u64)?;
                (end <= len).then(|| doc.buffer.slice(offset, read_len))
            },
            &resolver,
        ))
    }

    fn select_definition(&mut self, index: usize, cx: &mut Context<Self>) {
        if index < self.definitions.len() {
            self.selected = index;
            self.scroll.scroll_to_item(0, ScrollStrategy::Top);
            self.set_status_from_definitions();
            cx.notify();
        }
    }
}

impl EventEmitter<PanelEvent> for StructuresPanel {}

impl Focusable for StructuresPanel {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl BasePanel for StructuresPanel {
    fn panel_name(&self) -> &'static str {
        "StructuresPanel"
    }

    fn closable(&self, _: &App) -> bool {
        true
    }

    fn zoomable(&self, _: &App) -> bool {
        false
    }
}

impl Panel for StructuresPanel {
    fn tab_name(&self, _: &App) -> Option<SharedString> {
        Some("Structures".into())
    }

    fn title(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        "Structures"
    }

    fn inner_padding(&self, _: &App) -> bool {
        false
    }
}

impl Render for StructuresPanel {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let mono = cx.theme().mono_font_family.clone();
        let doc_id = self.doc.read(cx).id;
        let len = self.doc.read(cx).buffer.len();
        let def_buttons: Vec<(String, bool)> = self
            .definitions
            .iter()
            .enumerate()
            .map(|(index, def)| (def.name.clone(), index == self.selected))
            .collect();
        let base_raw = self.base_input.read(cx).value().to_string();
        let mut base_error: Option<String> = None;
        let base = match parse_offset(&base_raw) {
            Ok(base) => Some(base),
            Err(err) => {
                base_error = Some(err);
                None
            }
        };
        let parsed = base.and_then(|base| self.parse_selected(cx, base));
        let mut rows: Vec<RowData> = Vec::new();
        if let Some(parsed) = &parsed {
            collect_rows(&parsed.fields, 0, len, &mut rows);
        }
        let rows = Rc::new(rows);
        let row_count = rows.len();

        let mut definition_row = h_flex().gap_1().items_center().flex_wrap();
        if def_buttons.is_empty() {
            definition_row = definition_row.child(
                div()
                    .text_size(px(10.0))
                    .text_color(rgb(theme::FAINT))
                    .child("No definitions yet — load a JSON definition file below or run `struct add <file>` in the console."),
            );
        } else {
            for (index, (name, selected)) in def_buttons.into_iter().enumerate() {
                definition_row = definition_row.child(
                    Button::new(("struct-def", index))
                        .xsmall()
                        .ghost()
                        .label(name)
                        .selected(selected)
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.select_definition(index, cx);
                        })),
                );
            }
        }

        let controls = h_flex()
            .gap_2()
            .items_center()
            .flex_wrap()
            .child(
                div()
                    .text_size(px(10.0))
                    .font_semibold()
                    .text_color(rgb(theme::MUTED))
                    .child("STRUCTURES"),
            )
            .child(
                div()
                    .text_size(px(9.5))
                    .text_color(rgb(theme::FAINT))
                    .child("base"),
            )
            .child(div().w(px(100.0)).child(Input::new(&self.base_input).small()))
            .child(
                Button::new("struct-base-cursor")
                    .xsmall()
                    .ghost()
                    .label("At cursor")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.set_base_at_cursor(window, cx);
                    })),
            )
            .child(
                Button::new("struct-reload")
                    .xsmall()
                    .ghost()
                    .label("Reload")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.reload_from_sidecar(cx);
                    })),
            )
            .child(
                div()
                    .w(px(1.0))
                    .h(px(16.0))
                    .mx_1()
                    .bg(rgb(theme::BORDER)),
            )
            .child(
                div()
                    .w(px(230.0))
                    .child(Input::new(&self.json_path_input).small()),
            )
            .child(
                Button::new("struct-load")
                    .xsmall()
                    .outline()
                    .label("Load JSON")
                    .on_click(cx.listener(|this, _, _, cx| {
                        let raw = this.json_path_input.read(cx).value().to_string();
                        this.load_structures_path(&raw, cx);
                    })),
            );

        let mut info_line = h_flex()
            .gap_2()
            .items_center()
            .text_size(px(10.0))
            .text_color(rgb(theme::MUTED));
        if let Some(parsed) = &parsed {
            info_line = info_line.child(format!(
                "{} @ {} · {} bytes{}",
                parsed.name,
                hex_offset(parsed.base_offset),
                parsed.size,
                if parsed.truncated { " · truncated (past EOF)" } else { "" }
            ));
        }
        if let Some(error) = self.error.as_ref().or(base_error.as_ref()) {
            info_line = info_line.child(
                div()
                    .text_color(rgb(theme::DIRTY))
                    .child(error.clone()),
            );
        } else if self.error.is_none() {
            info_line = info_line.child(self.status.clone());
        }

        let table_header = h_flex()
            .w_full()
            .px_2()
            .h(px(21.0))
            .gap_2()
            .items_center()
            .flex_shrink_0()
            .bg(rgb(theme::HEX_HEADER_BG))
            .border_b_1()
            .border_color(rgb(theme::HEX_BORDER))
            .font_family(mono.clone())
            .text_size(px(9.5))
            .font_semibold()
            .text_color(rgb(theme::HEADER_TEXT))
            .child(div().w(px(86.0)).flex_shrink_0().child("OFFSET"))
            .child(div().w(px(46.0)).flex_shrink_0().child("SIZE"))
            .child(div().w(px(90.0)).flex_shrink_0().child("TYPE"))
            .child(div().w(px(190.0)).flex_shrink_0().child("FIELD"))
            .child(div().flex_1().child("VALUE"))
            .child(div().w(px(150.0)).flex_shrink_0().child("REFERENCE"));

        let root = self.root.clone();
        let rows_for_list = rows.clone();
        let mono_rows = mono.clone();
        let body: AnyElement = if parsed.is_none() {
            div()
                .p_3()
                .text_size(px(10.5))
                .text_color(rgb(theme::MUTED))
                .child("Select or load a structure definition to parse fields.")
                .into_any_element()
        } else if row_count == 0 {
            div()
                .p_3()
                .text_size(px(10.5))
                .text_color(rgb(theme::MUTED))
                .child("This structure has no fields.")
                .into_any_element()
        } else {
            uniform_list("structures-listing", row_count, move |range, _window, _cx| {
                let mut out = Vec::with_capacity(range.len());
                for ix in range {
                    let row = rows_for_list[ix].clone();
                    let selection = row.selection;
                    let row_root = root.clone();
                    let mut line = h_flex()
                        .id(("structure-row", ix))
                        .h(px(ROW_HEIGHT))
                        .w_full()
                        .gap_2()
                        .items_center()
                        .font_family(mono_rows.clone())
                        .text_size(px(10.0))
                        .bg(rgb(if ix % 2 == 0 {
                            theme::HEX_BG
                        } else {
                            theme::PANEL_BG
                        }))
                        .pl(px(8.0 + row.depth as f32 * 14.0))
                        .pr_2()
                        .child(
                            div()
                                .w(px(86.0))
                                .flex_shrink_0()
                                .text_color(rgb(theme::OFFSET_TEXT))
                                .child(format!("{:08X}", row.offset)),
                        )
                        .child(
                            div()
                                .w(px(46.0))
                                .flex_shrink_0()
                                .text_color(rgb(theme::MUTED))
                                .child(format!("{}", row.size)),
                        )
                        .child(
                            div()
                                .w(px(90.0))
                                .flex_shrink_0()
                                .text_color(rgb(theme::ACCENT))
                                .child(row.type_name.clone()),
                        )
                        .child(
                            div()
                                .w(px(190.0))
                                .flex_shrink_0()
                                .text_color(rgb(theme::TEXT))
                                .child(row.name.clone()),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_color(rgb(if row.error.is_some() || row.truncated {
                                    theme::DIRTY
                                } else {
                                    theme::SUCCESS
                                }))
                                .child(row.display.clone()),
                        );
                    if let Some((space, _target, resolved)) = row.reference {
                        let button_label = match resolved {
                            Some(offset) => {
                                format!("{}→{}", space.label(), hex_offset(offset))
                            }
                            None => format!("{} unresolved", space.label()),
                        };
                        let ref_root = root.clone();
                        line = line.child(
                            div().w(px(150.0)).flex_shrink_0().child(
                                Button::new(("structure-ref", ix))
                                    .xsmall()
                                    .ghost()
                                    .label(button_label)
                                    .on_click(move |_, window, cx| {
                                        if let (Some(offset), Some(root)) = (resolved, ref_root.upgrade()) {
                                            root.update(cx, |root, cx| {
                                                root.reveal_range(doc_id, offset, 1, window, cx);
                                            });
                                        }
                                    }),
                            ),
                        );
                    } else {
                        line = line.child(div().w(px(150.0)).flex_shrink_0());
                    }
                    if let Some(error) = &row.error {
                        line = line.child(
                            div()
                                .max_w(px(260.0))
                                .text_color(rgb(theme::FAINT))
                                .child(error.clone()),
                        );
                    }
                    if let Some((row_offset, row_end)) = selection {
                        let row_size = row_end - row_offset;
                        line = line.cursor_pointer().on_click(move |_, window, cx| {
                            if let Some(root) = row_root.upgrade() {
                                root.update(cx, |root, cx| {
                                    root.reveal_range(doc_id, row_offset, row_size, window, cx);
                                });
                            }
                        });
                    }
                    out.push(line);
                }
                out
            })
            .track_scroll(&self.scroll)
            .size_full()
            .into_any_element()
        };

        v_flex()
            .size_full()
            .bg(rgb(theme::PANEL_BG))
            .text_color(rgb(theme::TEXT))
            .overflow_hidden()
            .child(
                v_flex()
                    .flex_shrink_0()
                    .gap_1p5()
                    .px_3()
                    .py_2()
                    .border_b_1()
                    .border_color(rgb(theme::BORDER))
                    .bg(rgb(theme::BAR_BG))
                    .child(controls)
                    .child(definition_row)
                    .child(info_line),
            )
            .child(table_header)
            .child(
                div()
                    .relative()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_hidden()
                    .child(body)
                    .child(
                        Scrollbar::vertical(&self.scroll)
                            .id("structures-scrollbar")
                            .mode(ScrollbarMode::Always)
                            .viewport_from_layout(),
                    ),
            )
    }
}
