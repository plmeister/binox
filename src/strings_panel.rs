//! Center-dock Strings Explorer tab.
//!
//! Scans the source document for ASCII / UTF-8 / UTF-16LE / UTF-16BE strings,
//! presents them in a filterable virtualized table with semantic tags (URL,
//! path, GUID, IP, timestamp), jumps to a string's bytes, attaches user tags,
//! and searches the file for pointer-like or disassembly references to the
//! selected string.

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
use gpui_kit::*;

use crate::annotations::{Annotations, Location};
use crate::app_model::{AppModel, PanelSlot};
use crate::binary::{self, BinaryFormat, Section};
use crate::document::Document;
use crate::selection::{
    AddressSpace, SelectionRange, SelectionState, next_selection_source,
};
use crate::strings::{self, PointerRef, StringFormat, StringHit, StringTag};
use crate::theme;
use crate::util::{hex_offset, human_size};
use crate::workspace_view::Workspace;
use crate::xrefs::CodeRef;

const ROW_HEIGHT: f32 = 20.0;
const MAX_POINTER_SCAN: u64 = 32 * 1024 * 1024;
const MAX_REF_BUTTONS: usize = 12;
const MAX_CODE_SECTION_BYTES: u64 = 8 * 1024 * 1024;
const MAX_CODE_INSTRUCTIONS: usize = 50_000;
const MAX_CODE_REF_BUTTONS: usize = 10;

pub struct StringsPanel {
    focus_handle: FocusHandle,
    doc_id: u64,
    doc_name: SharedString,
    doc_path: Option<PathBuf>,
    doc: Entity<Document>,
    /// Document generation the cached strings/sections were produced from.
    doc_generation: u64,
    /// Metadata revision the cached sections were produced from.
    doc_metadata_revision: u64,
    app: Entity<AppModel>,
    root: WeakEntity<Workspace>,
    format: Option<BinaryFormat>,
    sections: Vec<Section>,
    min_input: Entity<InputState>,
    filter_input: Entity<InputState>,
    tag_input: Entity<InputState>,
    annotations: Annotations,
    project_status: crate::project::ProjectStatus,
    min_len: usize,
    hits: Rc<Vec<StringHit>>,
    filtered: Rc<Vec<usize>>,
    selected: Option<usize>,
    /// Identity used when publishing shared selections.
    selection_source: u64,
    /// Document selection revision already applied.
    selection_revision: u64,
    refs: Vec<PointerRef>,
    refs_scanned: bool,
    code_refs: Vec<CodeRef>,
    code_refs_scanned: bool,
    scroll: UniformListScrollHandle,
    status: SharedString,
    error: Option<String>,
    _subscriptions: Vec<Subscription>,
}

impl StringsPanel {
    pub fn new(
        doc: Entity<Document>,
        app: Entity<AppModel>,
        root: WeakEntity<Workspace>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let doc_id = doc.read(cx).id;
        let (doc_name, doc_path, doc_generation, doc_metadata_revision) = {
            let doc = doc.read(cx);
            (
                doc.name.clone(),
                doc.path.clone(),
                doc.generation,
                doc.metadata_revision,
            )
        };
        let doc_sub = cx.observe(&doc, |this, doc, cx| {
            let (name, path, generation, metadata_revision, revision, source, ranges) = {
                let doc = doc.read(cx);
                let ranges: Vec<(u64, u64)> = doc
                    .selection_ranges_in(AddressSpace::FileOffset)
                    .into_iter()
                    .map(|range| (range.start, range.end()))
                    .collect();
                (
                    doc.name.clone(),
                    doc.path.clone(),
                    doc.generation,
                    doc.metadata_revision,
                    doc.selection_revision,
                    doc.selection_source,
                    ranges,
                )
            };
            this.doc_name = name;
            this.doc_path = path;
            if this.doc_generation != generation
                || this.doc_metadata_revision != metadata_revision
            {
                this.doc_generation = generation;
                this.doc_metadata_revision = metadata_revision;
                this.scan(cx);
                this.status = format!("{} · refreshed after document change", this.status).into();
            }
            if this.selection_revision != revision {
                this.selection_revision = revision;
                if source != Some(this.selection_source) {
                    let hit_index = this.hits.iter().position(|hit| {
                        let start = hit.offset;
                        let end = start.saturating_add(hit.length.max(1));
                        ranges.iter().any(|&(s, e)| {
                            let e = e.max(s.saturating_add(1));
                            start < e && s < end
                        })
                    });
                    if let Some(index) = hit_index {
                        this.select_hit_inner(index, false, cx);
                    }
                }
            }
            cx.notify();
        });
        let selection_source = next_selection_source();
        let (annotations, project_status) = doc_path
            .as_deref()
            .map(Annotations::load_checked)
            .unwrap_or((Annotations::default(), crate::project::ProjectStatus::Missing));
        let min_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Min length")
                .default_value("4")
        });
        let filter_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Filter: text, tag, format or offset")
        });
        let tag_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("tag1, tag2")
        });
        let filter_sub = cx.subscribe_in(
            &filter_input,
            window,
            |this, state, ev: &InputEvent, _window, cx| {
                if matches!(ev, InputEvent::Change) {
                    let _ = state;
                    this.apply_filter(cx);
                    cx.notify();
                }
            },
        );
        let min_sub = cx.subscribe_in(
            &min_input,
            window,
            |this, state, ev: &InputEvent, _window, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    let raw = state.read(cx).value().to_string();
                    this.set_min_len(&raw, cx);
                }
            },
        );
        let tag_sub = cx.subscribe_in(
            &tag_input,
            window,
            |this, state, ev: &InputEvent, window, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    let _ = state;
                    this.apply_tag(window, cx);
                }
            },
        );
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
            format: None,
            sections: Vec::new(),
            min_input,
            filter_input,
            tag_input,
            annotations,
            project_status,
            min_len: 4,
            hits: Rc::new(Vec::new()),
            filtered: Rc::new(Vec::new()),
            selected: None,
            selection_source,
            selection_revision: 0,
            refs: Vec::new(),
            refs_scanned: false,
            code_refs: Vec::new(),
            code_refs_scanned: false,
            scroll: UniformListScrollHandle::new(),
            status: "Scanning…".into(),
            error: None,
            _subscriptions: vec![filter_sub, min_sub, tag_sub, doc_sub],
        };
        this.scan(cx);
        this
    }

    #[allow(dead_code)]
    pub fn doc_id(&self) -> u64 {
        self.doc_id
    }

    #[allow(dead_code)]
    pub fn doc_name(&self) -> &SharedString {
        &self.doc_name
    }

    fn set_min_len(&mut self, raw: &str, cx: &mut Context<Self>) {
        match raw.trim().parse::<usize>() {
            Ok(len) if (1..=256).contains(&len) => {
                if len != self.min_len {
                    self.min_len = len;
                    self.scan(cx);
                }
            }
            _ => {
                self.error = Some("Min length must be a whole number from 1 to 256".into());
                cx.notify();
            }
        }
    }

    fn scan(&mut self, cx: &mut Context<Self>) {
        let (len, format, sections, hits, generation, metadata_revision) = {
            let doc = self.doc.read(cx);
            let generation = doc.generation;
            let metadata_revision = doc.metadata_revision;
            let buffer = &doc.buffer;
            let len = buffer.len();
            let info = doc.binary_info.clone();
            let (format, mut sections) = match info {
                Some(info) => (Some(info.format), info.sections),
                None => (None, Vec::new()),
            };
            if sections.is_empty() && len > 0 {
                sections.push(binary::raw_section(len));
            }
            let hits = if len == 0 {
                Ok(Vec::new())
            } else {
                strings::scan(len, &|offset, read_len| buffer.slice(offset, read_len), self.min_len)
            };
            (len, format, sections, hits, generation, metadata_revision)
        };
        self.doc_generation = generation;
        self.doc_metadata_revision = metadata_revision;
        match hits {
            Ok(hits) => {
                self.format = format;
                self.sections = sections;
                self.hits = Rc::new(hits);
                self.selected = None;
                self.refs.clear();
                self.refs_scanned = false;
                self.code_refs.clear();
                self.code_refs_scanned = false;
                if let Some(path) = &self.doc_path {
                    let (annotations, status) = Annotations::load_checked(path);
                    self.annotations = annotations;
                    self.project_status = status;
                }
                self.error = None;
                self.apply_filter(cx);
                self.scroll.scroll_to_item(0, ScrollStrategy::Top);
                self.status = match self.project_status.warning() {
                    Some(warning) => warning.into(),
                    None => format!(
                        "{} strings (min length {}) in {}",
                        self.hits.len(),
                        self.min_len,
                        human_size(len)
                    )
                    .into(),
                };
            }
            Err(err) => {
                self.hits = Rc::new(Vec::new());
                self.filtered = Rc::new(Vec::new());
                self.error = Some(err);
            }
        }
        cx.notify();
    }

    #[allow(dead_code)]
    fn reload(&mut self, cx: &mut Context<Self>) {
        self.scan(cx);
        if self.error.is_none() {
            self.status = format!("{} · reloaded", self.status).into();
            cx.notify();
        }
    }

    fn apply_filter(&mut self, cx: &App) {
        let needle = self.filter_input.read(cx).value().to_string();
        let needle = needle.trim().to_lowercase();
        if needle.is_empty() {
            self.filtered = Rc::new((0..self.hits.len()).collect());
            return;
        }
        let filtered: Vec<usize> = self
            .hits
            .iter()
            .enumerate()
            .filter(|(_, hit)| hit_matches(hit, &needle))
            .map(|(ix, _)| ix)
            .collect();
        self.filtered = Rc::new(filtered);
    }

    fn select_hit(&mut self, hit_index: usize, cx: &mut Context<Self>) {
        self.select_hit_inner(hit_index, true, cx);
    }

    fn select_hit_inner(&mut self, hit_index: usize, publish: bool, cx: &mut Context<Self>) {
        let Some(hit) = self.hits.get(hit_index).cloned() else {
            return;
        };
        if self.selected == Some(hit_index) {
            if publish {
                self.publish_hit_selection(hit.offset, hit.length, cx);
            }
            return;
        }
        self.selected = Some(hit_index);
        self.refs.clear();
        self.refs_scanned = false;
        self.code_refs.clear();
        self.code_refs_scanned = false;
        let value_address = self.virtual_address(hit.offset);
        let mut values = vec![hit.offset];
        if value_address != hit.offset {
            values.push(value_address);
        }
        {
            let doc = self.doc.read(cx);
            let buffer = &doc.buffer;
            let len = buffer.len();
            self.refs = strings::find_pointer_refs(
                len,
                &|offset, read_len| buffer.slice(offset, read_len),
                &values,
                MAX_POINTER_SCAN,
            );
            self.refs_scanned = true;
        }
        self.status = format!(
            "{} · {} pointer reference(s) found",
            hit.value,
            self.refs.len()
        )
        .into();
        if publish {
            self.publish_hit_selection(hit.offset, hit.length, cx);
        }
        cx.notify();
    }

    fn publish_hit_selection(&self, offset: u64, length: u64, cx: &mut Context<Self>) {
        let source = self.selection_source;
        let mut state = SelectionState::default();
        let range = SelectionRange::new(
            AddressSpace::FileOffset,
            offset,
            length.max(1),
        );
        state.select_range(range, source);
        let doc = self.doc.clone();
        doc.update(cx, |doc, cx| {
            if doc.publish_selection(source, state) {
                cx.notify();
            }
        });
    }

    fn virtual_address(&self, offset: u64) -> u64 {
        for section in &self.sections {
            if offset >= section.offset && offset < section.offset.saturating_add(section.size) {
                return section.address + (offset - section.offset);
            }
        }
        offset
    }

    fn jump_to(&mut self, offset: u64, length: u64, window: &mut Window, cx: &mut Context<Self>) {
        let doc_id = self.doc_id;
        let root = self.root.clone();
        if let Some(root) = root.upgrade() {
            root.update(cx, |root, cx| {
                root.reveal_range(doc_id, offset, length, window, cx);
            });
        } else {
            self.error = Some("Workspace is unavailable".into());
            cx.notify();
        }
    }

}

fn hit_matches(hit: &StringHit, needle: &str) -> bool {
    let hex_needle = needle.strip_prefix("0x").unwrap_or(needle);
    hit.value.to_lowercase().contains(needle)
        || hit.format.label().to_lowercase().contains(needle)
        || format!("{:08x}", hit.offset).contains(hex_needle)
        || format!("{:x}", hit.offset).contains(hex_needle)
        || hit.offset.to_string().contains(needle)
        || hit
            .tags
            .iter()
            .any(|tag| tag.label().to_lowercase().contains(needle))
}

fn tag_color(tag: StringTag) -> u32 {
    match tag {
        StringTag::Url => 0x7AA2F7,
        StringTag::FilePath => 0x73DACA,
        StringTag::Guid => 0xBB9AF7,
        StringTag::IpAddress => 0xE0AF68,
        StringTag::Timestamp => 0xF7768E,
    }
}

fn format_color(format: StringFormat) -> u32 {
    match format {
        StringFormat::Ascii => theme::TEXT,
        StringFormat::Utf8 => theme::SUCCESS,
        StringFormat::Utf16Le => theme::ACCENT,
        StringFormat::Utf16Be => theme::DIRTY,
    }
}

fn truncate(value: &str, max_chars: usize) -> String {
    let mut out: String = value.chars().take(max_chars).collect();
    if value.chars().count() > max_chars {
        out.push('…');
    }
    out
}

impl EventEmitter<PanelEvent> for StringsPanel {}

impl Focusable for StringsPanel {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl BasePanel for StringsPanel {
    fn panel_name(&self) -> &'static str {
        "StringsPanel"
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
                app.set_active_panel(doc_id, PanelSlot::Strings, panel_id);
                cx.notify();
            });
        }
    }

    fn on_removed(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let panel_id = PanelId::from(cx.entity().entity_id());
        let doc_id = self.doc_id;
        self.app.update(cx, |app, cx| {
            app.clear_active_panel(doc_id, PanelSlot::Strings, panel_id);
            cx.notify();
        });
    }
}

impl Panel for StringsPanel {
    fn tab_name(&self, _: &App) -> Option<SharedString> {
        Some(format!("strings: {}", self.doc_name).into())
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
                    .child("STR"),
            )
            .child(self.doc_name.clone())
    }

    fn inner_padding(&self, _: &App) -> bool {
        false
    }
}

mod actions;
mod details;
mod render;
#[cfg(test)]
mod tests;
