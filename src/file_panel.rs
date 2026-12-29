//! The hex editor tab: a virtualized, keyboard-driven hex/ASCII view backed by
//! a [`DocumentBuffer`].

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;

use gpui_kit::base::{ElementExt as _, Scrollbar, ScrollbarHandle, ScrollbarMode};
use gpui_kit::component::dock::{BasePanel, Panel, PanelEvent, PanelId};
use gpui_kit::component::{ActiveTheme as _, StyledExt as _, h_flex};
use gpui_kit::*;

use crate::app_model::{AppModel, PanelSlot};
use crate::document::Document;
use crate::selection::{
    AddressSpace, DocumentLocation, SelectionRange, SelectionState, next_selection_source,
};
use crate::theme;
use crate::workspace_view::Workspace;

const ROW_HEIGHT: f32 = 24.0;
const HEADER_HEIGHT: f32 = 28.0;
/// Resolution of the document overview bitmap rendered beside the scrollbar.
const OVERVIEW_PIXELS_W: usize = 32;
const OVERVIEW_PIXELS_H: usize = 256;
/// Width of the overview strip. The right margin leaves room for the 16px
/// GPUI scrollbar that overlays this column.
const OVERVIEW_DISPLAY_WIDTH: f32 = 40.0;
const SCROLLBAR_GUTTER: f32 = 16.0;

/// Row width and byte grouping of the hex grid.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum HexLayout {
    Bytes8,
    #[default]
    Bytes16,
    Bytes32,
}

impl HexLayout {
    pub const ALL: [HexLayout; 3] = [HexLayout::Bytes8, HexLayout::Bytes16, HexLayout::Bytes32];

    pub fn bytes_per_row(self) -> u64 {
        match self {
            HexLayout::Bytes8 => 8,
            HexLayout::Bytes16 => 16,
            HexLayout::Bytes32 => 32,
        }
    }

    /// A visual gap is drawn before every multiple of this many columns.
    pub fn group_size(self) -> u64 {
        match self {
            HexLayout::Bytes8 => 4,
            HexLayout::Bytes16 => 8,
            HexLayout::Bytes32 => 8,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            HexLayout::Bytes8 => "8",
            HexLayout::Bytes16 => "16",
            HexLayout::Bytes32 => "32",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            HexLayout::Bytes8 => "8 bytes per row, 4-byte groups",
            HexLayout::Bytes16 => "16 bytes per row, 8-byte groups",
            HexLayout::Bytes32 => "32 bytes per row, 8-byte groups",
        }
    }

    fn offset_width(self) -> f32 {
        match self {
            HexLayout::Bytes8 => 84.0,
            HexLayout::Bytes16 => 92.0,
            HexLayout::Bytes32 => 74.0,
        }
    }

    fn hex_cell_width(self) -> f32 {
        match self {
            HexLayout::Bytes8 | HexLayout::Bytes16 => 25.0,
            HexLayout::Bytes32 => 14.0,
        }
    }

    fn group_gap(self) -> f32 {
        match self {
            HexLayout::Bytes8 => 8.0,
            HexLayout::Bytes16 => 10.0,
            HexLayout::Bytes32 => 5.0,
        }
    }

    fn ascii_cell_width(self) -> f32 {
        match self {
            HexLayout::Bytes8 | HexLayout::Bytes16 => 13.0,
            HexLayout::Bytes32 => 6.0,
        }
    }

    fn ascii_pad(self) -> f32 {
        match self {
            HexLayout::Bytes8 | HexLayout::Bytes16 => 14.0,
            HexLayout::Bytes32 => 10.0,
        }
    }

    fn font_size(self) -> f32 {
        match self {
            HexLayout::Bytes8 | HexLayout::Bytes16 => 13.0,
            HexLayout::Bytes32 => 10.0,
        }
    }

    fn header_font_size(self) -> f32 {
        match self {
            HexLayout::Bytes8 | HexLayout::Bytes16 => 11.0,
            HexLayout::Bytes32 => 9.0,
        }
    }
}

/// Scrollbar adapter between pixel offsets and the virtualized row index.
#[derive(Clone)]
struct HexScrollHandle {
    state: Rc<RefCell<HexScrollState>>,
}

#[derive(Default)]
struct HexScrollState {
    offset_y: f32,
    pending_y: Option<f32>,
    viewport_height: f32,
    content_height: f32,
}

impl HexScrollHandle {
    fn new() -> Self {
        Self {
            state: Rc::new(RefCell::new(HexScrollState::default())),
        }
    }

    /// Row index requested by a scrollbar drag since the last render.
    fn take_pending_row(&self, row_height: f32, max_scroll_row: u64) -> Option<u64> {
        let mut state = self.state.borrow_mut();
        let pending = state.pending_y.take()?;
        state.offset_y = pending;
        let max_offset = (state.content_height - state.viewport_height).max(0.0);
        let row = if max_offset > 0.0 && -pending >= max_offset - 0.5 {
            max_scroll_row
        } else {
            (((-pending) / row_height).round().max(0.0) as u64).min(max_scroll_row)
        };
        Some(row)
    }

    fn sync(&self, offset_y: f32, viewport_height: f32, content_height: f32) {
        let mut state = self.state.borrow_mut();
        state.offset_y = offset_y;
        state.viewport_height = viewport_height;
        state.content_height = content_height;
        state.pending_y = None;
    }
}

impl ScrollbarHandle for HexScrollHandle {
    fn viewport_bounds(&self) -> Bounds<Pixels> {
        let height = self.state.borrow().viewport_height;
        Bounds::new(point(px(0.), px(0.)), size(px(10.0), px(height)))
    }

    fn offset(&self) -> Point<Pixels> {
        point(px(0.), px(self.state.borrow().offset_y))
    }

    fn set_offset(&self, offset: Point<Pixels>) {
        let y = f32::from(offset.y);
        let mut state = self.state.borrow_mut();
        if (state.offset_y - y).abs() > 0.01 || state.pending_y.is_some() {
            state.offset_y = y;
            state.pending_y = Some(y);
        }
    }

    fn content_size(&self) -> Size<Pixels> {
        size(px(10.0), px(self.state.borrow().content_height))
    }
}

/// Which column receives typed input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FocusCol {
    Hex,
    Ascii,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndianTab {
    Little,
    Big,
}

pub struct FilePanel {
    pub id: u64,
    app: WeakEntity<AppModel>,
    workspace: WeakEntity<Workspace>,
    focus_handle: FocusHandle,
    /// Shared document state owned by the workspace.
    doc: Entity<Document>,
    /// Lightweight cached document metadata kept in sync via `doc`.
    name: SharedString,
    path: Option<PathBuf>,
    dirty: bool,
    len: u64,
    pub cursor: u64,
    pub anchor: Option<u64>,
    pub scroll_row: u64,
    pub focus_col: FocusCol,
    /// First nibble of a two-digit hex edit on the current byte.
    nibble: Option<u8>,
    layout: HexLayout,
    scrollbar: HexScrollHandle,
    view_height: f32,
    /// Cached narrow bitmap overview of the whole document.
    overview: Option<Arc<RenderImage>>,
    /// Window-space bounds of the overview strip, captured during prepaint.
    overview_bounds: Option<Bounds<Pixels>>,
    /// True while the pointer is dragging on the overview strip.
    overview_dragging: bool,
    pub cursor_endian: EndianTab,
    /// Identity used when publishing shared selections.
    selection_source: u64,
    /// Document selection revision reflected in `shared_highlights`.
    selection_revision: u64,
    /// Content generation the cached byte-derived overview was rendered for.
    content_generation: u64,
    /// Ranges published by any view, converted to file-offset spans.
    shared_highlights: Rc<Vec<(u64, u64)>>,
    _doc_subscription: Subscription,
}

impl FilePanel {
    pub fn new(
        id: u64,
        doc: Entity<Document>,
        layout: HexLayout,
        app: WeakEntity<AppModel>,
        workspace: WeakEntity<Workspace>,
        cx: &mut Context<Self>,
    ) -> Self {
        let doc_subscription = cx.observe(&doc, |this, doc, cx| {
            let (name, path, dirty, len, generation, revision, highlights, primary, source) = {
                let doc = doc.read(cx);
                let highlights = doc
                    .selection_ranges_in(AddressSpace::FileOffset)
                    .into_iter()
                    .map(|range| (range.start, range.end()))
                    .collect();
                let primary = doc
                    .primary_selection_in(AddressSpace::FileOffset)
                    .map(|location| location.value);
                (
                    doc.name.clone(),
                    doc.path.clone(),
                    doc.buffer.is_dirty(),
                    doc.buffer.len(),
                    doc.generation,
                    doc.selection_revision,
                    highlights,
                    primary,
                    doc.selection_source,
                )
            };
            this.name = name;
            this.path = path;
            this.dirty = dirty;
            this.len = len;
            // Selection-only updates must not discard the rendered overview
            // or touch byte-derived caches.
            if this.content_generation != generation {
                this.content_generation = generation;
                this.overview = None;
            }
            if this.selection_revision != revision {
                this.selection_revision = revision;
                this.shared_highlights = Rc::new(highlights);
                if source != Some(this.selection_source) && this.len > 0 {
                    if let Some(offset) = primary {
                        let offset = offset.min(this.len - 1);
                        this.cursor = offset;
                        this.anchor = None;
                        this.nibble = None;
                        this.ensure_cursor_visible();
                    }
                }
            }
            cx.notify();
        });
        let selection_source = next_selection_source();
        let (name, path, dirty, len, generation) = {
            let doc = doc.read(cx);
            (
                doc.name.clone(),
                doc.path.clone(),
                doc.buffer.is_dirty(),
                doc.buffer.len(),
                doc.generation,
            )
        };
        Self {
            id,
            app,
            workspace,
            focus_handle: cx.focus_handle(),
            doc,
            name,
            path,
            dirty,
            len,
            cursor: 0,
            anchor: None,
            scroll_row: 0,
            focus_col: FocusCol::Hex,
            nibble: None,
            layout,
            scrollbar: HexScrollHandle::new(),
            view_height: 640.0,
            overview: None,
            overview_bounds: None,
            overview_dragging: false,
            cursor_endian: EndianTab::Little,
            selection_source,
            selection_revision: 0,
            content_generation: generation,
            shared_highlights: Rc::new(Vec::new()),
            _doc_subscription: doc_subscription,
        }
    }

    /// The shared document this view edits.
    pub fn document(&self) -> &Entity<Document> {
        &self.doc
    }

    pub fn doc_id(&self) -> u64 {
        self.id
    }

    pub fn path(&self) -> Option<&PathBuf> {
        self.path.as_ref()
    }

    pub fn layout(&self) -> HexLayout {
        self.layout
    }

    pub fn set_layout(&mut self, layout: HexLayout, cx: &mut Context<Self>) {
        if self.layout == layout {
            return;
        }
        let old_bpr = self.bytes_per_row();
        let visible = self.visible_rows();
        let cursor_row = self.cursor / old_bpr;
        let cursor_was_visible =
            cursor_row >= self.scroll_row && cursor_row < self.scroll_row.saturating_add(visible);
        let top_byte = self.scroll_row.saturating_mul(old_bpr);

        self.layout = layout;
        let bpr = self.bytes_per_row();
        self.scroll_row = (top_byte / bpr).min(self.max_scroll_row());
        self.cursor = self.cursor.min(self.max_cursor());
        if let Some(anchor) = self.anchor {
            self.anchor = if self.len == 0 {
                None
            } else {
                Some(anchor.min(self.max_cursor()))
            };
        }
        self.nibble = None;
        if cursor_was_visible {
            self.ensure_cursor_visible();
        }
        self.publish(cx);
        cx.notify();
    }

    fn bytes_per_row(&self) -> u64 {
        self.layout.bytes_per_row()
    }

    /// Normalized selection as `(start, end)` with `end` exclusive.
    pub fn selection(&self) -> Option<(u64, u64)> {
        let anchor = self.anchor?;
        if self.len == 0 || anchor == self.cursor {
            return None;
        }
        let len = self.len;
        let a = anchor.min(len - 1);
        let c = self.cursor.min(len - 1);
        Some((a.min(c), a.max(c) + 1))
    }

    /// Push view cursor/selection metadata into the shared workspace model and
    /// publish the selection in the shared document model.
    pub fn publish(&self, cx: &mut Context<Self>) {
        let Some(app) = self.app.upgrade() else {
            return;
        };
        let id = self.id;
        let cursor = self.cursor;
        let selection = self.selection();
        let owned_bytes = self.doc.read(cx).buffer.owned_bytes();
        let meta = self.doc.read(cx).meta();
        app.update(cx, |app, cx| {
            app.update_workspace_document(meta);
            app.update_workspace_view(id, cursor, selection, owned_bytes);
            cx.notify();
        });

        let source = self.selection_source;
        let len = self.len;
        let mut state = SelectionState::default();
        match selection {
            Some((start, end)) if end > start => {
                state.select_range(
                    SelectionRange::new(AddressSpace::FileOffset, start, end - start),
                    source,
                );
            }
            _ if cursor < len => {
                state.select_range(
                    SelectionRange::new(AddressSpace::FileOffset, cursor, 1),
                    source,
                );
            }
            _ => {
                state.select_point(DocumentLocation::file_offset(cursor), source);
            }
        }
        let doc = self.doc.clone();
        doc.update(cx, |doc, cx| {
            if doc.publish_selection(source, state) {
                cx.notify();
            }
        });
    }

    fn visible_rows(&self) -> u64 {
        let body = (self.view_height - HEADER_HEIGHT).max(ROW_HEIGHT);
        ((body / ROW_HEIGHT).floor() as u64).max(1)
    }

    fn total_rows(&self) -> u64 {
        self.len.div_ceil(self.bytes_per_row()).max(1)
    }

    fn max_scroll_row(&self) -> u64 {
        self.total_rows().saturating_sub(self.visible_rows())
    }

    fn max_cursor(&self) -> u64 {
        self.len.saturating_sub(1)
    }

    fn clamp_state(&mut self) {
        let max_cursor = self.max_cursor();
        self.cursor = self.cursor.min(max_cursor);
        if let Some(anchor) = self.anchor {
            self.anchor = if self.len == 0 {
                None
            } else {
                Some(anchor.min(max_cursor))
            };
        }
        self.scroll_row = self.scroll_row.min(self.max_scroll_row());
        self.ensure_cursor_visible();
    }

    fn ensure_cursor_visible(&mut self) {
        let visible = self.visible_rows();
        let bpr = self.bytes_per_row();
        let cursor_row = self.cursor / bpr;
        if cursor_row < self.scroll_row {
            self.scroll_row = cursor_row;
        } else if cursor_row >= self.scroll_row.saturating_add(visible) {
            self.scroll_row = cursor_row + 1 - visible;
        }
        self.scroll_row = self.scroll_row.min(self.max_scroll_row());
    }

    fn scroll_by(&mut self, rows: i64) {
        let current = self.scroll_row as i64;
        let next = (current + rows).clamp(0, self.max_scroll_row() as i64);
        self.scroll_row = next as u64;
    }

    fn move_cursor(&mut self, target: u64, extend: bool, cx: &mut Context<Self>) {
        let target = target.min(self.max_cursor());
        if extend {
            if self.anchor.is_none() && !self.len == 0 {
                self.anchor = Some(self.cursor);
            }
        } else {
            self.anchor = None;
        }
        self.cursor = target;
        self.nibble = None;
        self.ensure_cursor_visible();
        self.publish(cx);
        cx.notify();
    }

    fn move_delta(&mut self, delta: i64, extend: bool, cx: &mut Context<Self>) {
        let target = (self.cursor as i64 + delta).clamp(0, self.max_cursor() as i64) as u64;
        self.move_cursor(target, extend, cx);
    }

    fn set_focus_col(&mut self, col: FocusCol, cx: &mut Context<Self>) {
        if self.focus_col != col {
            self.focus_col = col;
            self.nibble = None;
            self.publish(cx);
            cx.notify();
        }
    }

    fn click_byte(
        &mut self,
        offset: u64,
        col: FocusCol,
        extend: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        window.focus(&self.focus_handle, cx);
        let offset = offset.min(self.max_cursor());
        if extend {
            if self.anchor.is_none() && !self.len == 0 {
                self.anchor = Some(self.cursor);
            }
        } else {
            self.anchor = None;
        }
        self.cursor = offset;
        self.focus_col = col;
        self.nibble = None;
        self.ensure_cursor_visible();
        self.publish(cx);
        cx.notify();
    }

    /// Jump to an absolute offset. Empty buffers reject every offset.
    /// Build the narrow bitmap outline of the document if it is missing.
    /// Each pixel averages a slice of the file in row-major order, matching
    /// the Byte Map's value mode but only `OVERVIEW_PIXELS_W` columns wide.
    fn ensure_overview(&mut self, cx: &mut Context<Self>) {
        if self.overview.is_some() || self.len == 0 {
            return;
        }
        let image = {
            let doc = self.doc.read(cx);
            build_overview_image(&doc.buffer)
        };
        self.overview = image.map(Arc::new);
    }

    /// Jump the viewport (and cursor) to the file position under a click on
    /// the overview strip. `ratio` is the vertical position within the strip.
    fn jump_overview(&mut self, ratio: f32, window: &mut Window, cx: &mut Context<Self>) {
        if self.len == 0 {
            return;
        }
        let total_rows = self.total_rows();
        let visible = self.visible_rows();
        let target_row = ((ratio.clamp(0.0, 1.0) * total_rows as f32).floor() as u64)
            .min(total_rows.saturating_sub(1));
        self.scroll_row = target_row
            .saturating_sub(visible / 2)
            .min(self.max_scroll_row());
        let bpr = self.bytes_per_row();
        self.cursor = target_row.saturating_mul(bpr).min(self.max_cursor());
        self.anchor = None;
        self.nibble = None;
        self.focus_col = FocusCol::Hex;
        window.focus(&self.focus_handle, cx);
        self.publish(cx);
        cx.notify();
    }

    fn overview_ratio(&self, position: Point<Pixels>) -> Option<f32> {
        let bounds = self.overview_bounds?;
        let height = f32::from(bounds.size.height);
        if height <= 0.0 {
            return None;
        }
        Some(((f32::from(position.y) - f32::from(bounds.origin.y)) / height).clamp(0.0, 1.0))
    }

    fn click_overview(&mut self, ev: &MouseDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        self.overview_dragging = true;
        let Some(ratio) = self.overview_ratio(ev.position) else {
            return;
        };
        self.jump_overview(ratio, window, cx);
    }

    fn drag_overview(&mut self, ev: &MouseMoveEvent, window: &mut Window, cx: &mut Context<Self>) {
        if !self.overview_dragging {
            return;
        }
        if !ev.dragging() {
            self.overview_dragging = false;
            return;
        }
        let Some(ratio) = self.overview_ratio(ev.position) else {
            return;
        };
        self.jump_overview(ratio, window, cx);
        cx.stop_propagation();
    }

    fn stop_overview_drag(&mut self) {
        self.overview_dragging = false;
    }

    fn render_overview(&self, cx: &mut Context<Self>) -> gpui::AnyElement {
        let Some(image) = self.overview.clone() else {
            return div()
                .w(px(OVERVIEW_DISPLAY_WIDTH))
                .h_full()
                .flex_shrink_0()
                .into_any_element();
        };
        let total_rows = self.total_rows().max(1) as f32;
        let visible_rows = self.visible_rows() as f32;
        let visible_ratio = (visible_rows / total_rows).clamp(0.0, 1.0);
        let top_ratio = (self.scroll_row as f32 / total_rows).clamp(0.0, 1.0 - visible_ratio);
        let this = cx.entity().downgrade();
        div()
            .w(px(OVERVIEW_DISPLAY_WIDTH))
            .h_full()
            .flex_shrink_0()
            .mr(px(SCROLLBAR_GUTTER))
            .border_l_1()
            .border_color(rgb(theme::HEX_BORDER))
            .child(
                div()
                    .id("hex-overview")
                    .relative()
                    .w_full()
                    .h_full()
                    .overflow_hidden()
                    .on_prepaint(move |bounds, _window, cx| {
                        let _ = this.update(cx, |panel, _| {
                            panel.overview_bounds = Some(bounds);
                        });
                    })
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(Self::click_overview),
                    )
                    .on_mouse_move(cx.listener(Self::drag_overview))
                    .on_mouse_up(
                        MouseButton::Left,
                        cx.listener(|this, _ev: &MouseUpEvent, _window, _cx| {
                            this.stop_overview_drag();
                        }),
                    )
                    .on_mouse_up_out(
                        MouseButton::Left,
                        cx.listener(|this, _ev: &MouseUpEvent, _window, _cx| {
                            this.stop_overview_drag();
                        }),
                    )
                    .child(
                        img(ImageSource::Render(image))
                            .w_full()
                            .h_full()
                            .object_fit(ObjectFit::Fill),
                    )
                    .child(
                        div()
                            .absolute()
                            .left_0()
                            .right_0()
                            .top(relative(top_ratio))
                            .h(relative(visible_ratio))
                            .min_h(px(4.0))
                            .bg(rgba(0x7AA2F733))
                            .border_1()
                            .border_color(rgba(0x7AA2F7CC)),
                    ),
            )
            .into_any_element()
    }

    /// Human-readable address for the cursor (VA/RVA/section) when the
    /// document is a recognised binary format.
    pub fn cursor_address_text(&self, cx: &App) -> Option<String> {
        let info = self.doc.read(cx).binary_info.clone()?;
        let described = info.describe_offset_with_base(self.cursor, None)?;
        let mut parts = Vec::new();
        if let Some(va) = described.va {
            parts.push(format!("VA {va:#x}"));
        }
        if let Some(rva) = described.rva {
            parts.push(format!("RVA {rva:#x}"));
        }
        if let Some(section) = described.section {
            parts.push(section);
        }
        (!parts.is_empty()).then(|| parts.join(" · "))
    }

    /// Resolve a go-to input: a plain file offset, `va:`, `rva:`, `file:`,
    /// a symbol/import name, or a `func:`/`fn:`/`method:` function name.
    pub fn resolve_goto(&self, cx: &App, raw: &str) -> Result<u64, String> {
        let info = self.doc.read(cx).binary_info.clone();
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("Enter an offset, address (va:/rva:) or symbol/function name".into());
        }
        let (spec, rest) = match trimmed.split_once(':') {
            Some((prefix, value))
                if matches!(
                    prefix.to_ascii_lowercase().as_str(),
                    "va"
                        | "v"
                        | "rva"
                        | "r"
                        | "file"
                        | "f"
                        | "off"
                        | "offset"
                        | "func"
                        | "fn"
                        | "method"
                        | "sym"
                        | "symbol"
                ) =>
            {
                (Some(prefix.to_ascii_lowercase()), value.trim())
            }
            _ => (None, trimmed),
        };
        match spec.as_deref() {
            Some("file" | "f" | "off" | "offset") => crate::util::parse_offset(rest),
            Some("va" | "v") => {
                let info = info
                    .as_ref()
                    .ok_or_else(|| "No recognised binary format for VA lookup".to_string())?;
                let value = crate::util::parse_offset(rest)?;
                info.describe_address(value)
                    .offset
                    .ok_or_else(|| format!("VA {value:#x} is not inside a mapped section"))
            }
            Some("rva" | "r") => {
                let info = info
                    .as_ref()
                    .ok_or_else(|| "No recognised binary format for RVA lookup".to_string())?;
                let value = crate::util::parse_offset(rest)?;
                info.address_to_offset(value)
                    .ok_or_else(|| format!("RVA {value:#x} is not inside a mapped section"))
            }
            Some("func" | "fn" | "method") => {
                let info = info
                    .as_ref()
                    .ok_or_else(|| "No recognised binary format for function lookup".to_string())?;
                resolve_code_name(info, rest, true)?
                    .ok_or_else(|| format!("No function matches '{rest}'"))
            }
            Some("sym" | "symbol") => {
                let info = info
                    .as_ref()
                    .ok_or_else(|| "No recognised binary format for symbol lookup".to_string())?;
                resolve_code_name(info, rest, false)?
                    .ok_or_else(|| format!("No symbol matches '{rest}'"))
            }
            _ => match crate::util::parse_offset(trimmed) {
                Ok(offset) => Ok(offset),
                Err(parse_err) => {
                    let Some(info) = info.as_ref() else {
                        return Err(parse_err);
                    };
                    resolve_code_name(info, trimmed, false)?.ok_or_else(|| {
                        format!("{parse_err} (and no symbol or function matches '{trimmed}')")
                    })
                }
            },
        }
    }

    pub fn goto_offset(&mut self, offset: u64, cx: &mut Context<Self>) -> Result<(), String> {
        if self.len == 0 {
            return Err("The file is empty; there is no offset to jump to".to_string());
        }
        if offset >= self.len {
            return Err(format!(
                "Offset {} is past the end of the file (last offset {})",
                crate::util::hex_offset(offset),
                crate::util::hex_offset(self.len - 1)
            ));
        }
        self.anchor = None;
        self.cursor = offset;
        self.nibble = None;
        self.ensure_cursor_visible();
        self.publish(cx);
        cx.notify();
        Ok(())
    }

    /// Select a byte range (start + length), used when jumping from the
    /// Strings explorer. The range is normalized and clamped to the buffer.
    pub fn select_range(&mut self, start: u64, length: u64, cx: &mut Context<Self>) {
        let len = self.len;
        if len == 0 {
            return;
        }
        let start = start.min(len - 1);
        let end = start
            .saturating_add(length.max(1).saturating_sub(1))
            .min(len - 1);
        self.cursor = start;
        self.anchor = (end > start).then_some(end);
        self.nibble = None;
        self.ensure_cursor_visible();
        self.publish(cx);
        cx.notify();
    }

    /// Search for the next occurrence of any needle from the cursor, wrapping
    /// around the document. Selects the match and returns `(offset, length)`.
    pub fn find_needles(&mut self, needles: &[Vec<u8>], cx: &mut Context<Self>) -> Option<(u64, usize)> {
        let from = self
            .selection()
            .map(|(_, end)| end)
            .unwrap_or_else(|| self.cursor.saturating_add(1))
            .min(self.len);
        let found = {
            let doc = self.doc.read(cx);
            crate::search::find_next(&doc.buffer, needles, from)
        };
        let (start, length) = found?;
        let len = self.len;
        let end = start.saturating_add(length as u64).min(len);
        self.cursor = start;
        self.anchor = (end > start + 1).then_some(end - 1);
        self.nibble = None;
        self.ensure_cursor_visible();
        self.publish(cx);
        cx.notify();
        Some((start, length))
    }

    /// Overwrite a byte range as a single undoable edit.
    pub fn overwrite_range(
        &mut self,
        offset: u64,
        data: &[u8],
        cx: &mut Context<Self>,
    ) -> Result<usize, String> {
        let doc = self.doc.clone();
        let changed = doc
            .update(cx, |doc, cx| {
                let result = doc.edit(|buffer| buffer.overwrite(offset, data));
                if result.is_ok() {
                    cx.notify();
                }
                result
            })
            .map_err(|err| err.to_string())?;
        self.anchor = None;
        self.nibble = None;
        self.clamp_state();
        self.publish(cx);
        cx.notify();
        Ok(if changed { data.len() } else { 0 })
    }

    /// Find the next occurrence of `needle`, wrapping around the file. A hit
    /// selects every matched byte with the cursor on the first one.
    pub fn find_pattern(&mut self, needle: &[u8], cx: &mut Context<Self>) -> bool {
        let len = self.len;
        if needle.is_empty() || needle.len() as u64 > len {
            return false;
        }
        let from = self
            .selection()
            .map(|(_, end)| end)
            .unwrap_or_else(|| self.cursor.saturating_add(1))
            .min(len);
        let hit = {
            let doc = self.doc.read(cx);
            doc.buffer.find(needle, from).or_else(|| {
                if from == 0 {
                    None
                } else {
                    doc.buffer.find(needle, 0).filter(|&at| at < from)
                }
            })
        };
        let Some(start) = hit else {
            return false;
        };
        let end = start + needle.len() as u64;
        self.anchor = Some(end - 1);
        self.cursor = start;
        self.nibble = None;
        self.scroll_row = start / self.bytes_per_row();
        self.ensure_cursor_visible();
        self.publish(cx);
        cx.notify();
        true
    }

    /// Insert a zero byte at the cursor (or at offset 0 in an empty file).
    pub fn insert_zero(&mut self, cx: &mut Context<Self>) -> Result<(), String> {
        let offset = if self.len == 0 {
            0
        } else {
            self.cursor
        };
        let doc = self.doc.clone();
        doc.update(cx, |doc, cx| {
            let _ = doc.edit(|buffer| buffer.insert(offset, &[0]));
            cx.notify();
        });
        self.cursor = offset;
        self.anchor = None;
        self.nibble = None;
        self.clamp_state();
        self.publish(cx);
        cx.notify();
        Ok(())
    }

    /// Delete the byte at the cursor.
    pub fn delete_at_cursor(&mut self, cx: &mut Context<Self>) -> Result<bool, String> {
        if self.len == 0 {
            return Ok(false);
        }
        let offset = self.cursor;
        let doc = self.doc.clone();
        doc.update(cx, |doc, cx| {
            let _ = doc.edit(|buffer| buffer.delete(offset, 1));
            cx.notify();
        });
        self.anchor = None;
        self.nibble = None;
        self.clamp_state();
        self.publish(cx);
        cx.notify();
        Ok(true)
    }

    pub fn undo(&mut self, cx: &mut Context<Self>) -> bool {
        let doc = self.doc.clone();
        if !doc.update(cx, |doc, cx| {
            let changed = doc.edit(|buffer| buffer.undo());
            if changed {
                cx.notify();
            }
            changed
        }) {
            return false;
        }
        self.anchor = None;
        self.nibble = None;
        self.clamp_state();
        self.publish(cx);
        cx.notify();
        true
    }

    pub fn redo(&mut self, cx: &mut Context<Self>) -> bool {
        let doc = self.doc.clone();
        if !doc.update(cx, |doc, cx| {
            let changed = doc.edit(|buffer| buffer.redo());
            if changed {
                cx.notify();
            }
            changed
        }) {
            return false;
        }
        self.anchor = None;
        self.nibble = None;
        self.clamp_state();
        self.publish(cx);
        cx.notify();
        true
    }

    /// Save to `path`, then update the display name and dirty state.
    pub fn save_to(&mut self, path: PathBuf, cx: &mut Context<Self>) -> Result<u64, String> {
        let doc = self.doc.clone();
        let written = doc.update(cx, |doc, cx| {
            let result = doc.save_to(path);
            if result.is_ok() {
                cx.notify();
            }
            result
        })?;
        let doc = self.doc.read(cx);
        self.name = doc.name.clone();
        self.path = doc.path.clone();
        self.dirty = doc.buffer.is_dirty();
        self.len = doc.buffer.len();
        self.publish(cx);
        cx.notify();
        Ok(written)
    }

    fn type_hex_digit(&mut self, digit: u8, cx: &mut Context<Self>) {
        let mut inserted = false;
        let mut wrote = false;
        let cursor = self.cursor;
        let pending_nibble = self.nibble;
        let doc = self.doc.clone();
        doc.update(cx, |doc, cx| {
            let (inserted_now, wrote_now) = doc.edit(|buffer| {
                if buffer.len() == 0 {
                    let value = digit << 4;
                    return (buffer.insert(0, &[value]).is_ok(), false);
                }
                let current = buffer.read_byte(cursor).unwrap_or(0);
                if let Some(high) = pending_nibble {
                    let value = (high << 4) | digit;
                    (false, buffer.write_byte(cursor, value).is_ok())
                } else {
                    let value = (current & 0x0F) | (digit << 4);
                    (false, buffer.write_byte(cursor, value).is_ok())
                }
            });
            inserted = inserted_now;
            wrote = wrote_now;
            cx.notify();
        });
        if inserted {
            self.cursor = 0;
            self.anchor = None;
            self.nibble = Some(digit);
        } else if wrote {
            if let Some(high) = self.nibble.take() {
                let _ = high;
                self.anchor = None;
                self.cursor = (self.cursor + 1).min(self.max_cursor());
            } else {
                self.anchor = None;
                self.nibble = Some(digit);
            }
        }
        self.ensure_cursor_visible();
        self.publish(cx);
        cx.notify();
    }

    fn type_ascii(&mut self, byte: u8, cx: &mut Context<Self>) {
        let cursor = self.cursor;
        let len = self.len;
        let mut inserted = false;
        let mut wrote = false;
        let doc = self.doc.clone();
        doc.update(cx, |doc, cx| {
            let (inserted_now, wrote_now) = doc.edit(|buffer| {
                if len == 0 {
                    (buffer.insert(0, &[byte]).is_ok(), false)
                } else {
                    (false, buffer.write_byte(cursor, byte).is_ok())
                }
            });
            inserted = inserted_now;
            wrote = wrote_now;
            cx.notify();
        });
        if inserted {
            self.cursor = 0;
            self.anchor = None;
        } else if wrote {
            self.anchor = None;
            self.cursor = (self.cursor + 1).min(self.max_cursor());
        }
        self.nibble = None;
        self.ensure_cursor_visible();
        self.publish(cx);
        cx.notify();
    }

    fn on_key_down(&mut self, ev: &KeyDownEvent, _window: &mut Window, cx: &mut Context<Self>) {
        let key = ev.keystroke.key.as_str();
        let lower = key.to_ascii_lowercase();
        let mods = ev.keystroke.modifiers;
        let extend = mods.shift;

        // Ctrl+Home / Ctrl+End jump to the document extremes; Ctrl+Left/Right
        // jump by 256 bytes. Other modified keys are left to global actions.
        if mods.control || mods.platform {
            match lower.as_str() {
                "home" => self.move_cursor(0, extend, cx),
                "end" => self.move_cursor(self.max_cursor(), extend, cx),
                "left" | "right" if !mods.alt => {
                    let step = if lower == "left" { -256 } else { 256 };
                    self.move_delta(step, extend, cx);
                }
                _ => {}
            }
            return;
        }
        if mods.alt {
            return;
        }

        let bpr = self.bytes_per_row() as i64;
        match lower.as_str() {
            "left" => {
                if !extend {
                    if let Some((start, _)) = self.selection() {
                        self.move_cursor(start, false, cx);
                        return;
                    }
                }
                self.move_delta(-1, extend, cx);
            }
            "right" => {
                if !extend {
                    if let Some((_, end)) = self.selection() {
                        self.move_cursor(end.saturating_sub(1), false, cx);
                        return;
                    }
                }
                self.move_delta(1, extend, cx);
            }
            "up" => self.move_delta(-bpr, extend, cx),
            "down" => self.move_delta(bpr, extend, cx),
            "pageup" => {
                let rows = self.visible_rows().max(1) as i64;
                self.move_delta(-(rows * bpr), extend, cx);
            }
            "pagedown" => {
                let rows = self.visible_rows().max(1) as i64;
                self.move_delta(rows * bpr, extend, cx);
            }
            "home" => {
                let row_start = (self.cursor / bpr as u64) * bpr as u64;
                self.move_cursor(row_start, extend, cx);
            }
            "end" => {
                let row_start = (self.cursor / bpr as u64) * bpr as u64;
                self.move_cursor(
                    (row_start + bpr as u64 - 1).min(self.max_cursor()),
                    extend,
                    cx,
                );
            }
            "tab" => {
                let next = match self.focus_col {
                    FocusCol::Hex => FocusCol::Ascii,
                    FocusCol::Ascii => FocusCol::Hex,
                };
                self.set_focus_col(next, cx);
            }
            "escape" => {
                self.anchor = None;
                self.nibble = None;
                self.publish(cx);
                cx.notify();
            }
            "backspace" => {
                if self.nibble.take().is_some() {
                    self.publish(cx);
                    cx.notify();
                } else {
                    self.move_delta(-1, false, cx);
                }
            }
            "delete" => {
                if let Err(err) = self.delete_at_cursor(cx) {
                    let _ = err;
                }
            }
            "insert" => {
                let _ = self.insert_zero(cx);
            }
            "space" if self.focus_col == FocusCol::Ascii => self.type_ascii(b' ', cx),
            _ => {
                let typed = ev
                    .keystroke
                    .key_char
                    .as_deref()
                    .filter(|s| s.chars().count() == 1)
                    .unwrap_or(key);
                let mut chars = typed.chars();
                if let (Some(ch), None) = (chars.next(), chars.next()) {
                    match self.focus_col {
                        FocusCol::Hex => {
                            if let Some(digit) = ch.to_digit(16) {
                                self.type_hex_digit(digit as u8, cx);
                            }
                        }
                        FocusCol::Ascii => {
                            if ch.is_ascii() && !ch.is_ascii_control() {
                                self.type_ascii(ch as u8, cx);
                            }
                        }
                    }
                }
            }
        }
    }

    fn render_header(&self) -> gpui::AnyElement {
        let layout = self.layout;
        let bpr = layout.bytes_per_row();
        let group = layout.group_size();
        let mut row = div()
            .flex()
            .flex_row()
            .items_center()
            .h(px(HEADER_HEIGHT))
            .w_full()
            .bg(rgb(theme::HEX_HEADER_BG))
            .border_b_1()
            .border_color(rgb(theme::HEX_BORDER))
            .text_size(px(layout.header_font_size()))
            .font_semibold()
            .text_color(rgb(theme::HEADER_TEXT));

        row = row.child(
            div()
                .w(px(layout.offset_width()))
                .flex_shrink_0()
                .pr(px(10.0))
                .flex()
                .justify_end()
                .child("OFFSET"),
        );
        for col in 0..bpr {
            if col > 0 && col % group == 0 {
                row = row.child(div().w(px(layout.group_gap())).flex_shrink_0());
            }
            row = row.child(
                div()
                    .w(px(layout.hex_cell_width()))
                    .flex_shrink_0()
                    .flex()
                    .justify_center()
                    .child(format!("{col:02X}")),
            );
        }
        row = row.child(
            div()
                .w(px(layout.ascii_pad()))
                .flex_shrink_0()
                .h_full()
                .border_l_1()
                .border_color(rgb(theme::HEX_BORDER)),
        );
        row = row.child(
            div()
                .flex_1()
                .min_w_0()
                .pl(px(8.0))
                .child("ASCII"),
        );
        row.into_any_element()
    }

    fn render_hex_row(&self, row_index: u64, cx: &mut Context<Self>) -> gpui::AnyElement {
        let layout = self.layout;
        let bpr = layout.bytes_per_row();
        let group = layout.group_size();
        let len = self.len;
        let row_base = row_index * bpr;
        if row_base >= len {
            return div().h(px(ROW_HEIGHT)).into_any_element();
        }
        let bytes = self.doc.read(cx).buffer.slice(row_base, bpr as usize);
        let selection = self.selection();
        let shared_highlights = self.shared_highlights.clone();
        let mono = cx.theme().mono_font_family.clone();

        let mut row = div()
            .flex()
            .flex_row()
            .items_center()
            .h(px(ROW_HEIGHT))
            .w_full()
            .font_family(mono)
            .text_size(px(layout.font_size()));

        row = row.child(
            div()
                .w(px(layout.offset_width()))
                .flex_shrink_0()
                .pr(px(10.0))
                .flex()
                .justify_end()
                .text_color(rgb(theme::OFFSET_TEXT))
                .child(format!("{row_base:08X}")),
        );

        for col in 0..bpr {
            if col > 0 && col % group == 0 {
                row = row.child(div().w(px(layout.group_gap())).flex_shrink_0());
            }
            let Some(&byte) = bytes.get(col as usize) else {
                row = row
                    .child(div().w(px(layout.hex_cell_width())).flex_shrink_0());
                continue;
            };
            let offset = row_base + col;
            let is_cursor = offset == self.cursor;
            let selected = selection.is_some_and(|(start, end)| offset >= start && offset < end);
            let shared = shared_highlights
                .iter()
                .any(|&(start, end)| offset >= start && offset < end);
            let bg = if is_cursor && (selected || shared) {
                Some(theme::SELECTION_CURSOR_BG)
            } else if is_cursor {
                Some(theme::CURSOR_BG)
            } else if selected {
                Some(theme::SELECTION_BG)
            } else if shared {
                Some(theme::REFERENCE_BG)
            } else {
                None
            };
            let fg = if is_cursor {
                theme::CURSOR_TEXT
            } else {
                theme::HEX_TEXT
            };
            let mut cell = div()
                .id(("hex-cell", offset))
                .w(px(layout.hex_cell_width()))
                .h(px(ROW_HEIGHT))
                .flex_shrink_0()
                .flex()
                .items_center()
                .justify_center()
                .text_color(rgb(fg))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, ev: &MouseDownEvent, window, cx| {
                        this.click_byte(offset, FocusCol::Hex, ev.modifiers.shift, window, cx);
                    }),
                );
            if let Some(bg) = bg {
                cell = cell.bg(rgb(bg));
            }
            if is_cursor && self.focus_col == FocusCol::Hex && self.nibble.is_some() {
                // Pending high nibble: mark the cell with an accent underline.
                cell = cell.border_b_2().border_color(rgb(theme::ACCENT));
            }
            row = row.child(cell.child(format!("{byte:02X}")));
        }

        row = row.child(
            div()
                .w(px(layout.ascii_pad()))
                .flex_shrink_0()
                .h_full()
                .border_l_1()
                .border_color(rgb(theme::HEX_BORDER)),
        );

        for (col, &byte) in bytes.iter().enumerate() {
            let col = col as u64;
            let offset = row_base + col;
            let is_cursor = offset == self.cursor;
            let selected = selection.is_some_and(|(start, end)| offset >= start && offset < end);
            let shared = shared_highlights
                .iter()
                .any(|&(start, end)| offset >= start && offset < end);
            let printable = (0x20..=0x7E).contains(&byte);
            let bg = if is_cursor && (selected || shared) {
                Some(theme::SELECTION_CURSOR_BG)
            } else if is_cursor {
                Some(theme::CURSOR_BG)
            } else if selected {
                Some(theme::SELECTION_BG)
            } else if shared {
                Some(theme::REFERENCE_BG)
            } else {
                None
            };
            let fg = if is_cursor {
                theme::CURSOR_TEXT
            } else if printable {
                theme::ASCII_PRINT
            } else {
                theme::ASCII_DOT
            };
            let ch = if printable { byte as char } else { '.' };
            let mut cell = div()
                .id(("ascii-cell", offset))
                .w(px(layout.ascii_cell_width()))
                .h(px(ROW_HEIGHT))
                .flex_shrink_0()
                .flex()
                .items_center()
                .justify_center()
                .text_color(rgb(fg))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, ev: &MouseDownEvent, window, cx| {
                        this.click_byte(offset, FocusCol::Ascii, ev.modifiers.shift, window, cx);
                    }),
                );
            if let Some(bg) = bg {
                cell = cell.bg(rgb(bg));
            }
            row = row.child(cell.child(ch.to_string()));
        }

        row.into_any_element()
    }

    fn render_empty_state(&self) -> gpui::AnyElement {
        div()
            .flex()
            .flex_col()
            .items_center()
            .justify_center()
            .gap(px(8.0))
            .flex_1()
            .w_full()
            .child(
                div()
                    .text_size(px(15.0))
                    .font_semibold()
                    .text_color(rgb(theme::TEXT))
                    .child("Empty file"),
            )
            .child(
                div()
                    .text_size(px(12.0))
                    .text_color(rgb(theme::MUTED))
                    .child("Type a hex digit to append the first byte, or use Insert 0x00 in Tools."),
            )
            .into_any_element()
    }
}

impl EventEmitter<PanelEvent> for FilePanel {}

impl Focusable for FilePanel {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl BasePanel for FilePanel {
    fn panel_name(&self) -> &'static str {
        "FilePanel"
    }

    fn closable(&self, cx: &App) -> bool {
        // Keep at least one tab per workspace, and refuse to discard unsaved
        // edits from the tab strip's close button. Close asks first.
        let more_than_one = self
            .workspace
            .upgrade()
            .is_some_and(|ws| ws.read(cx).center_tab_count(cx) > 1);
        more_than_one && !self.dirty
    }

    fn set_active(&mut self, active: bool, _window: &mut Window, cx: &mut Context<Self>) {
        if active {
            if let Some(app) = self.app.upgrade() {
                let id = self.id;
                let panel_id = PanelId::from(cx.entity().entity_id());
                app.update(cx, |app, cx| {
                    app.set_active_panel(id, PanelSlot::Hex, panel_id);
                    cx.notify();
                });
            }
        }
    }

    fn on_removed(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        if let Some(app) = self.app.upgrade() {
            let id = self.id;
            let panel_id = PanelId::from(cx.entity().entity_id());
            app.update(cx, |app, cx| {
                app.clear_active_panel(id, PanelSlot::Hex, panel_id);
                cx.notify();
            });
        }
    }
}

impl Panel for FilePanel {
    fn tab_name(&self, _: &App) -> Option<SharedString> {
        Some(self.name.clone())
    }

    fn title(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        let dirty = self.dirty;
        h_flex()
            .gap_1p5()
            .items_center()
            .child(if dirty {
                div()
                    .w(px(7.0))
                    .h(px(7.0))
                    .rounded_full()
                    .bg(rgb(theme::DIRTY))
                    .into_any_element()
            } else {
                div()
                    .w(px(7.0))
                    .h(px(7.0))
                    .rounded_full()
                    .bg(rgb(theme::FAINT))
                    .into_any_element()
            })
            .child(self.name.clone())
    }

    fn inner_padding(&self, _: &App) -> bool {
        false
    }
}


impl Render for FilePanel {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let len = self.len;
        // Apply any pixel offset dragged on the scrollbar since the last frame.
        if let Some(row) = self
            .scrollbar
            .take_pending_row(ROW_HEIGHT, self.max_scroll_row())
        {
            self.scroll_row = row;
        }
        // Keep state sane if the buffer changed underneath us.
        self.cursor = self.cursor.min(self.max_cursor());
        self.scroll_row = self.scroll_row.min(self.max_scroll_row());
        let visible = self.visible_rows();
        let scroll_row = self.scroll_row;
        let body_height = f32::from(px(ROW_HEIGHT)) * visible as f32;
        let viewport_height = (self.view_height - HEADER_HEIGHT).max(ROW_HEIGHT);
        let total_rows = self.total_rows();
        self.scrollbar.sync(
            -(scroll_row as f32 * ROW_HEIGHT),
            viewport_height,
            total_rows as f32 * ROW_HEIGHT,
        );
        self.ensure_overview(cx);
        let overview = self.render_overview(cx);
        let mono = cx.theme().mono_font_family.clone();

        let mut rows: Vec<gpui::AnyElement> = Vec::new();
        if len > 0 {
            for ix in 0..visible {
                rows.push(self.render_hex_row(scroll_row + ix, cx));
            }
        }

        let body: gpui::AnyElement = if len == 0 {
            self.render_empty_state()
        } else {
            div()
                .id("hex-rows")
                .flex()
                .flex_col()
                .w_full()
                .h(px(body_height))
                .children(rows)
                .into_any_element()
        };

        let this = cx.entity().downgrade();
        div()
            .id("file-editor")
            .track_focus(&self.focus_handle)
            .on_key_down(cx.listener(Self::on_key_down))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _ev: &MouseDownEvent, window, cx| {
                    window.focus(&this.focus_handle, cx);
                    cx.notify();
                }),
            )
            .on_scroll(cx.listener(|this, ev: &ScrollEvent, _window, cx| {
                let delta = ev.delta.pixel_delta(px(ROW_HEIGHT));
                let dy = f32::from(delta.y);
                if dy.abs() > 0.01 {
                    let rows = (dy / ROW_HEIGHT).round() as i64;
                    // Wheel-up is positive in GPUI and should reveal earlier rows.
                    this.scroll_by(-rows.max(-50).min(50));
                    cx.notify();
                }
            }))
            .on_prepaint({
                let this = this.clone();
                move |bounds, window, cx| {
                    let height = f32::from(bounds.size.height);
                    let changed = this
                        .update(cx, |panel, _| {
                            if (panel.view_height - height).abs() > 0.5 {
                                panel.view_height = height;
                                true
                            } else {
                                false
                            }
                        })
                        .unwrap_or(false);
                    if changed {
                        let this = this.clone();
                        window.on_next_frame(move |_, cx| {
                            let _ = this.update(cx, |_, cx| cx.notify());
                        });
                    }
                }
            })
            .flex()
            .flex_col()
            .size_full()
            .bg(rgb(theme::HEX_BG))
            .text_color(rgb(theme::HEX_TEXT))
            .font_family(mono)
            .overflow_hidden()
            .child(self.render_header())
            .child(
                div()
                    .relative()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_hidden()
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .flex_1()
                            .min_h_0()
                            .w_full()
                            .overflow_hidden()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .h_full()
                                    .overflow_hidden()
                                    .child(body),
                            )
                            .child(overview),
                    )
                    .child(
                        Scrollbar::vertical(&self.scrollbar)
                            .id("hex-scrollbar")
                            .mode(ScrollbarMode::Always)
                            .viewport_from_layout(),
                    ),
            )
    }
}


/// Build a small RGBA bitmap summarising the whole document. Pixels are laid
/// out row-major, each averaging the bytes mapped to that cell.
fn build_overview_image(buffer: &crate::buffer::DocumentBuffer) -> Option<RenderImage> {
    let len = buffer.len();
    if len == 0 {
        return None;
    }
    let cells = OVERVIEW_PIXELS_W * OVERVIEW_PIXELS_H;
    let mut rgba = Vec::with_capacity(cells * 4);
    for cell in 0..cells {
        let start = ((len as u128 * cell as u128) / cells as u128) as u64;
        let end = ((len as u128 * (cell + 1) as u128) / cells as u128) as u64;
        let mut sum = 0u64;
        let mut count = 0u64;
        if end > start {
            let span = end - start;
            if span <= 64 {
                let bytes = buffer.slice(start, span as usize);
                for byte in bytes {
                    sum += byte as u64;
                    count += 1;
                }
            } else {
                for i in 0..64u64 {
                    let offset = start + span * i / 64;
                    if let Some(byte) = buffer.read_byte(offset) {
                        sum += byte as u64;
                        count += 1;
                    }
                }
            }
        }
        if count == 0 {
            // Empty rounding cells blend into the editor background.
            rgba.extend_from_slice(&[0x0D, 0x11, 0x19, 255]);
        } else {
            let value = (sum / count) as u8;
            rgba.extend_from_slice(&[value, value, value, 255]);
        }
    }
    // GPUI image frames expect BGRA bytes.
    for pixel in rgba.chunks_exact_mut(4) {
        pixel.swap(0, 2);
    }
    let image = image::RgbaImage::from_raw(
        OVERVIEW_PIXELS_W as u32,
        OVERVIEW_PIXELS_H as u32,
        rgba,
    )?;
    Some(RenderImage::new(vec![image::Frame::new(image)]))
}

fn stored_to_file_offset(info: &crate::binary::BinaryInfo, address: u64) -> Option<u64> {
    if let Some(offset) = info.describe_address(address).offset {
        return Some(offset);
    }
    info.sections.iter().find_map(|section| {
        (section.address == 0
            && address >= section.offset
            && address < section.offset.saturating_add(section.size))
        .then(|| address)
    })
}

/// Resolve a symbol, import or function name to a file offset. Exact matches
/// win over substring matches; ambiguous matches report an error.
fn resolve_code_name(
    info: &crate::binary::BinaryInfo,
    needle: &str,
    functions_only: bool,
) -> Result<Option<u64>, String> {
    let needle = needle.trim();
    if needle.is_empty() {
        return Err("Enter a symbol or function name".into());
    }
    let lower = needle.to_ascii_lowercase();
    let mut names: Vec<(String, u64)> = Vec::new();
    for symbol in &info.symbols {
        if functions_only && symbol.kind != crate::binary::SymbolKind::Function {
            continue;
        }
        if let Some(offset) = stored_to_file_offset(info, symbol.address) {
            names.push((symbol.display_name().into_owned(), offset));
            names.push((symbol.name.clone(), offset));
        }
    }
    if !functions_only {
        for import in &info.imports {
            if let Some(address) = import.stub.or(import.slot)
                && let Some(offset) = stored_to_file_offset(info, address)
            {
                names.push((import.display_name().into_owned(), offset));
                names.push((import.name.clone(), offset));
            }
        }
    }
    if let Some(dwarf) = info.dwarf.as_ref() {
        for function in &dwarf.functions {
            if let Some(offset) = stored_to_file_offset(info, function.low_pc) {
                names.push((function.name.clone(), offset));
                if let Some(linkage) = &function.linkage_name {
                    names.push((linkage.clone(), offset));
                }
            }
        }
    }
    if let Some(wasm) = info.wasm.as_ref() {
        for function in &wasm.functions {
            if let Some(offset) = function.code_offset {
                if let Some(name) = &function.name {
                    names.push((name.clone(), offset));
                }
                names.push((format!("func_{}", function.index), offset));
            }
        }
    }
    if let Some(clr) = info.clr.as_ref() {
        for method in &clr.methods {
            names.push((method.name.clone(), method.il_offset));
        }
    }
    if let Some(java) = info.java.as_ref() {
        for method in &java.methods {
            names.push((method.name.clone(), method.code_offset));
        }
    }

    let collect = |exact: bool| -> Vec<u64> {
        let mut offsets: Vec<u64> = names
            .iter()
            .filter(|(name, _)| {
                let name = name.to_ascii_lowercase();
                if exact {
                    name == lower
                } else {
                    name.contains(&lower)
                }
            })
            .map(|(_, offset)| *offset)
            .collect();
        offsets.sort_unstable();
        offsets.dedup();
        offsets
    };
    let exact = collect(true);
    if exact.len() == 1 {
        return Ok(exact.first().copied());
    }
    if exact.len() > 1 {
        return Err(format!(
            "{} entries match '{needle}'; refine the name",
            exact.len()
        ));
    }
    let partial = collect(false);
    match partial.len() {
        0 => Ok(None),
        1 => Ok(partial.first().copied()),
        count => Err(format!(
            "{count} entries match '{needle}'; refine the name"
        )),
    }
}

#[cfg(test)]
mod tests {
    use gpui_kit::base::ScrollbarHandle as _;
    use gpui_kit::{point, px};

    use super::{resolve_code_name, HexLayout, HexScrollHandle, ROW_HEIGHT};

    #[test]
    fn resolves_unique_function_names_and_reports_ambiguity() {
        use crate::binary::dwarf::{DwarfFunction, DwarfInfo};
        use crate::binary::{BinaryFormat, BinaryInfo, Section, Symbol, SymbolKind};
        let info = BinaryInfo {
            format: BinaryFormat::Elf64,
            sections: vec![Section {
                name: ".text".into(),
                offset: 0x100,
                size: 0x100,
                address: 0x401000,
                executable: true,
            }],
            image_base: 0,
            entry: None,
            little_endian: true,
            symbols: vec![
                Symbol {
                    name: "main".into(),
                    address: 0x401000,
                    size: 0x10,
                    kind: SymbolKind::Function,
                },
                Symbol {
                    name: "mapper".into(),
                    address: 0x401020,
                    size: 0x10,
                    kind: SymbolKind::Function,
                },
                Symbol {
                    name: "map_other".into(),
                    address: 0x401040,
                    size: 0x10,
                    kind: SymbolKind::Function,
                },
            ],
            imports: Vec::new(),
            clr: None,
            java: None,
            pdb: None,
            wasm: None,
            dwarf: Some(DwarfInfo {
                files: Vec::new(),
                lines: Vec::new(),
                functions: vec![DwarfFunction {
                    name: "helper".into(),
                    linkage_name: Some("_Z6helperv".into()),
                    low_pc: 0x401060,
                    high_pc: 0x401070,
                    decl_file: None,
                    decl_line: None,
                }],
                inlines: Vec::new(),
            }),
            go_pclntab: None,
        };
        assert_eq!(resolve_code_name(&info, "main", false).unwrap(), Some(0x100));
        assert_eq!(
            resolve_code_name(&info, "helper", true).unwrap(),
            Some(0x160)
        );
        assert_eq!(
            resolve_code_name(&info, "_Z6helperv", true).unwrap(),
            Some(0x160)
        );
        assert!(resolve_code_name(&info, "map", true).is_err());
        assert_eq!(resolve_code_name(&info, "missing", true).unwrap(), None);
    }

    #[test]
    fn layouts_cover_expected_row_widths() {
        assert_eq!(HexLayout::ALL.map(|l| l.bytes_per_row()), [8, 16, 32]);
        assert_eq!(HexLayout::Bytes8.group_size(), 4);
        assert_eq!(HexLayout::Bytes16.group_size(), 8);
        assert_eq!(HexLayout::Bytes32.group_size(), 8);
    }

    #[test]
    fn scrollbar_handle_maps_offsets_to_rows_and_clamps() {
        let handle = HexScrollHandle::new();
        handle.sync(0.0, 240.0, 2400.0);
        assert_eq!(handle.take_pending_row(ROW_HEIGHT, 90), None);

        handle.set_offset(point(px(0.), px(-480.0)));
        assert_eq!(handle.take_pending_row(ROW_HEIGHT, 90), Some(20));

        // The bottom of the track snaps to the final scrollable row.
        handle.set_offset(point(px(0.), px(-2160.0)));
        assert_eq!(handle.take_pending_row(ROW_HEIGHT, 90), Some(90));

        handle.set_offset(point(px(0.), px(-100000.0)));
        assert_eq!(handle.take_pending_row(ROW_HEIGHT, 90), Some(90));
    }
}
