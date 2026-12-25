//! The hex editor tab: a virtualized, keyboard-driven hex/ASCII view backed by
//! a [`DocumentBuffer`].

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;

use gpui_kit::base::{ElementExt as _, Scrollbar, ScrollbarHandle, ScrollbarMode};
use gpui_kit::component::dock::{BasePanel, Panel, PanelEvent};
use gpui_kit::component::{ActiveTheme as _, Sizable as _, StyledExt as _, button::{Button, ButtonVariants as _}, h_flex, scroll::ScrollableElement as _, v_flex};
use gpui_kit::*;

use crate::app_model::AppModel;
use crate::buffer::DocumentBuffer;
use crate::theme;
use crate::util::display_name;

const ROW_HEIGHT: f32 = 24.0;
const HEADER_HEIGHT: f32 = 28.0;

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

/// Lightweight metadata mirrored into [`AppModel`] on every change.
#[derive(Clone, Debug)]
pub struct DocMeta {
    pub id: u64,
    pub name: SharedString,
    pub path: Option<PathBuf>,
    pub dirty: bool,
    pub len: u64,
    pub cursor: u64,
    pub selection: Option<(u64, u64)>,
    pub owned_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndianTab {
    Little,
    Big,
}

pub struct FilePanel {
    pub id: u64,
    app: WeakEntity<AppModel>,
    focus_handle: FocusHandle,
    buffer: DocumentBuffer,
    pub path: Option<PathBuf>,
    name: SharedString,
    pub cursor: u64,
    pub anchor: Option<u64>,
    pub scroll_row: u64,
    pub focus_col: FocusCol,
    /// First nibble of a two-digit hex edit on the current byte.
    nibble: Option<u8>,
    layout: HexLayout,
    scrollbar: HexScrollHandle,
    view_height: f32,
    pub cursor_endian: EndianTab,
    /// Cached binary-container metadata for address conversion/goto helpers.
    pub binary_info: Option<crate::binary::BinaryInfo>,
}

impl FilePanel {
    pub fn new(
        id: u64,
        buffer: DocumentBuffer,
        path: Option<PathBuf>,
        layout: HexLayout,
        app: WeakEntity<AppModel>,
        cx: &mut Context<Self>,
    ) -> Self {
        let name: SharedString = match &path {
            Some(path) => display_name(path).into(),
            None => format!("untitled-{id}").into(),
        };
        let mut binary_info = crate::binary::parse_file(buffer.len(), &|off, len| {
            buffer.slice(off, len)
        })
        .ok()
        .flatten();
        if let Some(info) = binary_info.as_mut() {
            crate::binary::attach_sibling_pdb(info, path.as_deref());
        }
        Self {
            id,
            app,
            focus_handle: cx.focus_handle(),
            buffer,
            path,
            name,
            cursor: 0,
            anchor: None,
            scroll_row: 0,
            focus_col: FocusCol::Hex,
            nibble: None,
            layout,
            scrollbar: HexScrollHandle::new(),
            view_height: 640.0,
            cursor_endian: EndianTab::Little,
            binary_info,
        }
    }

    fn render_cursor_data(&self, cx: &mut Context<Self>) -> gpui::AnyElement {
        let cursor = self.cursor;
        let bytes = self.buffer.slice(cursor, 8);
        let rows = crate::decode::decode_table(&bytes);
        let tab = self.cursor_endian;

        let filtered_rows: Vec<_> = rows.into_iter().filter(|r| {
            if r.format == "u8" || r.format == "i8" {
                true
            } else if tab == EndianTab::Little {
                r.format.contains("LE")
            } else {
                r.format.contains("BE")
            }
        }).collect();

        let weak = cx.entity().downgrade();

        let tabs = h_flex()
            .gap_1()
            .items_center()
            .child(
                div()
                    .text_size(px(10.0))
                    .font_semibold()
                    .text_color(rgb(theme::FAINT))
                    .child("DATA AT CURSOR"),
            )
            .child(
                (if tab == EndianTab::Little {
                    Button::new("endian-le").xsmall().primary()
                } else {
                    Button::new("endian-le").xsmall().ghost()
                })
                .label("LE")
                .on_click(cx.listener(|this, _, _, cx| {
                    this.cursor_endian = EndianTab::Little;
                    cx.notify();
                })),
            )
            .child(
                (if tab == EndianTab::Big {
                    Button::new("endian-be").xsmall().primary()
                } else {
                    Button::new("endian-be").xsmall().ghost()
                })
                .label("BE")
                .on_click(cx.listener(|this, _, _, cx| {
                    this.cursor_endian = EndianTab::Big;
                    cx.notify();
                })),
            );

        let mut table_div = v_flex().gap_1().w_full();
        for row in filtered_rows {
            table_div = table_div.child(
                h_flex()
                    .gap_3()
                    .items_center()
                    .text_size(px(10.0))
                    .child(div().w(px(55.0)).text_color(rgb(theme::ACCENT)).child(row.format))
                    .child(div().w(px(110.0)).text_color(rgb(theme::TEXT)).child(row.decimal))
                    .child(div().w(px(130.0)).text_color(rgb(theme::SUCCESS)).child(row.hex))
                    .child(div().flex_1().text_color(rgb(theme::MUTED)).child(row.oct)),
            );
        }

        v_flex()
            .w_full()
            .p_2()
            .bg(rgb(theme::PANEL_BG))
            .border_t_1()
            .border_color(rgb(theme::BORDER))
            .gap_2()
            .child(tabs)
            .child(div().max_h(px(120.0)).overflow_scrollbar().child(table_div))
            .into_any_element()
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
            self.anchor = if self.buffer.is_empty() {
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

    pub fn buffer(&self) -> &DocumentBuffer {
        &self.buffer
    }

    /// Normalized selection as `(start, end)` with `end` exclusive.
    pub fn selection(&self) -> Option<(u64, u64)> {
        let anchor = self.anchor?;
        if self.buffer.is_empty() || anchor == self.cursor {
            return None;
        }
        let len = self.buffer.len();
        let a = anchor.min(len - 1);
        let c = self.cursor.min(len - 1);
        Some((a.min(c), a.max(c) + 1))
    }

    pub fn doc_meta(&self) -> DocMeta {
        DocMeta {
            id: self.id,
            name: self.name.clone(),
            path: self.path.clone(),
            dirty: self.buffer.is_dirty(),
            len: self.buffer.len(),
            cursor: self.cursor,
            selection: self.selection(),
            owned_bytes: self.buffer.owned_bytes(),
        }
    }

    /// Push metadata to the shared model so the tab bar, files list and
    /// inspector stay in sync.
    pub fn publish(&self, cx: &mut Context<Self>) {
        let Some(app) = self.app.upgrade() else {
            return;
        };
        let meta = self.doc_meta();
        app.update(cx, |app, cx| {
            app.update_doc(meta);
            cx.notify();
        });
    }

    fn visible_rows(&self) -> u64 {
        let body = (self.view_height - HEADER_HEIGHT).max(ROW_HEIGHT);
        ((body / ROW_HEIGHT).floor() as u64).max(1)
    }

    fn total_rows(&self) -> u64 {
        self.buffer
            .len()
            .div_ceil(self.bytes_per_row())
            .max(1)
    }

    fn max_scroll_row(&self) -> u64 {
        self.total_rows().saturating_sub(self.visible_rows())
    }

    fn max_cursor(&self) -> u64 {
        self.buffer.len().saturating_sub(1)
    }

    fn clamp_state(&mut self) {
        let max_cursor = self.max_cursor();
        self.cursor = self.cursor.min(max_cursor);
        if let Some(anchor) = self.anchor {
            self.anchor = if self.buffer.is_empty() {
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
            if self.anchor.is_none() && !self.buffer.is_empty() {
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
            if self.anchor.is_none() && !self.buffer.is_empty() {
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
    /// Human-readable address for the cursor (VA/RVA/section) when the
    /// document is a recognised binary format.
    pub fn cursor_address_text(&self) -> Option<String> {
        let info = self.binary_info.as_ref()?;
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
    pub fn resolve_goto(&self, raw: &str) -> Result<u64, String> {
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
                let info = self
                    .binary_info
                    .as_ref()
                    .ok_or_else(|| "No recognised binary format for VA lookup".to_string())?;
                let value = crate::util::parse_offset(rest)?;
                info.describe_address(value)
                    .offset
                    .ok_or_else(|| format!("VA {value:#x} is not inside a mapped section"))
            }
            Some("rva" | "r") => {
                let info = self
                    .binary_info
                    .as_ref()
                    .ok_or_else(|| "No recognised binary format for RVA lookup".to_string())?;
                let value = crate::util::parse_offset(rest)?;
                info.address_to_offset(value)
                    .ok_or_else(|| format!("RVA {value:#x} is not inside a mapped section"))
            }
            Some("func" | "fn" | "method") => {
                let info = self
                    .binary_info
                    .as_ref()
                    .ok_or_else(|| "No recognised binary format for function lookup".to_string())?;
                resolve_code_name(info, rest, true)?
                    .ok_or_else(|| format!("No function matches '{rest}'"))
            }
            Some("sym" | "symbol") => {
                let info = self
                    .binary_info
                    .as_ref()
                    .ok_or_else(|| "No recognised binary format for symbol lookup".to_string())?;
                resolve_code_name(info, rest, false)?
                    .ok_or_else(|| format!("No symbol matches '{rest}'"))
            }
            _ => match crate::util::parse_offset(trimmed) {
                Ok(offset) => Ok(offset),
                Err(parse_err) => {
                    let Some(info) = self.binary_info.as_ref() else {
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
        if self.buffer.is_empty() {
            return Err("The file is empty; there is no offset to jump to".to_string());
        }
        if offset >= self.buffer.len() {
            return Err(format!(
                "Offset {} is past the end of the file (last offset {})",
                crate::util::hex_offset(offset),
                crate::util::hex_offset(self.buffer.len() - 1)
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
        let len = self.buffer.len();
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
            .min(self.buffer.len());
        let (start, length) = crate::search::find_next(&self.buffer, needles, from)?;
        let len = self.buffer.len();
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
        let changed = self
            .buffer
            .overwrite(offset, data)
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
        let len = self.buffer.len();
        if needle.is_empty() || needle.len() as u64 > len {
            return false;
        }
        let from = self
            .selection()
            .map(|(_, end)| end)
            .unwrap_or_else(|| self.cursor.saturating_add(1))
            .min(len);
        let hit = self.buffer.find(needle, from).or_else(|| {
            if from == 0 {
                None
            } else {
                self.buffer.find(needle, 0).filter(|&at| at < from)
            }
        });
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
        let offset = if self.buffer.is_empty() {
            0
        } else {
            self.cursor
        };
        self.buffer
            .insert(offset, &[0])
            .map_err(|err| err.to_string())?;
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
        if self.buffer.is_empty() {
            return Ok(false);
        }
        let offset = self.cursor;
        self.buffer
            .delete(offset, 1)
            .map_err(|err| err.to_string())?;
        self.anchor = None;
        self.nibble = None;
        self.clamp_state();
        self.publish(cx);
        cx.notify();
        Ok(true)
    }

    pub fn undo(&mut self, cx: &mut Context<Self>) -> bool {
        if !self.buffer.undo() {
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
        if !self.buffer.redo() {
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
        let written = self.buffer.save(&path).map_err(|err| err.to_string())?;
        self.name = display_name(&path).into();
        self.path = Some(path);
        self.publish(cx);
        cx.notify();
        Ok(written)
    }

    fn type_hex_digit(&mut self, digit: u8, cx: &mut Context<Self>) {
        if self.buffer.is_empty() {
            let value = digit << 4;
            if self.buffer.insert(0, &[value]).is_ok() {
                self.cursor = 0;
                self.anchor = None;
                self.nibble = Some(digit);
            }
        } else {
            let current = self.buffer.read_byte(self.cursor).unwrap_or(0);
            if let Some(high) = self.nibble.take() {
                let value = (high << 4) | digit;
                if self.buffer.write_byte(self.cursor, value).is_ok() {
                    self.anchor = None;
                    self.cursor = (self.cursor + 1).min(self.max_cursor());
                }
            } else {
                let value = (current & 0x0F) | (digit << 4);
                if self.buffer.write_byte(self.cursor, value).is_ok() {
                    self.anchor = None;
                    self.nibble = Some(digit);
                }
            }
        }
        self.ensure_cursor_visible();
        self.publish(cx);
        cx.notify();
    }

    fn type_ascii(&mut self, byte: u8, cx: &mut Context<Self>) {
        if self.buffer.is_empty() {
            let _ = self.buffer.insert(0, &[byte]);
            self.cursor = 0;
            self.anchor = None;
        } else if self.buffer.write_byte(self.cursor, byte).is_ok() {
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
        let len = self.buffer.len();
        let row_base = row_index * bpr;
        if row_base >= len {
            return div().h(px(ROW_HEIGHT)).into_any_element();
        }
        let bytes = self.buffer.slice(row_base, bpr as usize);
        let selection = self.selection();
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
            let bg = if is_cursor && selected {
                Some(theme::SELECTION_CURSOR_BG)
            } else if is_cursor {
                Some(theme::CURSOR_BG)
            } else if selected {
                Some(theme::SELECTION_BG)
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
            let printable = (0x20..=0x7E).contains(&byte);
            let bg = if is_cursor && selected {
                Some(theme::SELECTION_CURSOR_BG)
            } else if is_cursor {
                Some(theme::CURSOR_BG)
            } else if selected {
                Some(theme::SELECTION_BG)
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
        // Keep at least one tab open, and refuse to discard unsaved edits from
        // the tab strip's close button. The toolbar Close button asks first.
        let more_than_one = self
            .app
            .upgrade()
            .is_some_and(|app| app.read(cx).docs.len() > 1);
        more_than_one && !self.buffer.is_dirty()
    }

    fn set_active(&mut self, active: bool, _window: &mut Window, cx: &mut Context<Self>) {
        if active {
            if let Some(app) = self.app.upgrade() {
                let id = self.id;
                app.update(cx, |app, cx| {
                    app.set_active(id);
                    app.active_disasm = None;
                    app.active_strings = None;
                    app.active_map = None;
                    cx.notify();
                });
            }
        }
    }

    fn on_removed(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        if let Some(app) = self.app.upgrade() {
            let id = self.id;
            app.update(cx, |app, cx| {
                app.remove_doc(id);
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
        let dirty = self.buffer.is_dirty();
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
        let len = self.buffer.len();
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
                    .child(body)
                    .child(
                        Scrollbar::vertical(&self.scrollbar)
                            .id("hex-scrollbar")
                            .mode(ScrollbarMode::Always)
                            .viewport_from_layout(),
                    ),
            )
            .child(self.render_cursor_data(cx))
    }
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
