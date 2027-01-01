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

mod editing;
mod layout;
mod navigation;
mod render;

use layout::HexScrollHandle;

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
    #[allow(dead_code)]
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
    #[allow(dead_code)]
    pub fn document(&self) -> &Entity<Document> {
        &self.doc
    }

    #[allow(dead_code)]
    pub fn doc_id(&self) -> u64 {
        self.id
    }

    #[allow(dead_code)]
    pub fn path(&self) -> Option<&PathBuf> {
        self.path.as_ref()
    }

    pub fn layout(&self) -> HexLayout {
        self.layout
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
}

#[cfg(test)]
mod tests {
    use gpui_kit::base::ScrollbarHandle as _;
    use gpui_kit::{point, px};

    use super::layout::HexScrollHandle;
    use super::navigation::resolve_code_name;
    use super::{HexLayout, ROW_HEIGHT};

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
                nobits: false,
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
            dex: None,
            apk: None,
            pdb: None,
            wasm: None,
            dwarf: Some(DwarfInfo {
                source: None,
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
        assert_eq!(
            resolve_code_name(&info, "main", false).unwrap(),
            Some(0x100)
        );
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
