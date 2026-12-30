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
}

mod actions;
mod data;
mod render;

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
