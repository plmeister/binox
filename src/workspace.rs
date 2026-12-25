//! The application root: top toolbar, dock area, status bar, actions and
//! document lifecycle.

use std::path::PathBuf;
use std::rc::Rc;

use gpui_kit::component::dock::{
    DockArea, DockEvent, DockLayout, DockPlacement, DockSkin, PanelId, panel_handle,
};
use gpui_kit::component::status_bar::StatusBar;
use gpui_kit::component::{
    ActiveTheme as _, IconName, Selectable as _, Sizable as _, StyledExt as _, Theme, ThemeMode,
    WindowExt as _, button::{Button, ButtonVariants as _}, h_flex,
    input::{Input, InputEvent, InputState}, v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::app_model::AppModel;
use crate::buffer::DocumentBuffer;
use crate::disasm_panel::DisasmPanel;
use crate::map_panel::{MapKind, MapPanel};
use crate::file_panel::{FilePanel, HexLayout};
use crate::panels::{FilesPanel, SymbolsPanel, ToolsPanel};
use crate::strings_panel::StringsPanel;
use crate::theme;
use crate::util::{hex_offset, human_size, parse_offset, resolve_path};

actions!(
    binox,
    [
        NewDoc,
        OpenPath,
        SaveDoc,
        SaveAs,
        CloseTab,
        UndoEdit,
        RedoEdit,
        NextTab,
        PrevTab,
        ToggleLeftDock,
        ToggleBottomDock,
        Disassemble,
        OpenStrings,
        OpenByteMap,
        OpenEntropy,
    ]
);

/// Register keybindings for the application. Call once after `gpui_kit::init`.
pub fn init(cx: &mut App) {
    Theme::change(ThemeMode::Dark, None, cx);
    cx.bind_keys(vec![
        KeyBinding::new("ctrl-n", NewDoc, None),
        KeyBinding::new("ctrl-o", OpenPath, None),
        KeyBinding::new("ctrl-s", SaveDoc, None),
        KeyBinding::new("ctrl-shift-s", SaveAs, None),
        KeyBinding::new("ctrl-w", CloseTab, None),
        KeyBinding::new("ctrl-z", UndoEdit, None),
        KeyBinding::new("ctrl-shift-z", RedoEdit, None),
        KeyBinding::new("ctrl-y", RedoEdit, None),
        KeyBinding::new("ctrl-tab", NextTab, None),
        KeyBinding::new("ctrl-shift-tab", PrevTab, None),
        KeyBinding::new("ctrl-b", ToggleLeftDock, None),
        KeyBinding::new("ctrl-j", ToggleBottomDock, None),
        KeyBinding::new("ctrl-d", Disassemble, None),
    ]);
    cx.activate(true);
}

/// Auxiliary center tab requested on the command line at startup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartupTab {
    None,
    Disasm,
    Strings,
    ByteMap,
    Entropy,
}

const DOCK_ID: &str = "binox-dock";
const DOCK_VERSION: usize = 1;

pub struct Binox {
    dock_area: Entity<DockArea>,
    _skin: Rc<DockSkin>,
    app: Entity<AppModel>,
    path_input: Entity<InputState>,
    goto_input: Entity<InputState>,
    find_input: Entity<InputState>,
    /// Layout new tabs inherit; the toolbar updates this for every open tab.
    layout: HexLayout,
    /// Document id the path bar was last synchronized with, so switching to
    /// an untitled tab clears the previous file's path.
    active_path_doc: Option<u64>,
    /// Disassembly tabs live in the center dock alongside document tabs. Only
    /// weak references are kept; the dock owns the entities.
    disasm_tabs: Vec<WeakEntity<DisasmPanel>>,
    strings_tabs: Vec<WeakEntity<StringsPanel>>,
    map_tabs: Vec<WeakEntity<MapPanel>>,
    _subscriptions: Vec<Subscription>,
}

impl Binox {
    pub fn new(
        initial_path: Option<PathBuf>,
        startup_tab: StartupTab,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        window.set_window_title("Binox");
        let (dock_area, skin) = DockSkin::dock_area(DOCK_ID, Some(DOCK_VERSION), window, cx);
        let app = cx.new(|_| AppModel::new());
        let path_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Path to open or save, e.g. ~/file.bin")
        });
        let goto_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Offset, va:/rva: address or symbol (e.g. main)")
        });
        let find_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Find: DE AD BE EF · text:hi · utf16:ok · imm:0x1234")
        });

        let mut this = Self {
            dock_area,
            _skin: skin,
            app,
            path_input,
            goto_input,
            find_input,
            layout: HexLayout::default(),
            active_path_doc: None,
            disasm_tabs: Vec::new(),
            strings_tabs: Vec::new(),
            map_tabs: Vec::new(),
            _subscriptions: Vec::new(),
        };

        // Panels and initial layout. Side panels hold a weak reference to this
        // root so they can dispatch actions back to it.
        let weak_root = cx.entity().downgrade();
        let files = {
            let app = this.app.clone();
            let root = weak_root.clone();
            cx.new(|cx| FilesPanel::new(app, root, cx))
        };
        let tools = {
            let app = this.app.clone();
            let root = weak_root.clone();
            let goto_input = this.goto_input.clone();
            let find_input = this.find_input.clone();
            cx.new(|cx| ToolsPanel::new(app, root, goto_input, find_input, window, cx))
        };
        let navigator = {
            let app = this.app.clone();
            let root = weak_root.clone();
            cx.new(|cx| SymbolsPanel::new(app, root, window, cx))
        };

        let center_handle = {
            // Build the initial document first so the center tab group starts
            // populated.
            let mut open_error = None;
            let (buffer, doc_path) = match &initial_path {
                Some(path) => match DocumentBuffer::open(path) {
                    Ok(buffer) => (buffer, Some(path.clone())),
                    Err(err) => {
                        open_error = Some(format!("Could not open {}: {err}", path.display()));
                        (DocumentBuffer::empty(), None)
                    }
                },
                None => (DocumentBuffer::empty(), None),
            };
            if let Some(message) = open_error {
                this.app.update(cx, |app, _| app.set_status(message));
            }
            let id = this.app.update(cx, |app, _| app.allocate_id());
            this.active_path_doc = Some(id);
            let app_weak = this.app.downgrade();
            let panel_path = doc_path.clone();
            let layout = this.layout;
            let panel = cx.new(move |cx| FilePanel::new(id, buffer, panel_path, layout, app_weak, cx));
            let meta = panel.read(cx).doc_meta();
            this.app.update(cx, |app, cx| {
                app.register_doc(meta, panel.clone());
                app.set_active(id);
                if let Some(path) = &doc_path {
                    app.push_recent(path.clone());
                    app.set_status(format!("Opened {}", path.display()));
                }
                cx.notify();
            });
            this.path_input.update(cx, |state, cx| {
                if let Some(path) = &doc_path {
                    state.set_value(path.display().to_string(), window, cx);
                }
            });
            (panel_handle(panel.clone()), panel)
        };
        let (center_handle, initial_panel) = center_handle;

        let center = DockLayout::tabs().panel_view(center_handle, cx);
        let left = DockLayout::tabs().panel_view(panel_handle(files), cx);
        let bottom = DockLayout::tabs().panel_view(panel_handle(tools), cx);
        let right = DockLayout::tabs().panel_view(panel_handle(navigator), cx);

        this.dock_area.update(cx, |area, cx| {
            area.set_center(center, window, cx);
            for (placement, layout, size) in [
                (DockPlacement::Left, left, px(240.0)),
                (DockPlacement::Right, right, px(280.0)),
                (DockPlacement::Bottom, bottom, px(200.0)),
            ] {
                area.set_dock(placement, layout, window, cx);
                area.set_dock_size(placement, size, window, cx);
                area.set_dock_collapsible(placement, true, window, cx);
            }
        });

        // Put keyboard focus on the hex view so typing and shortcuts work
        // immediately after launch.
        window.focus(&initial_panel.read(cx).focus_handle(cx), cx);

        // Keep the path field in sync with the active document. Switching to an
        // untitled tab clears the field so Ctrl+S can never overwrite the
        // previously active file by accident.
        let app_sub = cx.observe_in(&this.app, window, |this, app, window, cx| {
            let (active_id, path) = {
                let app = app.read(cx);
                (app.active, app.active_doc().and_then(|doc| doc.path.clone()))
            };
            let switched = this.active_path_doc != active_id;
            this.active_path_doc = active_id;
            let current = this.path_input.read(cx).value().to_string();
            let focused = this.path_input.read(cx).focus_handle(cx).is_focused(window);
            if switched || (!focused && path.is_some()) {
                let text = path
                    .as_ref()
                    .map(|path| path.display().to_string())
                    .unwrap_or_default();
                if current != text {
                    this.path_input
                        .update(cx, |state, cx| state.set_value(text, window, cx));
                }
            }
            cx.notify();
        });
        let dock_sub = cx.subscribe_in(
            &this.dock_area,
            window,
            |_this, _area, _ev: &DockEvent, _window, cx| {
                cx.notify();
            },
        );
        let path_sub = cx.subscribe_in(
            &this.path_input,
            window,
            |this, state, ev: &InputEvent, window, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    let raw = state.read(cx).value().to_string();
                    this.open_path(&raw, window, cx);
                }
            },
        );
        this._subscriptions = vec![app_sub, dock_sub, path_sub];
        match startup_tab {
            StartupTab::None => {}
            StartupTab::Disasm => this.open_disasm_tab(window, cx),
            StartupTab::Strings => this.open_strings_tab(window, cx),
            StartupTab::ByteMap => this.open_map_tab(MapKind::ByteMap, window, cx),
            StartupTab::Entropy => this.open_map_tab(MapKind::Entropy, window, cx),
        }
        this
    }

    // ------------------------------------------------------------------
    // Document helpers
    // ------------------------------------------------------------------

    fn active_panel(&self, cx: &App) -> Option<Entity<FilePanel>> {
        let app = self.app.read(cx);
        app.active_doc().map(|doc| doc.panel.clone())
    }

    fn set_status(&mut self, message: impl Into<SharedString>, cx: &mut Context<Self>) {
        self.app.update(cx, |app, cx| {
            app.set_status(message);
            cx.notify();
        });
        cx.notify();
    }

    fn create_doc(
        &mut self,
        buffer: DocumentBuffer,
        path: Option<PathBuf>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> u64 {
        let id = self.app.update(cx, |app, _| app.allocate_id());
        let app_weak = self.app.downgrade();
        let panel_path = path.clone();
        let layout = self.layout;
        let panel = cx.new(move |cx| FilePanel::new(id, buffer, panel_path, layout, app_weak, cx));
        let meta = panel.read(cx).doc_meta();
        self.app.update(cx, |app, cx| {
            app.register_doc(meta, panel.clone());
            app.set_active(id);
            if let Some(path) = &path {
                app.push_recent(path.clone());
            }
            cx.notify();
        });
        let panel_id = PanelId::from(panel.entity_id());
        let handle = panel_handle(panel.clone());
        self.dock_area.update(cx, |area, cx| {
            area.add_panel_view(handle, DockPlacement::Center, None, window, cx);
            area.select_panel(panel_id, window, cx);
        });
        window.focus(&panel.read(cx).focus_handle(cx), cx);
        cx.notify();
        id
    }

    pub fn new_doc(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.create_doc(DocumentBuffer::empty(), None, window, cx);
        self.set_status("New untitled document", cx);
    }

    pub fn open_path(&mut self, raw: &str, window: &mut Window, cx: &mut Context<Self>) {
        let path = match resolve_path(raw) {
            Ok(path) => path,
            Err(err) => {
                self.set_status(err, cx);
                return;
            }
        };
        self.open_resolved_path(path, window, cx);
    }

    fn open_resolved_path(
        &mut self,
        path: PathBuf,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(id) = self.app.read(cx).find_by_path(&path).map(|doc| doc.id) {
            self.select_doc(id, window, cx);
            self.set_status(format!("Already open: {}", path.display()), cx);
            return;
        }
        match DocumentBuffer::open(&path) {
            Ok(buffer) => {
                let message = format!(
                    "Opened {} ({} bytes, {})",
                    path.display(),
                    buffer.len(),
                    human_size(buffer.len())
                );
                self.create_doc(buffer, Some(path.clone()), window, cx);
                self.path_input.update(cx, |state, cx| {
                    state.set_value(path.display().to_string(), window, cx);
                });
                self.set_status(message, cx);
            }
            Err(err) => {
                self.set_status(format!("Could not open {}: {err}", path.display()), cx);
            }
        }
    }

    /// Open the platform's native file picker and load every chosen file.
    pub fn open_file_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: true,
            prompt: Some("Open".into()),
        });
        cx.spawn_in(window, async move |this, window| {
            let result = receiver.await;
            let _ = window.update(|window, cx| {
                let Some(this) = this.upgrade() else {
                    return;
                };
                this.update(cx, |root, cx| match result {
                    Ok(Ok(Some(paths))) if !paths.is_empty() => {
                        let count = paths.len();
                        for path in paths {
                            if path.is_dir() {
                                root.set_status(
                                    format!("Skipped folder {}", path.display()),
                                    cx,
                                );
                            } else {
                                root.open_resolved_path(path, window, cx);
                            }
                        }
                        if count > 1 {
                            root.set_status(format!("Opened {count} files"), cx);
                        }
                    }
                    Ok(Ok(_)) => {}
                    Ok(Err(err)) => {
                        root.set_status(format!("File picker error: {err}"), cx);
                    }
                    Err(_) => {}
                });
            });
        })
        .detach();
    }

    /// Apply a hex grid layout to every open tab.
    pub fn set_layout(&mut self, layout: HexLayout, window: &mut Window, cx: &mut Context<Self>) {
        self.layout = layout;
        let panels: Vec<Entity<FilePanel>> = self
            .app
            .read(cx)
            .docs
            .iter()
            .map(|doc| doc.panel.clone())
            .collect();
        for panel in panels {
            panel.update(cx, |panel, cx| panel.set_layout(layout, cx));
        }
        if let Some(panel) = self.active_panel(cx) {
            window.focus(&panel.read(cx).focus_handle(cx), cx);
        }
        self.set_status(format!("Layout: {}", layout.description()), cx);
    }

    pub fn select_doc(&mut self, id: u64, window: &mut Window, cx: &mut Context<Self>) {
        let (panel, panel_id) = {
            let app = self.app.read(cx);
            let Some(doc) = app.doc(id) else {
                return;
            };
            (doc.panel.clone(), doc.panel_id)
        };
        self.app.update(cx, |app, cx| {
            app.set_active(id);
            cx.notify();
        });
        self.dock_area.update(cx, |area, cx| {
            area.select_panel(panel_id, window, cx);
        });
        window.focus(&panel.read(cx).focus_handle(cx), cx);
        cx.notify();
    }

    /// Load files dragged in from the desktop file manager.
    fn on_file_drop(
        &mut self,
        paths: &ExternalPaths,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let paths: Vec<PathBuf> = paths.paths().to_vec();
        if paths.is_empty() {
            return;
        }
        let mut opened = 0usize;
        for path in paths {
            if path.is_dir() {
                self.set_status(format!("Skipped folder {}", path.display()), cx);
                continue;
            }
            self.open_resolved_path(path, window, cx);
            opened += 1;
        }
        if opened > 1 {
            self.set_status(format!("Opened {opened} dropped files"), cx);
        }
    }

    fn cycle_doc(&mut self, delta: i64, window: &mut Window, cx: &mut Context<Self>) {
        let next = {
            let app = self.app.read(cx);
            if app.docs.is_empty() {
                None
            } else {
                let current = app
                    .active
                    .and_then(|id| app.docs.iter().position(|doc| doc.id == id))
                    .unwrap_or(0) as i64;
                let len = app.docs.len() as i64;
                let ix = (current + delta).rem_euclid(len) as usize;
                Some(app.docs[ix].id)
            }
        };
        if let Some(id) = next {
            self.select_doc(id, window, cx);
        }
    }

    pub fn force_close_doc(&mut self, id: u64, window: &mut Window, cx: &mut Context<Self>) {
        let panel = self.app.read(cx).doc(id).map(|doc| doc.panel.clone());
        let Some(panel) = panel else {
            return;
        };
        let name = panel.read(cx).doc_meta().name.to_string();
        self.dock_area.update(cx, |area, cx| {
            area.remove_panel(panel, window, cx);
        });
        // `on_removed` unregisters the document from AppModel. Make sure a
        // tab is always present.
        let (empty, next_active) = {
            let app = self.app.read(cx);
            (app.docs.is_empty(), app.active)
        };
        if empty {
            self.create_doc(DocumentBuffer::empty(), None, window, cx);
        } else if let Some(next) = next_active {
            self.select_doc(next, window, cx);
        }
        self.set_status(format!("Closed {name}"), cx);
    }

    pub fn close_active(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let app = self.app.read(cx);
        if app.active_map.is_some() {
            self.close_active_map(window, cx);
            return;
        }
        if app.active_strings.is_some() {
            self.close_active_strings(window, cx);
            return;
        }
        if app.active_disasm.is_some() {
            self.close_active_disasm(window, cx);
            return;
        }
        let Some(doc) = self.app.read(cx).active_doc() else {
            return;
        };
        let id = doc.id;
        let dirty = doc.dirty;
        let name = doc.name.to_string();
        if !dirty {
            self.force_close_doc(id, window, cx);
            return;
        }
        let weak_root = cx.entity().downgrade();
        window.open_alert_dialog(cx, move |alert, _, _| {
            let weak_root = weak_root.clone();
            let name = name.clone();
            alert
                .title("Close tab with unsaved changes?")
                .description(format!(
                    "{name} has changes that have not been saved. Closing it will discard them."
                ))
                .confirm()
                .ok_text("Discard changes")
                .cancel_text("Keep editing")
                .on_ok(move |_, window, cx| {
                    if let Some(root) = weak_root.upgrade() {
                        root.update(cx, |root, cx| root.force_close_doc(id, window, cx));
                    }
                    true
                })
        });
    }

    // ------------------------------------------------------------------
    // Saving
    // ------------------------------------------------------------------

    fn resolved_path_from_bar(&self, window: &Window, cx: &App) -> Result<PathBuf, String> {
        let raw = self.path_input.read(cx).value().to_string();
        let _ = window;
        resolve_path(&raw)
    }

    fn save_panel_to(
        &mut self,
        panel: Entity<FilePanel>,
        path: PathBuf,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let result = panel.update(cx, |panel, cx| panel.save_to(path.clone(), cx));
        match result {
            Ok(written) => {
                self.path_input.update(cx, |state, cx| {
                    state.set_value(path.display().to_string(), window, cx);
                });
                self.app.update(cx, |app, cx| {
                    app.push_recent(path.clone());
                    cx.notify();
                });
                self.set_status(
                    format!(
                        "Saved {} ({} bytes, {})",
                        path.display(),
                        written,
                        human_size(written)
                    ),
                    cx,
                );
                window.set_window_title(&format!("Binox — {}", path.display()));
            }
            Err(err) => {
                self.set_status(format!("Save failed: {err}"), cx);
            }
        }
    }

    pub fn save_active(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(panel) = self.active_panel(cx) else {
            return;
        };
        if let Some(path) = panel.read(cx).path().cloned() {
            self.save_panel_to(panel, path, window, cx);
            return;
        }
        match self.resolved_path_from_bar(window, cx) {
            Ok(path) => self.save_panel_to(panel, path, window, cx),
            Err(err) => {
                self.set_status(
                    format!("{err}. Type a destination path in the path bar, then press Ctrl+S again."),
                    cx,
                );
            }
        }
    }

    pub fn save_active_as(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(panel) = self.active_panel(cx) else {
            return;
        };
        match self.resolved_path_from_bar(window, cx) {
            Ok(path) => self.save_panel_to(panel, path, window, cx),
            Err(err) => self.set_status(format!("{err}. Enter a destination path first."), cx),
        }
    }

    // ------------------------------------------------------------------
    // Editing actions delegated to the active tab
    // ------------------------------------------------------------------

    pub fn goto_offset(&mut self, raw: &str, window: &mut Window, cx: &mut Context<Self>) {
        let Some(panel) = self.active_panel(cx) else {
            return;
        };
        let resolved = panel.read(cx).resolve_goto(raw);
        match resolved {
            Ok(offset) => {
                let result = panel.update(cx, |panel, cx| panel.goto_offset(offset, cx));
                match result {
                    Ok(()) => {
                        let label = panel
                            .read(cx)
                            .cursor_address_text()
                            .map(|text| format!(" ({text})"))
                            .unwrap_or_default();
                        window.focus(&panel.read(cx).focus_handle(cx), cx);
                        self.set_status(
                            format!("Jumped to {}{label}", hex_offset(offset)),
                            cx,
                        );
                    }
                    Err(err) => self.set_status(err, cx),
                }
            }
            Err(err) => self.set_status(err, cx),
        }
    }

    /// Navigate the active document to a binary address (symbol/import/function):
    /// open or focus its disassembly tab at the containing section, or fall
    /// back to the hex tab for bytecode/file-offset addresses.
    pub fn navigate_to_address(
        &mut self,
        address: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some((doc_id, file_panel)) = self
            .app
            .read(cx)
            .active_doc()
            .map(|doc| (doc.id, doc.panel.clone()))
        else {
            self.set_status("Open a document first", cx);
            return;
        };
        let Some(info) = file_panel.read(cx).binary_info.clone() else {
            self.set_status(
                format!("No binary metadata for address {}", hex_offset(address)),
                cx,
            );
            return;
        };
        // CLR IL offsets are file offsets into method bodies, not section
        // addresses; reveal them in the hex tab.
        let is_il_offset = info.clr.as_ref().is_some_and(|clr| {
            clr.methods.iter().any(|method| {
                address >= method.il_offset
                    && address < method.il_offset.saturating_add(method.il.len() as u64)
            })
        });
        if is_il_offset {
            self.select_doc(doc_id, window, cx);
            if let Some(doc) = self.app.read(cx).doc(doc_id) {
                let panel = doc.panel.clone();
                let result = panel.update(cx, |panel, cx| panel.goto_offset(address, cx));
                let _ = result;
            }
            self.set_status(format!("Bytecode offset {}", hex_offset(address)), cx);
            return;
        }

        let desc = info.describe_address(address);
        let file_offset = desc.offset.or_else(|| {
            info.sections.iter().find_map(|section| {
                (address >= section.offset
                    && address < section.offset.saturating_add(section.size))
                .then_some(address)
            })
        });
        let target_section = file_offset.and_then(|offset| {
            info.sections
                .iter()
                .filter(|section| {
                    offset >= section.offset
                        && offset < section.offset.saturating_add(section.size)
                })
                .min_by_key(|section| !section.executable)
                .map(|section| (section.clone(), offset))
        });
        if let Some((section, offset)) = target_section {
            let in_stored = address >= section.address
                && address < section.address.saturating_add(section.size);
            let listing_address = if in_stored {
                address
            } else if section.address != 0 {
                section.address + (offset - section.offset)
            } else {
                offset
            };
            self.reveal_disasm(
                doc_id,
                section.offset,
                section.name,
                listing_address,
                window,
                cx,
            );
            return;
        }
        if let Some(offset) = file_offset {
            self.select_doc(doc_id, window, cx);
            if let Some(doc) = self.app.read(cx).doc(doc_id) {
                let panel = doc.panel.clone();
                let _ = panel.update(cx, |panel, cx| panel.goto_offset(offset, cx));
            }
            self.set_status(
                format!("Address {} -> file offset {}", hex_offset(address), hex_offset(offset)),
                cx,
            );
            return;
        }
        self.set_status(
            format!("Address {} is outside mapped sections", hex_offset(address)),
            cx,
        );
    }

    /// Open a source file from a PDB/DWARF location and place the cursor at
    /// the start of the requested 1-based line/column.
    pub fn open_source_location(
        &mut self,
        path: &str,
        line: u32,
        column: u32,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let mut resolved = PathBuf::from(path);
        if !resolved.exists() && !resolved.is_absolute() {
            if let Some(dir) = self
                .app
                .read(cx)
                .active_doc()
                .and_then(|doc| doc.path.clone())
                .and_then(|path| path.parent().map(|parent| parent.to_path_buf()))
            {
                let candidate = dir.join(path);
                if candidate.exists() {
                    resolved = candidate;
                }
            }
        }
        if !resolved.exists() {
            self.set_status(format!("Source file not found: {path}"), cx);
            return;
        }
        let bytes = match std::fs::read(&resolved) {
            Ok(bytes) => bytes,
            Err(err) => {
                self.set_status(format!("Could not read {}: {err}", resolved.display()), cx);
                return;
            }
        };
        let offset = crate::source_map::line_col_to_offset(&bytes, line, column);
        let existing = self
            .app
            .read(cx)
            .find_by_path(&resolved)
            .map(|doc| doc.id);
        let id = existing.or_else(|| {
            self.open_resolved_path(resolved.clone(), window, cx);
            self.app
                .read(cx)
                .find_by_path(&resolved)
                .map(|doc| doc.id)
        });
        if let Some(id) = id {
            self.select_doc(id, window, cx);
            if let Some(doc) = self.app.read(cx).doc(id) {
                let panel = doc.panel.clone();
                let _ = panel.update(cx, |panel, cx| panel.goto_offset(offset, cx));
                window.focus(&panel.read(cx).focus_handle(cx), cx);
            }
            self.set_status(
                format!(
                    "Source {}:{} (offset {})",
                    crate::binary::dwarf::short_path(path),
                    line,
                    hex_offset(offset)
                ),
                cx,
            );
        }
    }

    pub fn find_next(&mut self, raw: &str, window: &mut Window, cx: &mut Context<Self>) {
        let Some(panel) = self.active_panel(cx) else {
            return;
        };
        let mode = match crate::search::parse_query(raw) {
            Ok(mode) => mode,
            Err(err) => {
                self.set_status(err, cx);
                return;
            }
        };
        let needles = match mode.needles() {
            Ok(needles) => needles,
            Err(err) => {
                self.set_status(err, cx);
                return;
            }
        };
        let found = panel.update(cx, |panel, cx| panel.find_needles(&needles, cx));
        if let Some((at, length)) = found {
            window.focus(&panel.read(cx).focus_handle(cx), cx);
            self.set_status(
                format!(
                    "Found {} match ({} byte{}) at {}",
                    mode.label(),
                    length,
                    if length == 1 { "" } else { "s" },
                    hex_offset(at)
                ),
                cx,
            );
        } else {
            self.set_status("Pattern not found", cx);
        }
    }

    pub fn insert_zero(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(panel) = self.active_panel(cx) else {
            return;
        };
        let result = panel.update(cx, |panel, cx| panel.insert_zero(cx));
        match result {
            Ok(()) => {
                window.focus(&panel.read(cx).focus_handle(cx), cx);
                self.set_status("Inserted 0x00 at cursor", cx);
            }
            Err(err) => self.set_status(err, cx),
        }
    }

    pub fn delete_byte(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(panel) = self.active_panel(cx) else {
            return;
        };
        let result = panel.update(cx, |panel, cx| panel.delete_at_cursor(cx));
        match result {
            Ok(true) => {
                window.focus(&panel.read(cx).focus_handle(cx), cx);
                self.set_status("Deleted byte", cx);
            }
            Ok(false) => self.set_status("Nothing to delete", cx),
            Err(err) => self.set_status(err, cx),
        }
    }

    pub fn undo_active(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(panel) = self.active_panel(cx) else {
            return;
        };
        let changed = panel.update(cx, |panel, cx| panel.undo(cx));
        window.focus(&panel.read(cx).focus_handle(cx), cx);
        if changed {
            self.set_status("Undo", cx);
        }
    }

    pub fn redo_active(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(panel) = self.active_panel(cx) else {
            return;
        };
        let changed = panel.update(cx, |panel, cx| panel.redo(cx));
        window.focus(&panel.read(cx).focus_handle(cx), cx);
        if changed {
            self.set_status("Redo", cx);
        }
    }

    // ------------------------------------------------------------------
    // Disassembly tabs
    // ------------------------------------------------------------------

    /// Reuse or create a disassembly tab for `doc_id` and bring it on screen.
    fn open_disasm_for(
        &mut self,
        doc_id: u64,
        file_panel: Entity<FilePanel>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Entity<DisasmPanel> {
        let existing = self.disasm_tabs.iter().find_map(|weak| {
            let tab = weak.upgrade()?;
            (tab.read(cx).doc_id() == doc_id).then_some(tab)
        });
        if let Some(tab) = existing {
            let panel_id = PanelId::from(tab.entity_id());
            self.dock_area.update(cx, |area, cx| {
                area.select_panel(panel_id, window, cx);
            });
            return tab;
        }

        let app = self.app.clone();
        let root = cx.entity().downgrade();
        let tab = cx.new(|cx| DisasmPanel::new(doc_id, file_panel, app, root, window, cx));
        let panel_id = PanelId::from(tab.entity_id());
        let handle = panel_handle(tab.clone());
        self.disasm_tabs.retain(|weak| weak.upgrade().is_some());
        self.disasm_tabs.push(tab.downgrade());
        self.dock_area.update(cx, |area, cx| {
            area.add_panel_view(handle, DockPlacement::Center, None, window, cx);
            area.select_panel(panel_id, window, cx);
        });
        tab
    }

    /// Open (or focus) a disassembly tab for the active document.
    pub fn open_disasm_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some((doc_id, doc_name, file_panel)) = self
            .app
            .read(cx)
            .active_doc()
            .map(|doc| (doc.id, doc.name.clone(), doc.panel.clone()))
        else {
            self.set_status("No document to disassemble", cx);
            return;
        };
        let tab = self.open_disasm_for(doc_id, file_panel, window, cx);
        window.focus(&tab.read(cx).focus_handle(cx), cx);
        self.set_status(
            format!("Disassembly: {doc_name} — choose a section and architecture"),
            cx,
        );
    }

    /// Jump to an instruction reference from another tab (Strings explorer):
    /// open or focus the document's disassembly tab, switch to the section and
    /// select the instruction at `address`.
    pub fn reveal_disasm(
        &mut self,
        doc_id: u64,
        section_offset: u64,
        section_name: String,
        address: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some((doc_name, file_panel)) = self
            .app
            .read(cx)
            .doc(doc_id)
            .map(|doc| (doc.name.clone(), doc.panel.clone()))
        else {
            self.set_status("The document for this reference is no longer open", cx);
            return;
        };
        let tab = self.open_disasm_for(doc_id, file_panel, window, cx);
        tab.update(cx, |tab, cx| {
            tab.goto_location(section_offset, &section_name, address, window, cx);
        });
        window.focus(&tab.read(cx).focus_handle(cx), cx);
        self.set_status(
            format!("Disassembly: {doc_name} at {address:#X}"),
            cx,
        );
    }

    fn close_active_disasm(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(panel_id) = self.app.read(cx).active_disasm else {
            return;
        };
        let tab = self.disasm_tabs.iter().find_map(|weak| {
            let tab = weak.upgrade()?;
            (PanelId::from(tab.entity_id()) == panel_id).then_some(tab)
        });
        self.disasm_tabs.retain(|weak| weak.upgrade().is_some());
        if let Some(tab) = tab {
            let name = tab.read(cx).doc_name().to_string();
            self.dock_area.update(cx, |area, cx| {
                area.remove_panel(tab, window, cx);
            });
            self.set_status(format!("Closed disassembly tab for {name}"), cx);
        }
        self.app.update(cx, |app, cx| {
            app.active_disasm = None;
            cx.notify();
        });
        if let Some(id) = self.app.read(cx).active {
            self.select_doc(id, window, cx);
        }
    }

    fn on_disassemble(&mut self, _: &Disassemble, window: &mut Window, cx: &mut Context<Self>) {
        self.open_disasm_tab(window, cx);
    }

    // ------------------------------------------------------------------
    // Strings / Map tabs
    // ------------------------------------------------------------------

    /// Open (or focus) the Strings explorer tab for the active document.
    pub fn open_strings_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some((doc_id, doc_name, file_panel)) = self
            .app
            .read(cx)
            .active_doc()
            .map(|doc| (doc.id, doc.name.clone(), doc.panel.clone()))
        else {
            self.set_status("No document to scan for strings", cx);
            return;
        };
        let existing = self.strings_tabs.iter().find_map(|weak| {
            let tab = weak.upgrade()?;
            (tab.read(cx).doc_id() == doc_id).then_some(tab)
        });
        if let Some(tab) = existing {
            let panel_id = PanelId::from(tab.entity_id());
            self.dock_area.update(cx, |area, cx| {
                area.select_panel(panel_id, window, cx);
            });
            window.focus(&tab.read(cx).focus_handle(cx), cx);
            self.set_status(format!("Strings: {doc_name}"), cx);
            return;
        }
        let app = self.app.clone();
        let root = cx.entity().downgrade();
        let tab = cx.new(|cx| StringsPanel::new(doc_id, file_panel, app, root, window, cx));
        let panel_id = PanelId::from(tab.entity_id());
        let handle = panel_handle(tab.clone());
        self.strings_tabs.retain(|weak| weak.upgrade().is_some());
        self.strings_tabs.push(tab.downgrade());
        self.dock_area.update(cx, |area, cx| {
            area.add_panel_view(handle, DockPlacement::Center, None, window, cx);
            area.select_panel(panel_id, window, cx);
        });
        window.focus(&tab.read(cx).focus_handle(cx), cx);
        self.set_status(format!("Strings: {doc_name}"), cx);
    }

    fn close_active_strings(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(panel_id) = self.app.read(cx).active_strings else {
            return;
        };
        let tab = self.strings_tabs.iter().find_map(|weak| {
            let tab = weak.upgrade()?;
            (PanelId::from(tab.entity_id()) == panel_id).then_some(tab)
        });
        self.strings_tabs.retain(|weak| weak.upgrade().is_some());
        if let Some(tab) = tab {
            let name = tab.read(cx).doc_name().to_string();
            self.dock_area.update(cx, |area, cx| {
                area.remove_panel(tab, window, cx);
            });
            self.set_status(format!("Closed strings tab for {name}"), cx);
        }
        self.app.update(cx, |app, cx| {
            app.active_strings = None;
            cx.notify();
        });
        if let Some(id) = self.app.read(cx).active {
            self.select_doc(id, window, cx);
        }
    }

    /// Open (or focus) a Byte Map / Entropy tab for the active document.
    pub fn open_map_tab(&mut self, kind: MapKind, window: &mut Window, cx: &mut Context<Self>) {
        let Some((doc_id, doc_name, file_panel)) = self
            .app
            .read(cx)
            .active_doc()
            .map(|doc| (doc.id, doc.name.clone(), doc.panel.clone()))
        else {
            self.set_status("No document to map", cx);
            return;
        };
        let existing = self.map_tabs.iter().find_map(|weak| {
            let tab = weak.upgrade()?;
            let tab = tab.read(cx);
            (tab.doc_id() == doc_id && tab.kind() == kind).then(|| weak.upgrade())?
        });
        if let Some(tab) = existing {
            let panel_id = PanelId::from(tab.entity_id());
            self.dock_area.update(cx, |area, cx| {
                area.select_panel(panel_id, window, cx);
            });
            window.focus(&tab.read(cx).focus_handle(cx), cx);
            self.set_status(format!("{}: {doc_name}", kind_heading(kind)), cx);
            return;
        }
        let app = self.app.clone();
        let root = cx.entity().downgrade();
        let tab = cx.new(|cx| MapPanel::new(kind, doc_id, file_panel, app, root, cx));
        let panel_id = PanelId::from(tab.entity_id());
        let handle = panel_handle(tab.clone());
        self.map_tabs.retain(|weak| weak.upgrade().is_some());
        self.map_tabs.push(tab.downgrade());
        self.dock_area.update(cx, |area, cx| {
            area.add_panel_view(handle, DockPlacement::Center, None, window, cx);
            area.select_panel(panel_id, window, cx);
        });
        window.focus(&tab.read(cx).focus_handle(cx), cx);
        self.set_status(format!("{}: {doc_name}", kind_heading(kind)), cx);
    }

    fn close_active_map(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(panel_id) = self.app.read(cx).active_map else {
            return;
        };
        let tab = self.map_tabs.iter().find_map(|weak| {
            let tab = weak.upgrade()?;
            (PanelId::from(tab.entity_id()) == panel_id).then_some(tab)
        });
        self.map_tabs.retain(|weak| weak.upgrade().is_some());
        if let Some(tab) = tab {
            let name = tab.read(cx).doc_name().to_string();
            self.dock_area.update(cx, |area, cx| {
                area.remove_panel(tab, window, cx);
            });
            self.set_status(format!("Closed map tab for {name}"), cx);
        }
        self.app.update(cx, |app, cx| {
            app.active_map = None;
            cx.notify();
        });
        if let Some(id) = self.app.read(cx).active {
            self.select_doc(id, window, cx);
        }
    }

    fn on_open_strings(&mut self, _: &OpenStrings, window: &mut Window, cx: &mut Context<Self>) {
        self.open_strings_tab(window, cx);
    }

    fn on_open_byte_map(&mut self, _: &OpenByteMap, window: &mut Window, cx: &mut Context<Self>) {
        self.open_map_tab(MapKind::ByteMap, window, cx);
    }

    fn on_open_entropy(&mut self, _: &OpenEntropy, window: &mut Window, cx: &mut Context<Self>) {
        self.open_map_tab(MapKind::Entropy, window, cx);
    }

    /// Select a byte range in a document's hex tab (jump from auxiliary tabs).
    pub fn reveal_range(
        &mut self,
        doc_id: u64,
        start: u64,
        length: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.select_doc(doc_id, window, cx);
        if let Some(doc) = self.app.read(cx).doc(doc_id) {
            let panel = doc.panel.clone();
            panel.update(cx, |panel, cx| panel.select_range(start, length, cx));
            window.focus(&panel.read(cx).focus_handle(cx), cx);
        }
        self.set_status(
            format!("Revealed {} ({} bytes)", hex_offset(start), length),
            cx,
        );
    }

    fn toggle_dock(
        &mut self,
        placement: DockPlacement,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.dock_area.update(cx, |area, cx| {
            area.toggle_dock(placement, window, cx);
        });
        cx.notify();
    }

    // ------------------------------------------------------------------
    // Actions
    // ------------------------------------------------------------------

    fn on_new_doc(&mut self, _: &NewDoc, window: &mut Window, cx: &mut Context<Self>) {
        self.new_doc(window, cx);
    }

    fn on_open_path(&mut self, _: &OpenPath, window: &mut Window, cx: &mut Context<Self>) {
        self.open_file_dialog(window, cx);
    }

    fn on_save_doc(&mut self, _: &SaveDoc, window: &mut Window, cx: &mut Context<Self>) {
        self.save_active(window, cx);
    }

    fn on_save_as(&mut self, _: &SaveAs, window: &mut Window, cx: &mut Context<Self>) {
        self.save_active_as(window, cx);
    }

    fn on_close_tab(&mut self, _: &CloseTab, window: &mut Window, cx: &mut Context<Self>) {
        self.close_active(window, cx);
    }

    fn on_undo(&mut self, _: &UndoEdit, window: &mut Window, cx: &mut Context<Self>) {
        self.undo_active(window, cx);
    }

    fn on_redo(&mut self, _: &RedoEdit, window: &mut Window, cx: &mut Context<Self>) {
        self.redo_active(window, cx);
    }

    fn on_next_tab(&mut self, _: &NextTab, window: &mut Window, cx: &mut Context<Self>) {
        self.cycle_doc(1, window, cx);
    }

    fn on_prev_tab(&mut self, _: &PrevTab, window: &mut Window, cx: &mut Context<Self>) {
        self.cycle_doc(-1, window, cx);
    }

    fn on_toggle_left(&mut self, _: &ToggleLeftDock, window: &mut Window, cx: &mut Context<Self>) {
        self.toggle_dock(DockPlacement::Left, window, cx);
    }

    fn on_toggle_bottom(
        &mut self,
        _: &ToggleBottomDock,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.toggle_dock(DockPlacement::Bottom, window, cx);
    }

    // ------------------------------------------------------------------
    // Rendering
    // ------------------------------------------------------------------

    fn render_top_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let dirty = self
            .app
            .read(cx)
            .active_doc()
            .is_some_and(|doc| doc.dirty);
        let doc_name: SharedString = self
            .app
            .read(cx)
            .active_doc()
            .map(|doc| doc.name.clone())
            .unwrap_or_else(|| "No document".into());
        let active_layout = self
            .active_panel(cx)
            .map(|panel| panel.read(cx).layout())
            .unwrap_or_default();
        let active_disasm = self.app.read(cx).active_disasm.is_some();
        let active_strings = self.app.read(cx).active_strings.is_some();
        let active_map = self.app.read(cx).active_map.is_some();

        let mono = cx.theme().mono_font_family.clone();
        h_flex()
            .h(px(48.0))
            .w_full()
            .flex_shrink_0()
            .px_3()
            .gap_2()
            .items_center()
            .bg(rgb(theme::BAR_BG))
            .border_b_1()
            .border_color(rgb(theme::BORDER))
            .child(
                h_flex()
                    .items_center()
                    .gap_2()
                    .flex_shrink_0()
                    .child(
                        div()
                            .w(px(22.0))
                            .h(px(22.0))
                            .rounded_md()
                            .bg(rgb(theme::ACCENT_SOFT))
                            .border_1()
                            .border_color(rgb(theme::ACCENT))
                            .flex()
                            .items_center()
                            .justify_center()
                            .font_family(mono)
                            .font_semibold()
                            .text_size(px(11.0))
                            .text_color(rgb(theme::ACCENT))
                            .child("0x"),
                    )
                    .child(
                        div()
                            .text_size(px(14.0))
                            .font_semibold()
                            .text_color(rgb(theme::TEXT))
                            .child("Binox"),
                    ),
            )
            .child(
                div()
                    .w(px(1.0))
                    .h(px(22.0))
                    .bg(rgb(theme::BORDER))
                    .flex_shrink_0(),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .items_center()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(Input::new(&self.path_input).small()),
                    ),
            )
            .child(
                Button::new("btn-open")
                    .small()
                    .outline()
                    .label("Open")
                    .tooltip("Browse for a file to open (Ctrl+O) — Enter in the path bar opens typed paths")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.open_file_dialog(window, cx);
                    })),
            )
            .child(
                Button::new("btn-new")
                    .small()
                    .ghost()
                    .label("New")
                    .tooltip("New untitled document (Ctrl+N)")
                    .on_click(cx.listener(|this, _, window, cx| this.new_doc(window, cx))),
            )
            .child(
                Button::new("btn-save")
                    .small()
                    .primary()
                    .label(if dirty { "Save*" } else { "Save" })
                    .tooltip("Save the active document (Ctrl+S)")
                    .on_click(cx.listener(|this, _, window, cx| this.save_active(window, cx))),
            )
            .child(
                Button::new("btn-save-as")
                    .small()
                    .ghost()
                    .label("Save As")
                    .tooltip("Save to the path in the address bar (Ctrl+Shift+S)")
                    .on_click(cx.listener(|this, _, window, cx| this.save_active_as(window, cx))),
            )
            .child(
                Button::new("btn-close")
                    .small()
                    .ghost()
                    .label("Close")
                    .tooltip("Close the active tab (Ctrl+W)")
                    .on_click(cx.listener(|this, _, window, cx| this.close_active(window, cx))),
            )
            .child(
                h_flex()
                    .items_center()
                    .gap_0p5()
                    .flex_shrink_0()
                    .child(
                        div()
                            .pr_1()
                            .text_size(px(9.5))
                            .font_semibold()
                            .text_color(rgb(theme::FAINT))
                            .child("LAYOUT"),
                    )
                    .children(HexLayout::ALL.into_iter().enumerate().map(|(ix, layout)| {
                        let active = layout == active_layout;
                        Button::new(("layout-btn", ix))
                            .xsmall()
                            .ghost()
                            .label(layout.label())
                            .tooltip(layout.description())
                            .selected(active)
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.set_layout(layout, window, cx);
                            }))
                    })),
            )
            .child(
                Button::new("btn-disasm")
                    .small()
                    .ghost()
                    .label("Disasm")
                    .selected(active_disasm)
                    .tooltip("Open a disassembly tab for the active file (Ctrl+D)")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.open_disasm_tab(window, cx);
                    })),
            )
            .child(
                Button::new("btn-strings")
                    .xsmall()
                    .ghost()
                    .label("Strings")
                    .selected(active_strings)
                    .tooltip("Scan the active file for strings (ASCII / UTF-8 / UTF-16)")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.open_strings_tab(window, cx);
                    })),
            )
            .child(
                Button::new("btn-map")
                    .xsmall()
                    .ghost()
                    .label("Map")
                    .selected(active_map)
                    .tooltip("Open the 2D byte map for the active file")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.open_map_tab(MapKind::ByteMap, window, cx);
                    })),
            )
            .child(
                Button::new("btn-entropy")
                    .xsmall()
                    .ghost()
                    .label("Entropy")
                    .selected(active_map)
                    .tooltip("Open the Shannon entropy map for the active file")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.open_map_tab(MapKind::Entropy, window, cx);
                    })),
            )
            .child(
                div()
                    .max_w(px(200.0))
                    .min_w_0()
                    .flex()
                    .items_center()
                    .gap_1p5()
                    .when(dirty, |el| {
                        el.child(
                            div()
                                .w(px(7.0))
                                .h(px(7.0))
                                .flex_shrink_0()
                                .rounded_full()
                                .bg(rgb(theme::DIRTY)),
                        )
                    })
                    .child(
                        div()
                            .min_w_0()
                            .text_size(px(11.5))
                            .text_color(rgb(theme::MUTED))
                            .child(doc_name),
                    ),
            )
    }

    fn dock_button(
        &self,
        id: &'static str,
        icon: IconName,
        placement: DockPlacement,
        tooltip: &'static str,
        cx: &mut Context<Self>,
    ) -> Button {
        let open = self.dock_area.read(cx).is_dock_open(placement);
        Button::new(id)
            .ghost()
            .xsmall()
            .icon(icon)
            .tooltip(tooltip)
            .selected(open)
            .on_click(cx.listener(move |this, _, window, cx| {
                this.toggle_dock(placement, window, cx);
            }))
    }
}

impl Render for Binox {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let status = self.app.read(cx).status.clone();
        let active_info: Option<(SharedString, bool, u64, u64, usize, u64, Option<String>)> = {
            let app = self.app.read(cx);
            app.active_doc().map(|doc| {
                let panel = doc.panel.read(cx);
                (
                    doc.name.clone(),
                    doc.dirty,
                    doc.len,
                    doc.cursor,
                    panel.buffer().undo_depth(),
                    panel.buffer().owned_bytes(),
                    panel.cursor_address_text(),
                )
            })
        };

        let left_toggle = self.dock_button(
            "status-toggle-left",
            IconName::PanelLeft,
            DockPlacement::Left,
            "Toggle Files panel (Ctrl+B)",
            cx,
        );
        let bottom_toggle = self.dock_button(
            "status-toggle-bottom",
            IconName::PanelBottom,
            DockPlacement::Bottom,
            "Toggle Tools panel (Ctrl+J)",
            cx,
        );

        let mut bar = StatusBar::new()
            .left(
                h_flex()
                    .items_center()
                    .gap_0p5()
                    .child(left_toggle)
                    .child(bottom_toggle),
            )
            .left(
                div()
                    .w(px(1.0))
                    .h(px(14.0))
                    .bg(rgb(theme::BORDER))
                    .mx_1(),
            )
            .left(
                div()
                    .text_size(px(11.5))
                    .text_color(rgb(theme::ASCII_PRINT))
                    .child(status),
            );

        if let Some((name, dirty, len, cursor, undo_depth, owned, address_text)) = active_info {
            let mut right = h_flex()
                .items_center()
                .gap_2()
                .text_size(px(11.5))
                .text_color(rgb(theme::MUTED))
                .child(format!(
                    "{} · cursor {} · {} bytes ({})",
                    name,
                    if len == 0 { "—".to_string() } else { hex_offset(cursor) },
                    len,
                    human_size(len)
                ));
            if let Some(address_text) = address_text {
                right = right.child(
                    div()
                        .text_size(px(10.5))
                        .text_color(rgb(theme::ACCENT))
                        .child(address_text),
                );
            }
            right = right
                .child(
                    div()
                        .text_color(rgb(if dirty { theme::DIRTY } else { theme::SUCCESS }))
                        .child(if dirty { "unsaved" } else { "saved" }),
                )
                .child(
                    div()
                        .text_size(px(10.5))
                        .text_color(rgb(theme::FAINT))
                        .child(format!(
                            "undo {} · overlay {} · {} pieces",
                            undo_depth,
                            human_size(owned),
                            self.app
                                .read(cx)
                                .active_doc()
                                .map(|doc| doc.panel.read(cx).buffer().piece_count())
                                .unwrap_or(0)
                        )),
                );
            bar = bar.right(right);
        }

        v_flex()
            .id("binox-root")
            .relative()
            .size_full()
            .bg(rgb(theme::APP_BG))
            .text_color(rgb(theme::TEXT))
            .on_action(cx.listener(Self::on_new_doc))
            .on_action(cx.listener(Self::on_open_path))
            .on_action(cx.listener(Self::on_save_doc))
            .on_action(cx.listener(Self::on_save_as))
            .on_action(cx.listener(Self::on_close_tab))
            .on_action(cx.listener(Self::on_undo))
            .on_action(cx.listener(Self::on_redo))
            .on_action(cx.listener(Self::on_next_tab))
            .on_action(cx.listener(Self::on_prev_tab))
            .on_action(cx.listener(Self::on_disassemble))
            .on_action(cx.listener(Self::on_open_strings))
            .on_action(cx.listener(Self::on_open_byte_map))
            .on_action(cx.listener(Self::on_open_entropy))
            .on_action(cx.listener(Self::on_toggle_left))
            .on_action(cx.listener(Self::on_toggle_bottom))
            .on_drop::<ExternalPaths>(cx.listener(Self::on_file_drop))
            .child(self.render_top_bar(cx))
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_hidden()
                    .child(self.dock_area.clone()),
            )
            .child(
                div()
                    .flex_shrink_0()
                    .w_full()
                    .bg(rgb(theme::BAR_BG))
                    .border_t_1()
                    .border_color(rgb(theme::BORDER))
                    .child(bar),
            )
    }
}

fn kind_heading(kind: MapKind) -> &'static str {
    match kind {
        MapKind::ByteMap => "Byte map",
        MapKind::Entropy => "Entropy map",
    }
}
