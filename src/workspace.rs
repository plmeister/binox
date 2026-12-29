//! Application host: global menus/actions and the workspace list. Each open
//! file lives in its own [`Workspace`] entity (one shared document with its own
//! hex/disassembly/strings/map views and panels). A workspace can be shown in
//! the main window's content area or popped out into its own top-level window
//! and docked back again.

use std::collections::HashMap;
use std::path::PathBuf;

use gpui_kit::component::{
    Sizable as _, StyledExt as _, Theme, ThemeMode, WindowExt as _, scroll::ScrollableElement as _,
    button::{Button, ButtonVariants as _},
    h_flex, v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::app_model::AppModel;
use crate::disasm::DisasmOptions;
use crate::buffer::DocumentBuffer;
use crate::theme;
use crate::util::{human_size, resolve_path};
use crate::workspace_view::Workspace;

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
        NewHexView,
        NewDisasmView,
        ToggleNavigator,
        OpenCursorData,
        OpenInstructionSearch,
        OpenDependencies,
        OpenCompare,
        OpenStructures,
        PopOutWorkspace,
        DockWorkspace,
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

pub struct Binox {
    app: Entity<AppModel>,
    workspaces: Vec<Entity<Workspace>>,
    /// Popped-out workspaces and their top-level windows.
    popouts: HashMap<u64, AnyWindowHandle>,
    _subscriptions: Vec<Subscription>,
}

impl Binox {
    pub fn new(
        initial_path: Option<PathBuf>,
        startup_tab: StartupTab,
        options: DisasmOptions,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        window.set_window_title("Binox");
        let app = cx.new(|_| {
            let mut app = AppModel::new();
            app.disasm_options = options;
            app
        });
        let mut this = Self {
            app,
            workspaces: Vec::new(),
            popouts: HashMap::new(),
            _subscriptions: Vec::new(),
        };

        let (buffer, doc_path, open_error, opened_len) = match &initial_path {
            Some(path) => match DocumentBuffer::open(path) {
                Ok(buffer) => {
                    let len = buffer.len();
                    (buffer, Some(path.clone()), None, Some(len))
                }
                Err(err) => (
                    DocumentBuffer::empty(),
                    None,
                    Some(format!("Could not open {}: {err}", path.display())),
                    None,
                ),
            },
            None => (DocumentBuffer::empty(), None, None, None),
        };

        let id = this.create_workspace(buffer, doc_path.clone(), startup_tab, window, cx);
        if let Some(message) = open_error {
            this.set_status(message, cx);
        } else if let Some(path) = &doc_path {
            this.set_workspace_status(
                id,
                format!(
                    "Opened {} ({} bytes, {})",
                    path.display(),
                    opened_len.unwrap_or(0),
                    human_size(opened_len.unwrap_or(0))
                ),
                cx,
            );
        } else {
            this.set_workspace_status(id, "New untitled document", cx);
        }

        let app_sub = cx.observe(&this.app, |_, _, cx| cx.notify());
        this._subscriptions.push(app_sub);

        let weak = cx.entity().downgrade();
        let closed_sub = cx.on_window_closed(move |cx, window_id| {
            if let Some(weak) = weak.upgrade() {
                let _ = weak.update(cx, |this, cx| this.on_popup_closed(window_id, cx));
            }
        });
        this._subscriptions.push(closed_sub);
        this
    }

    // ------------------------------------------------------------------
    // Workspace lifecycle
    // ------------------------------------------------------------------

    pub fn workspace_entity(&self, id: u64, cx: &App) -> Option<Entity<Workspace>> {
        self.workspaces
            .iter()
            .find(|ws| ws.read(cx).id == id)
            .cloned()
    }

    fn active_workspace_entity(&self, cx: &App) -> Option<Entity<Workspace>> {
        let id = self.app.read(cx).active?;
        let entry = self.app.read(cx).workspace(id)?;
        if entry.popped {
            return None;
        }
        self.workspace_entity(id, cx)
    }

    pub fn create_workspace(
        &mut self,
        buffer: DocumentBuffer,
        path: Option<PathBuf>,
        startup_tab: StartupTab,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> u64 {
        let id = self.app.update(cx, |app, _| app.allocate_id());
        let app = self.app.clone();
        let host = cx.entity().downgrade();
        let ws = cx.new(|cx| {
            Workspace::new(id, app, host, buffer, path, startup_tab, window, cx)
        });
        self.workspaces.push(ws);
        self.app.update(cx, |app, cx| {
            app.set_active(id);
            cx.notify();
        });
        cx.notify();
        id
    }

    fn set_workspace_status(
        &mut self,
        id: u64,
        message: impl Into<SharedString>,
        cx: &mut Context<Self>,
    ) {
        if let Some(ws) = self.workspace_entity(id, cx) {
            ws.update(cx, |ws, cx| ws.set_status(message, cx));
        }
    }

    pub fn set_status(&mut self, message: impl Into<SharedString>, cx: &mut Context<Self>) {
        self.app.update(cx, |app, cx| {
            app.set_status(message);
            cx.notify();
        });
        cx.notify();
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

    pub fn open_resolved_path(
        &mut self,
        path: PathBuf,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<u64> {
        if let Some(id) = self.app.read(cx).find_by_path(&path).map(|entry| entry.id) {
            self.activate_workspace(id, window, cx);
            self.set_workspace_status(
                id,
                format!("Already open: {}", path.display()),
                cx,
            );
            return Some(id);
        }
        match DocumentBuffer::open(&path) {
            Ok(buffer) => {
                let len = buffer.len();
                let id =
                    self.create_workspace(buffer, Some(path.clone()), StartupTab::None, window, cx);
                self.set_workspace_status(
                    id,
                    format!(
                        "Opened {} ({} bytes, {})",
                        path.display(),
                        len,
                        human_size(len)
                    ),
                    cx,
                );
                Some(id)
            }
            Err(err) => {
                self.set_status(format!("Could not open {}: {err}", path.display()), cx);
                None
            }
        }
    }

    /// Reveal a byte range in the workspace for `path`, opening it first when
    /// it is not already open. Used by the compare panel's second-side links.
    pub(crate) fn reveal_path_range(
        &mut self,
        path: PathBuf,
        offset: u64,
        length: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(id) = self.open_resolved_path(path.clone(), window, cx) else {
            return;
        };
        if let Some(ws) = self.workspace_entity(id, cx) {
            ws.update(cx, |ws, cx| {
                ws.reveal_range(id, offset, length, window, cx);
                ws.set_status(
                    format!(
                        "Revealed {} ({} bytes) in {}",
                        crate::util::hex_offset(offset),
                        length,
                        path.display()
                    ),
                    cx,
                );
            });
        }
    }

    /// Open the platform's native file picker and load every chosen file in
    /// its own workspace.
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
                this.update(cx, |host, cx| match result {
                    Ok(Ok(Some(paths))) if !paths.is_empty() => {
                        let count = paths.len();
                        for path in paths {
                            if path.is_dir() {
                                host.set_status(
                                    format!("Skipped folder {}", path.display()),
                                    cx,
                                );
                            } else {
                                host.open_resolved_path(path, window, cx);
                            }
                        }
                        if count > 1 {
                            host.set_status(format!("Opened {count} files"), cx);
                        }
                    }
                    Ok(Ok(_)) => {}
                    Ok(Err(err)) => {
                        host.set_status(format!("File picker error: {err}"), cx);
                    }
                    Err(_) => {}
                });
            });
        })
        .detach();
    }

    pub fn activate_workspace(
        &mut self,
        id: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(entry) = self.app.read(cx).workspace(id).cloned() else {
            return;
        };
        if entry.popped {
            if let Some(handle) = self.popouts.get(&id).copied() {
                let _ = handle.update(cx, |_, window, _| window.activate_window());
            } else {
                self.app.update(cx, |app, cx| {
                    app.set_popped(id, false);
                    app.set_active(id);
                    cx.notify();
                });
                cx.notify();
            }
            return;
        }
        self.app.update(cx, |app, cx| {
            app.set_active(id);
            cx.notify();
        });
        if let Some(ws) = self.workspace_entity(id, cx) {
            ws.update(cx, |ws, cx| {
                if let Some(panel) = ws.current_hex_panel(cx) {
                    window.focus(&panel.read(cx).focus_handle(cx), cx);
                }
            });
        }
        cx.notify();
    }

    pub fn cycle_workspace(
        &mut self,
        delta: i64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let next = {
            let app = self.app.read(cx);
            let ids: Vec<u64> = app
                .workspaces
                .iter()
                .filter(|entry| !entry.popped)
                .map(|entry| entry.id)
                .collect();
            if ids.is_empty() {
                None
            } else {
                let current = app
                    .active
                    .and_then(|id| ids.iter().position(|&candidate| candidate == id))
                    .unwrap_or(0) as i64;
                let len = ids.len() as i64;
                Some(ids[(current + delta).rem_euclid(len) as usize])
            }
        };
        if let Some(id) = next {
            self.activate_workspace(id, window, cx);
        }
    }

    pub fn pop_out_workspace(
        &mut self,
        id: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(handle) = self.popouts.get(&id).copied() {
            let _ = handle.update(cx, |_, window, _| window.activate_window());
            return;
        }
        let Some(entity) = self.workspace_entity(id, cx) else {
            return;
        };
        self.app.update(cx, |app, cx| {
            app.set_popped(id, true);
            cx.notify();
        });
        let bounds = Bounds::centered(None, size(px(1100.0), px(760.0)), cx);
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            window_min_size: Some(Size {
                width: px(720.0),
                height: px(480.0),
            }),
            ..Default::default()
        };
        let task = gpui_kit::open_window(options, cx, move |window, _cx| {
            window.set_window_title("Binox — Workspace");
            entity.clone()
        });
        let weak = cx.entity().downgrade();
        cx.spawn_in(window, async move |_this, window| {
            if let Ok((handle, _workspace)) = task.await {
                let _ = window.update(|_, cx| {
                    if let Some(weak) = weak.upgrade() {
                        let _ = weak.update(cx, |host, cx| {
                            host.popouts.insert(id, handle);
                            cx.notify();
                        });
                    }
                });
            }
        })
        .detach();
        cx.notify();
    }

    pub fn dock_workspace(
        &mut self,
        id: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(handle) = self.popouts.remove(&id) {
            let _ = handle.update(cx, |_, window, _| window.remove_window());
        }
        self.app.update(cx, |app, cx| {
            app.set_popped(id, false);
            app.set_active(id);
            cx.notify();
        });
        if let Some(ws) = self.workspace_entity(id, cx) {
            ws.update(cx, |ws, cx| {
                if let Some(panel) = ws.current_hex_panel(cx) {
                    window.focus(&panel.read(cx).focus_handle(cx), cx);
                }
            });
        }
        cx.notify();
    }

    fn on_popup_closed(&mut self, window_id: WindowId, cx: &mut Context<Self>) {
        let popped_id = self
            .popouts
            .iter()
            .find_map(|(&id, handle)| (handle.window_id() == window_id).then_some(id));
        let Some(id) = popped_id else {
            return;
        };
        self.popouts.remove(&id);
        let still_exists = self.app.read(cx).workspace(id).is_some();
        if still_exists {
            self.app.update(cx, |app, cx| {
                app.set_popped(id, false);
                let other = app
                    .workspaces
                    .iter()
                    .find(|entry| entry.id != id && !entry.popped)
                    .map(|entry| entry.id);
                if let Some(other) = other {
                    app.set_active(other);
                } else {
                    app.set_active(id);
                }
                cx.notify();
            });
        }
        cx.notify();
    }

    pub fn close_workspace(
        &mut self,
        id: u64,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(handle) = self.popouts.remove(&id) {
            let _ = handle.update(cx, |_, window, _| window.remove_window());
        }
        self.workspaces
            .retain(|ws| ws.read(cx).id != id);
        self.app.update(cx, |app, cx| {
            app.remove_workspace(id);
            cx.notify();
        });
        cx.notify();
    }

    pub fn close_workspace_confirm(
        &mut self,
        id: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(ws) = self.workspace_entity(id, cx) else {
            return;
        };
        let (dirty, name) = {
            let ws = ws.read(cx);
            let doc = ws.doc.read(cx);
            (doc.buffer.is_dirty(), doc.name.to_string())
        };
        if !dirty {
            self.close_workspace(id, window, cx);
            return;
        }
        let weak_host = cx.entity().downgrade();
        window.open_alert_dialog(cx, move |alert, _, _| {
            let weak_host = weak_host.clone();
            let name = name.clone();
            alert
                .title("Close workspace with unsaved changes?")
                .description(format!(
                    "{name} has changes that have not been saved. Closing it will discard them."
                ))
                .confirm()
                .ok_text("Discard changes")
                .cancel_text("Keep editing")
                .on_ok(move |_, window, cx| {
                    if let Some(host) = weak_host.upgrade() {
                        host.update(cx, |host, cx| host.close_workspace(id, window, cx));
                    }
                    true
                })
        });
    }

    // ------------------------------------------------------------------
    // Actions routed to the active workspace
    // ------------------------------------------------------------------

    fn on_new_doc(&mut self, _: &NewDoc, window: &mut Window, cx: &mut Context<Self>) {
        let id =
            self.create_workspace(DocumentBuffer::empty(), None, StartupTab::None, window, cx);
        self.set_workspace_status(id, "New untitled document", cx);
    }

    fn on_open_path(&mut self, _: &OpenPath, window: &mut Window, cx: &mut Context<Self>) {
        self.open_file_dialog(window, cx);
    }

    fn on_save_doc(&mut self, _: &SaveDoc, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(ws) = self.active_workspace_entity(cx) {
            ws.update(cx, |ws, cx| ws.save_active(window, cx));
        }
    }

    fn on_save_as(&mut self, _: &SaveAs, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(ws) = self.active_workspace_entity(cx) {
            ws.update(cx, |ws, cx| ws.save_active_as(window, cx));
        }
    }

    fn on_close_tab(&mut self, _: &CloseTab, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(ws) = self.active_workspace_entity(cx) {
            ws.update(cx, |ws, cx| ws.close_active(window, cx));
        }
    }

    fn on_undo(&mut self, _: &UndoEdit, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(ws) = self.active_workspace_entity(cx) {
            ws.update(cx, |ws, cx| ws.undo_active(window, cx));
        }
    }

    fn on_redo(&mut self, _: &RedoEdit, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(ws) = self.active_workspace_entity(cx) {
            ws.update(cx, |ws, cx| ws.redo_active(window, cx));
        }
    }

    fn on_next_tab(&mut self, _: &NextTab, window: &mut Window, cx: &mut Context<Self>) {
        self.cycle_workspace(1, window, cx);
    }

    fn on_prev_tab(&mut self, _: &PrevTab, window: &mut Window, cx: &mut Context<Self>) {
        self.cycle_workspace(-1, window, cx);
    }

    fn on_disassemble(&mut self, _: &Disassemble, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(ws) = self.active_workspace_entity(cx) {
            ws.update(cx, |ws, cx| ws.open_disasm_tab(window, cx));
        }
    }

    fn on_open_strings(&mut self, _: &OpenStrings, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(ws) = self.active_workspace_entity(cx) {
            ws.update(cx, |ws, cx| ws.open_strings_tab(window, cx));
        }
    }

    fn on_open_byte_map(&mut self, _: &OpenByteMap, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(ws) = self.active_workspace_entity(cx) {
            ws.update(cx, |ws, cx| {
                ws.open_map_tab(crate::map_panel::MapKind::ByteMap, window, cx)
            });
        }
    }

    fn on_open_entropy(&mut self, _: &OpenEntropy, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(ws) = self.active_workspace_entity(cx) {
            ws.update(cx, |ws, cx| {
                ws.open_map_tab(crate::map_panel::MapKind::Entropy, window, cx)
            });
        }
    }

    fn on_new_hex_view(&mut self, _: &NewHexView, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(ws) = self.active_workspace_entity(cx) {
            ws.update(cx, |ws, cx| ws.new_hex_view(window, cx));
        }
    }

    fn on_new_disasm_view(
        &mut self,
        _: &NewDisasmView,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(ws) = self.active_workspace_entity(cx) {
            ws.update(cx, |ws, cx| ws.new_disasm_view(window, cx));
        }
    }

    fn on_toggle_left(&mut self, _: &ToggleLeftDock, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(ws) = self.active_workspace_entity(cx) {
            ws.update(cx, |ws, cx| ws.toggle_navigator_action(window, cx));
        }
    }

    fn on_toggle_bottom(
        &mut self,
        _: &ToggleBottomDock,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(ws) = self.active_workspace_entity(cx) {
            ws.update(cx, |ws, cx| ws.toggle_bottom_dock(window, cx));
        }
    }

    fn on_toggle_navigator(
        &mut self,
        _: &ToggleNavigator,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(ws) = self.active_workspace_entity(cx) {
            ws.update(cx, |ws, cx| ws.toggle_navigator_action(window, cx));
        }
    }

    fn on_open_cursor_data(
        &mut self,
        _: &OpenCursorData,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(ws) = self.active_workspace_entity(cx) {
            ws.update(cx, |ws, cx| ws.open_cursor_data_action(window, cx));
        }
    }

    fn on_open_structures(
        &mut self,
        _: &OpenStructures,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(ws) = self.active_workspace_entity(cx) {
            ws.update(cx, |ws, cx| ws.open_structures_action(window, cx));
        }
    }

    fn on_open_instruction_search(
        &mut self,
        _: &OpenInstructionSearch,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(ws) = self.active_workspace_entity(cx) {
            ws.update(cx, |ws, cx| ws.open_instruction_search_action(window, cx));
        }
    }

    fn on_open_compare(
        &mut self,
        _: &OpenCompare,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(ws) = self.active_workspace_entity(cx) {
            ws.update(cx, |ws, cx| ws.open_compare_action(window, cx));
        }
    }

    fn on_open_dependencies(
        &mut self,
        _: &OpenDependencies,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(ws) = self.active_workspace_entity(cx) {
            ws.update(cx, |ws, cx| ws.open_dependency_action(window, cx));
        }
    }

    fn on_pop_out_workspace(
        &mut self,
        _: &PopOutWorkspace,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(id) = self.app.read(cx).active {
            self.pop_out_workspace(id, window, cx);
        }
    }

    fn on_dock_workspace(
        &mut self,
        _: &DockWorkspace,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(id) = self.app.read(cx).active {
            self.dock_workspace(id, window, cx);
        }
    }

    // ------------------------------------------------------------------
    // Rendering
    // ------------------------------------------------------------------

    fn render_sidebar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let entries = self.app.read(cx).workspaces.clone();
        let active = self.app.read(cx).active;
        let mut list = v_flex().flex_1().min_h_0().gap_0p5().overflow_y_scrollbar();
        for entry in entries {
            let id = entry.id;
            let selected = active == Some(id) && !entry.popped;
            let mut row = h_flex()
                .id(("workspace-row", id))
                .items_center()
                .gap_1p5()
                .w_full()
                .px_2()
                .py_1()
                .rounded_md()
                .cursor_pointer()
                .when(selected, |el| el.bg(rgb(theme::ACCENT_SOFT)))
                .hover(|style| style.bg(rgb(theme::PANEL_BG)))
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.activate_workspace(id, window, cx);
                }))
                .child(
                    div()
                        .w(px(7.0))
                        .h(px(7.0))
                        .flex_shrink_0()
                        .rounded_full()
                        .bg(rgb(if entry.dirty {
                            theme::DIRTY
                        } else if entry.popped {
                            theme::ACCENT
                        } else {
                            theme::FAINT
                        })),
                )
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .gap_0()
                        .child(
                            div()
                                .text_size(px(11.5))
                                .text_color(rgb(if selected {
                                    theme::TEXT
                                } else {
                                    theme::MUTED
                                }))
                                .child(entry.name.clone()),
                        )
                        .when_some(entry.path.as_ref(), |el, path| {
                            el.child(
                                div()
                                    .text_size(px(9.0))
                                    .text_color(rgb(theme::FAINT))
                                    .child(path.display().to_string()),
                            )
                        }),
                );
            let popped = entry.popped;
            row = row.child(
                Button::new(("workspace-pop", id))
                    .xsmall()
                    .ghost()
                    .label(if popped { "Dock" } else { "Pop" })
                    .tooltip(if popped {
                        "Dock this workspace back into the main window"
                    } else {
                        "Pop this workspace out into its own window"
                    })
                    .on_click(cx.listener(move |this, _, window, cx| {
                        if popped {
                            this.dock_workspace(id, window, cx);
                        } else {
                            this.pop_out_workspace(id, window, cx);
                        }
                    })),
            );
            row = row.child(
                Button::new(("workspace-close", id))
                    .xsmall()
                    .ghost()
                    .label("×")
                    .tooltip("Close this workspace")
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.close_workspace_confirm(id, window, cx);
                    })),
            );
            list = list.child(row);
        }
        if self.app.read(cx).workspaces.is_empty() {
            list = list.child(
                div()
                    .px_2()
                    .py_3()
                    .text_size(px(11.0))
                    .text_color(rgb(theme::FAINT))
                    .child("No workspaces open"),
            );
        }

        v_flex()
            .id("workspace-sidebar")
            .w(px(230.0))
            .h_full()
            .flex_shrink_0()
            .bg(rgb(theme::BAR_BG))
            .border_r_1()
            .border_color(rgb(theme::BORDER))
            .child(
                h_flex()
                    .px_2()
                    .py_2()
                    .items_center()
                    .justify_between()
                    .border_b_1()
                    .border_color(rgb(theme::BORDER))
                    .child(
                        div()
                            .text_size(px(10.0))
                            .font_semibold()
                            .text_color(rgb(theme::FAINT))
                            .child("WORKSPACES"),
                    )
                    .child(
                        h_flex()
                            .gap_1()
                            .child(
                                Button::new("sidebar-new")
                                    .xsmall()
                                    .ghost()
                                    .label("New")
                                    .tooltip("New workspace with an untitled document (Ctrl+N)")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        let id = this.create_workspace(
                                            DocumentBuffer::empty(),
                                            None,
                                            StartupTab::None,
                                            window,
                                            cx,
                                        );
                                        this.set_workspace_status(
                                            id,
                                            "New untitled document",
                                            cx,
                                        );
                                    })),
                            )
                            .child(
                                Button::new("sidebar-open")
                                    .xsmall()
                                    .ghost()
                                    .label("Open")
                                    .tooltip("Open a file in a new workspace (Ctrl+O)")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.open_file_dialog(window, cx);
                                    })),
                            ),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .p_1()
                    .child(list),
            )
    }

    fn render_empty(&self, cx: &mut Context<Self>) -> impl IntoElement {
        v_flex()
            .size_full()
            .items_center()
            .justify_center()
            .gap_3()
            .bg(rgb(theme::APP_BG))
            .child(
                div()
                    .text_size(px(14.0))
                    .text_color(rgb(theme::MUTED))
                    .child("No workspace is shown in the main window"),
            )
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        Button::new("empty-new")
                            .small()
                            .primary()
                            .label("New Workspace")
                            .on_click(cx.listener(|this, _, window, cx| {
                                let id = this.create_workspace(
                                    DocumentBuffer::empty(),
                                    None,
                                    StartupTab::None,
                                    window,
                                    cx,
                                );
                                this.set_workspace_status(id, "New untitled document", cx);
                            })),
                    )
                    .child(
                        Button::new("empty-open")
                            .small()
                            .outline()
                            .label("Open File…")
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.open_file_dialog(window, cx);
                            })),
                    ),
            )
    }
}

impl Render for Binox {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let active_ws = self.active_workspace_entity(cx);
        let content = match active_ws {
            Some(ws) => ws.into_any_element(),
            None => self.render_empty(cx).into_any_element(),
        };
        h_flex()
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
            .on_action(cx.listener(Self::on_new_hex_view))
            .on_action(cx.listener(Self::on_new_disasm_view))
            .on_action(cx.listener(Self::on_toggle_left))
            .on_action(cx.listener(Self::on_toggle_bottom))
            .on_action(cx.listener(Self::on_toggle_navigator))
            .on_action(cx.listener(Self::on_open_cursor_data))
            .on_action(cx.listener(Self::on_open_structures))
            .on_action(cx.listener(Self::on_open_instruction_search))
            .on_action(cx.listener(Self::on_open_dependencies))
            .on_action(cx.listener(Self::on_open_compare))
            .on_action(cx.listener(Self::on_pop_out_workspace))
            .on_action(cx.listener(Self::on_dock_workspace))
            .child(self.render_sidebar(cx))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .overflow_hidden()
                    .child(content),
            )
    }
}
