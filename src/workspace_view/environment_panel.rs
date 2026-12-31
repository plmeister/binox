use super::*;
use gpui_kit::component::dock::{BasePanel, Panel, PanelEvent};

/// Outer-dock panel wrapping one isolated [`DockEnvironment`].
///
/// The top-level workspace tab is this panel; its inner `DockArea` owns the
/// environment's primary view plus that tab's side/top/bottom sites. Because
/// environments are ordinary dock panels, the outer dock can tab them or dock
/// them alongside each other in a split.
pub(crate) struct EnvironmentPanel {
    focus_handle: FocusHandle,
    kind: EnvironmentKind,
    dock_area: Entity<DockArea>,
    workspace: WeakEntity<Workspace>,
}

impl EnvironmentPanel {
    pub(super) fn new(
        kind: EnvironmentKind,
        dock_area: Entity<DockArea>,
        workspace: WeakEntity<Workspace>,
        cx: &mut Context<Self>,
    ) -> Self {
        let focus_handle = cx.focus_handle();
        let _ = &workspace;
        Self {
            focus_handle,
            kind,
            dock_area,
            workspace,
        }
    }
}

impl EventEmitter<PanelEvent> for EnvironmentPanel {}

impl Focusable for EnvironmentPanel {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl BasePanel for EnvironmentPanel {
    fn panel_name(&self) -> &'static str {
        "WorkspaceEnvironment"
    }

    fn closable(&self, cx: &App) -> bool {
        self.workspace
            .upgrade()
            .is_some_and(|ws| ws.read(cx).environment_count() > 1)
    }

    fn zoomable(&self, _: &App) -> bool {
        false
    }

    fn set_active(&mut self, active: bool, window: &mut Window, cx: &mut Context<Self>) {
        if !active {
            return;
        }
        let panel_id = PanelId::from(cx.entity().entity_id());
        if let Some(ws) = self.workspace.upgrade() {
            ws.update(cx, |ws, cx| {
                ws.on_environment_panel_activated(panel_id, window, cx);
            });
        }
    }

    fn on_removed(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let workspace = self.workspace.clone();
        let panel_id = PanelId::from(cx.entity().entity_id());
        cx.defer(move |cx| {
            let Some(handle) = cx.active_window() else {
                return;
            };
            let _ = handle.update(cx, |_, window, cx| {
                if let Some(ws) = workspace.upgrade() {
                    ws.update(cx, |ws, cx| {
                        ws.handle_environment_panel_removed(panel_id, window, cx);
                    });
                }
            });
        });
    }
}

impl Panel for EnvironmentPanel {
    fn tab_name(&self, _: &App) -> Option<SharedString> {
        Some(self.kind.title().into())
    }

    fn title(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        self.kind.title()
    }

    fn inner_padding(&self, _: &App) -> bool {
        false
    }
}

impl Render for EnvironmentPanel {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .size_full()
            .overflow_hidden()
            .child(self.dock_area.clone())
    }
}
