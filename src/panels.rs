//! Dockable side panels: Navigator (on demand), Tools (bottom) and Data at
//! cursor (bottom, on demand). The workspace list now lives in the main
//! window's left sidebar rather than in a docked Files panel.

use gpui_kit::component::dock::{BasePanel, Panel, PanelEvent};
use gpui_kit::component::{
    Disableable as _, Sizable as _, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::{Input, InputEvent, InputState},
    scroll::ScrollableElement as _,
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::app_model::AppModel;
use crate::theme;
use crate::workspace_view::Workspace;

/// Defer an update that needs the currently active window. `observe_in` and
/// `subscribe_in` pin an entity to the window that registered the
/// subscription, which is wrong once a workspace moves to a popped-out window;
/// resolving the active window at defer time keeps panel/workspace handlers
/// window-agnostic.
pub(crate) fn defer_active_window<T: 'static>(
    cx: &mut Context<T>,
    mut f: impl FnMut(&mut T, &mut Window, &mut Context<T>) + 'static,
) {
    let weak = cx.weak_entity();
    cx.defer(move |cx| {
        let Some(handle) = cx.active_window() else {
            return;
        };
        let _ = handle.update(cx, |_, window, cx| {
            if let Some(entity) = weak.upgrade() {
                entity.update(cx, |this, cx| f(this, window, cx));
            }
        });
    });
}

fn run_in_root(
    root: &WeakEntity<Workspace>,
    window: &mut Window,
    cx: &mut App,
    f: impl FnOnce(&mut Workspace, &mut Window, &mut Context<Workspace>),
) {
    if let Some(root) = root.upgrade() {
        root.update(cx, |root, cx| f(root, window, cx));
    }
}

fn panel_shell() -> gpui::Div {
    v_flex()
        .size_full()
        .bg(rgb(theme::PANEL_BG))
        .text_color(rgb(theme::TEXT))
        .overflow_hidden()
}

fn panel_heading(title: &'static str, hint: &'static str) -> gpui::Div {
    v_flex()
        .gap_0p5()
        .child(
            div()
                .text_size(px(11.0))
                .font_semibold()
                .text_color(rgb(theme::MUTED))
                .child(title),
        )
        .when(!hint.is_empty(), |el| {
            el.child(
                div()
                    .text_size(px(11.0))
                    .text_color(rgb(theme::FAINT))
                    .child(hint),
            )
        })
}

mod compare_panel;
mod cursor_data_panel;
mod dependency_panel;
mod function_panel;
mod instruction_search_panel;
mod structures_panel;
mod symbols_panel;
mod tools_panel;
mod xrefs_panel;

pub use compare_panel::ComparePanel;
pub use cursor_data_panel::CursorDataPanel;
pub use dependency_panel::DependencyPanel;
pub use function_panel::FunctionSummaryPanel;
pub use instruction_search_panel::InstructionSearchPanel;
pub use structures_panel::StructuresPanel;
pub use symbols_panel::SymbolsPanel;
pub use tools_panel::ToolsPanel;
pub use xrefs_panel::XrefsPanel;
