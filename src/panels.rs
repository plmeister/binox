//! Dockable side panels: Files (left), Inspector (right) and Tools (bottom).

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
use crate::util::human_size;
use crate::workspace::Binox;

fn run_in_root(
    root: &WeakEntity<Binox>,
    window: &mut Window,
    cx: &mut App,
    f: impl FnOnce(&mut Binox, &mut Window, &mut Context<Binox>),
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
    v_flex().gap_0p5().child(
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

mod files_panel;
mod symbols_panel;
mod tools_panel;

pub use files_panel::FilesPanel;
pub use symbols_panel::SymbolsPanel;
pub use tools_panel::ToolsPanel;
