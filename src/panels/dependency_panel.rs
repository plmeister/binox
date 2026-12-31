//! Register dependency panel (BIN-011).
//!
//! Shows reaching definitions (backward), reached uses (forward) and
//! overwritten definitions for the active listing's selected instruction.
//! Register filters match canonical families, so `eax` and `rax` (or `w0` and
//! `x0`) refer to the same dependency chain. Clicking a row navigates the
//! disassembly view to that instruction.

use std::rc::Rc;

use gpui_kit::base::{Scrollbar, ScrollbarMode};
use gpui_kit::component::dock::{BasePanel, Panel, PanelEvent};
use gpui_kit::component::{
    ActiveTheme as _, Sizable as _, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::{Input, InputEvent, InputState},
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::app_model::AppModel;
use crate::dependencies::DependencyLink;
use crate::document::Document;
use crate::theme;
use crate::workspace_view::Workspace;

const ROW_HEIGHT: f32 = 20.0;

#[derive(Clone)]
enum PanelRow {
    Header(&'static str, usize),
    Empty(&'static str),
    Link(DependencyLink),
}

pub struct DependencyPanel {
    focus_handle: FocusHandle,
    doc: Entity<Document>,
    _app: Entity<AppModel>,
    root: WeakEntity<Workspace>,
    filter_input: Entity<InputState>,
    filter: String,
    scroll: UniformListScrollHandle,
    _subscriptions: Vec<Subscription>,
}

impl DependencyPanel {
    pub fn new(
        doc: Entity<Document>,
        app: Entity<AppModel>,
        root: WeakEntity<Workspace>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let filter_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Filter register (optional, e.g. rax / eax / w0)")
        });
        let filter_sub = cx.subscribe_in(
            &filter_input,
            window,
            |this, state, ev: &InputEvent, _window, cx| {
                if matches!(ev, InputEvent::Change) {
                    this.filter = state.read(cx).value().to_string();
                    cx.notify();
                }
            },
        );
        let doc_sub = cx.observe(&doc, |_, _, cx| cx.notify());
        let app_sub = cx.observe(&app, |_, _, cx| cx.notify());
        Self {
            focus_handle: cx.focus_handle(),
            doc,
            _app: app,
            root,
            filter_input,
            filter: String::new(),
            scroll: UniformListScrollHandle::new(),
            _subscriptions: vec![filter_sub, doc_sub, app_sub],
        }
    }

    fn clear_filter(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.filter.clear();
        self.filter_input
            .update(cx, |input, cx| input.set_value("", window, cx));
        cx.notify();
    }
}

impl EventEmitter<PanelEvent> for DependencyPanel {}

impl Focusable for DependencyPanel {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl BasePanel for DependencyPanel {
    fn panel_name(&self) -> &'static str {
        "DependencyPanel"
    }

    fn closable(&self, _: &App) -> bool {
        true
    }

    fn zoomable(&self, _: &App) -> bool {
        false
    }
}

impl Panel for DependencyPanel {
    fn tab_name(&self, _: &App) -> Option<SharedString> {
        Some("Dependencies".into())
    }

    fn title(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        "Register Dependencies"
    }

    fn inner_padding(&self, _: &App) -> bool {
        false
    }
}

impl Render for DependencyPanel {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let mono = cx.theme().mono_font_family.clone();
        let doc_id = self.doc.read(cx).id;
        let filter = self.filter.trim().to_string();
        let filter_arg = (!filter.is_empty()).then_some(filter.as_str());
        let view = self.root.upgrade().and_then(|root| {
            root.read(cx)
                .dependency_snapshot(filter_arg, cx)
                .map(|view| (root, view))
        });

        let mut panel_rows: Vec<PanelRow> = Vec::new();
        let mut summary = String::new();
        let mut summary_color = theme::MUTED;
        let mut section_offset = 0u64;
        let mut section_name = String::new();
        let mut has_target = false;
        let root_weak = self.root.clone();

        if let Some((_root, (snapshot, offset, name))) = view {
            has_target = true;
            section_offset = offset;
            section_name = name;
            summary = format!(
                "{:08X}  {}  ·  reads: {}  ·  writes: {}{}{}",
                snapshot.selected_address,
                snapshot.selected_text,
                if snapshot.reads.is_empty() {
                    "-".to_string()
                } else {
                    snapshot.reads.join(", ")
                },
                if snapshot.writes.is_empty() {
                    "-".to_string()
                } else {
                    snapshot.writes.join(", ")
                },
                if snapshot.filter.is_some() {
                    "  ·  filter: "
                } else {
                    ""
                },
                snapshot.filter.clone().unwrap_or_default(),
            );
            if !snapshot.filter_matched {
                summary_color = theme::DIRTY;
                summary.push_str("  (no matching register)");
            }
            panel_rows.push(PanelRow::Header(
                "REACHING DEFINITIONS (BACKWARD)",
                snapshot.backward.len(),
            ));
            if snapshot.backward.is_empty() {
                panel_rows.push(PanelRow::Empty(
                    "No reaching definitions for the selected registers (or filter unmatched).",
                ));
            } else {
                panel_rows.extend(snapshot.backward.into_iter().map(PanelRow::Link));
            }
            panel_rows.push(PanelRow::Header(
                "REACHED USES (FORWARD)",
                snapshot.forward.len(),
            ));
            if snapshot.forward.is_empty() {
                panel_rows.push(PanelRow::Empty(
                    "No uses reached by the selected register writes.",
                ));
            } else {
                panel_rows.extend(snapshot.forward.into_iter().map(PanelRow::Link));
            }
            panel_rows.push(PanelRow::Header(
                "OVERWRITTEN DEFINITIONS",
                snapshot.overwritten.len(),
            ));
            if snapshot.overwritten.is_empty() {
                panel_rows.push(PanelRow::Empty(
                    "This instruction does not overwrite a previous definition.",
                ));
            } else {
                panel_rows.extend(snapshot.overwritten.into_iter().map(PanelRow::Link));
            }
        }

        let controls = h_flex()
            .gap_2()
            .items_center()
            .flex_wrap()
            .child(
                div()
                    .text_size(px(10.0))
                    .font_semibold()
                    .text_color(rgb(theme::MUTED))
                    .child("REGISTER DEPENDENCIES"),
            )
            .child(
                div()
                    .w(px(220.0))
                    .child(Input::new(&self.filter_input).small()),
            )
            .child(
                Button::new("deps-clear-filter")
                    .xsmall()
                    .ghost()
                    .label("Clear filter")
                    .on_click(cx.listener(|this, _, window, cx| this.clear_filter(window, cx))),
            );

        let info = if !has_target {
            "Select an instruction in a disassembly listing to inspect register dependencies.".to_string()
        } else {
            summary
        };

        let header = h_flex()
            .w_full()
            .px_2()
            .h(px(21.0))
            .gap_2()
            .items_center()
            .flex_shrink_0()
            .bg(rgb(theme::HEX_HEADER_BG))
            .border_b_1()
            .border_color(rgb(theme::HEX_BORDER))
            .font_family(mono.clone())
            .text_size(px(9.5))
            .font_semibold()
            .text_color(rgb(theme::HEADER_TEXT))
            .child(div().w(px(92.0)).flex_shrink_0().child("ADDRESS"))
            .child(div().w(px(78.0)).flex_shrink_0().child("REGISTER"))
            .child(div().flex_1().min_w_0().child("INSTRUCTION"));

        let rows = Rc::new(panel_rows);
        let row_count = rows.len();
        let rows_for_list = rows.clone();
        let mono_rows = mono.clone();
        let body: AnyElement = if row_count == 0 {
            div()
                .p_3()
                .text_size(px(10.5))
                .text_color(rgb(theme::MUTED))
                .child("No dependency data for the current selection.")
                .into_any_element()
        } else {
            uniform_list("deps-rows", row_count, move |range, _window, _cx| {
                let mut out = Vec::with_capacity(range.len());
                for ix in range {
                    match &rows_for_list[ix] {
                        PanelRow::Header(title, count) => {
                            out.push(
                                h_flex()
                                    .h(px(ROW_HEIGHT))
                                    .w_full()
                                    .px_2()
                                    .items_center()
                                    .bg(rgb(theme::BAR_BG))
                                    .font_family(mono_rows.clone())
                                    .text_size(px(9.5))
                                    .font_semibold()
                                    .text_color(rgb(theme::ACCENT))
                                    .child(format!("{title} · {count}"))
                                    .into_any_element(),
                            );
                        }
                        PanelRow::Empty(text) => {
                            out.push(
                                div()
                                    .h(px(ROW_HEIGHT))
                                    .w_full()
                                    .px_3()
                                    .flex()
                                    .items_center()
                                    .font_family(mono_rows.clone())
                                    .text_size(px(9.5))
                                    .text_color(rgb(theme::MUTED))
                                    .child(*text)
                                    .into_any_element(),
                            );
                        }
                        PanelRow::Link(link) => {
                            let link = link.clone();
                            let target_address = link.address;
                            let target_root = root_weak.clone();
                            let target_section = section_name.clone();
                            let merge_badge = div()
                                .flex_shrink_0()
                                .text_size(px(8.5))
                                .text_color(rgb(theme::DIRTY))
                                .when(link.branch_merge, |el| el.child("merge"));
                            out.push(
                                h_flex()
                                    .id(("deps-row", ix))
                                    .h(px(ROW_HEIGHT))
                                    .w_full()
                                    .px_2()
                                    .gap_2()
                                    .items_center()
                                    .font_family(mono_rows.clone())
                                    .text_size(px(10.0))
                                    .bg(rgb(if ix % 2 == 0 {
                                        theme::HEX_BG
                                    } else {
                                        theme::PANEL_BG
                                    }))
                                    .cursor_pointer()
                                    .on_click(move |_, window, cx| {
                                        if let Some(root) = target_root.upgrade() {
                                            let section_name = target_section.clone();
                                            root.update(cx, |root, cx| {
                                                root.reveal_disasm(
                                                    doc_id,
                                                    section_offset,
                                                    section_name,
                                                    target_address,
                                                    window,
                                                    cx,
                                                );
                                            });
                                        }
                                    })
                                    .child(
                                        div()
                                            .w(px(92.0))
                                            .flex_shrink_0()
                                            .text_color(rgb(theme::OFFSET_TEXT))
                                            .child(format!("{:08X}", link.address)),
                                    )
                                    .child(
                                        div()
                                            .w(px(78.0))
                                            .flex_shrink_0()
                                            .text_color(rgb(theme::SUCCESS))
                                            .child(link.register.clone()),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .text_color(rgb(theme::TEXT))
                                            .child(link.text.clone()),
                                    )
                                    .child(merge_badge)
                                    .into_any_element(),
                            );
                        }
                    }
                }
                out
            })
            .track_scroll(&self.scroll)
            .size_full()
            .into_any_element()
        };

        v_flex()
            .size_full()
            .bg(rgb(theme::PANEL_BG))
            .text_color(rgb(theme::TEXT))
            .overflow_hidden()
            .child(
                v_flex()
                    .flex_shrink_0()
                    .gap_1p5()
                    .px_3()
                    .py_2()
                    .border_b_1()
                    .border_color(rgb(theme::BORDER))
                    .bg(rgb(theme::BAR_BG))
                    .child(controls)
                    .child(
                        div()
                            .text_size(px(10.0))
                            .text_color(rgb(summary_color))
                            .child(info),
                    ),
            )
            .child(header)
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
                        Scrollbar::vertical(&self.scroll)
                            .id("deps-scrollbar")
                            .mode(ScrollbarMode::Always)
                            .viewport_from_layout(),
                    ),
            )
    }
}
