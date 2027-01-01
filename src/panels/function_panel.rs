//! Function summary panel: shows the selected function's boundaries, origin,
//! size and its callers, callees and referenced strings from the active
//! disassembly listing's call graph.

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
use gpui_kit::*;

use crate::document::Document;
use crate::theme;
use crate::workspace_view::Workspace;

const ROW_HEIGHT: f32 = 20.0;

#[derive(Clone)]
enum Row {
    Header(&'static str, usize),
    Empty(&'static str),
    Info(String, String),
    Entry {
        tag: &'static str,
        name: String,
        detail: String,
        address: u64,
        section_offset: u64,
        section_name: String,
    },
    StringRef {
        value: String,
        address: u64,
        offset: Option<u64>,
    },
}

pub struct FunctionSummaryPanel {
    focus_handle: FocusHandle,
    doc: Entity<Document>,
    root: WeakEntity<Workspace>,
    filter_input: Entity<InputState>,
    filter: String,
    scroll: UniformListScrollHandle,
    _subscriptions: Vec<Subscription>,
}

impl FunctionSummaryPanel {
    pub fn new(
        doc: Entity<Document>,
        root: WeakEntity<Workspace>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let filter_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Function name/address (empty follows selected instruction)")
        });
        let filter_sub = cx.subscribe(&filter_input, |this, state, ev: &InputEvent, cx| {
            if matches!(ev, InputEvent::Change) {
                this.filter = state.read(cx).value().to_string();
                cx.notify();
            }
        });
        let doc_sub = cx.observe(&doc, |_, _, cx| cx.notify());
        Self {
            focus_handle: cx.focus_handle(),
            doc,
            root,
            filter_input,
            filter: String::new(),
            scroll: UniformListScrollHandle::new(),
            _subscriptions: vec![doc_sub, filter_sub],
        }
    }
}

impl EventEmitter<PanelEvent> for FunctionSummaryPanel {}

impl Focusable for FunctionSummaryPanel {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl BasePanel for FunctionSummaryPanel {
    fn panel_name(&self) -> &'static str {
        "FunctionSummaryPanel"
    }

    fn closable(&self, _: &App) -> bool {
        true
    }

    fn zoomable(&self, _: &App) -> bool {
        false
    }
}

impl Panel for FunctionSummaryPanel {
    fn tab_name(&self, _: &App) -> Option<SharedString> {
        Some("Function".into())
    }

    fn title(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        "Function Summary"
    }

    fn inner_padding(&self, _: &App) -> bool {
        false
    }
}

impl Render for FunctionSummaryPanel {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let mono = cx.theme().mono_font_family.clone();
        let doc_id = self.doc.read(cx).id;
        let filter = self.filter.trim().to_string();
        let filter_arg = (!filter.is_empty()).then_some(filter.as_str());
        let summary = self
            .root
            .upgrade()
            .and_then(|root| root.read(cx).function_summary(filter_arg, cx));
        let info = self.doc.read(cx).binary_info.clone();

        let mut rows: Vec<Row> = Vec::new();
        for (ix, summary) in summary.into_iter().enumerate() {
            let _ = ix;
            rows.push(Row::Header("FUNCTION", 1));
            rows.push(Row::Info(
                summary.name.clone(),
                format!(
                    "{:08X}..{:08X} · {} bytes · {} instr · {} block(s) · {} {}%{}",
                    summary.start,
                    summary.end,
                    summary.end.saturating_sub(summary.start),
                    summary.instruction_count,
                    summary.block_count,
                    summary.origin,
                    summary.confidence,
                    if summary.filtered { " · filtered" } else { "" }
                ),
            ));
            rows.push(Row::Header("CALLERS", summary.callers.len()));
            if summary.callers.is_empty() {
                rows.push(Row::Empty("No known callers in this section."));
            } else {
                for caller in summary.callers {
                    rows.push(Row::Entry {
                        tag: "caller",
                        name: caller.name,
                        detail: format!("{:08X}..{:08X}", caller.start, caller.end),
                        address: caller.start,
                        section_offset: summary.section_offset,
                        section_name: summary.section_name.clone(),
                    });
                }
            }
            rows.push(Row::Header("CALLEES", summary.callees.len()));
            if summary.callees.is_empty() {
                rows.push(Row::Empty("No known callees in this section."));
            } else {
                for callee in summary.callees {
                    rows.push(Row::Entry {
                        tag: "callee",
                        name: callee.name,
                        detail: format!("{:08X}..{:08X}", callee.start, callee.end),
                        address: callee.start,
                        section_offset: summary.section_offset,
                        section_name: summary.section_name.clone(),
                    });
                }
            }
            rows.push(Row::Header("REFERENCED STRINGS", summary.strings.len()));
            if summary.strings.is_empty() {
                rows.push(Row::Empty("No string operands resolved in this function."));
            } else {
                for (address, value) in summary.strings {
                    let offset = info
                        .as_ref()
                        .and_then(|info| info.address_to_offset(address));
                    rows.push(Row::StringRef {
                        value,
                        address,
                        offset,
                    });
                }
            }
        }
        let row_count = rows.len();

        let controls = h_flex()
            .gap_2()
            .items_center()
            .flex_wrap()
            .child(
                div()
                    .text_size(px(10.0))
                    .font_semibold()
                    .text_color(rgb(theme::MUTED))
                    .child("FUNCTION SUMMARY"),
            )
            .child(
                div()
                    .w(px(280.0))
                    .child(Input::new(&self.filter_input).small()),
            )
            .child(
                Button::new("fn-summary-clear")
                    .xsmall()
                    .ghost()
                    .label("Follow selection")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.filter.clear();
                        this.filter_input
                            .update(cx, |input, cx| input.set_value("", window, cx));
                        cx.notify();
                    })),
            );

        let status = if row_count == 0 {
            "Open a disassembly listing and select an instruction to summarise its function."
                .to_string()
        } else if filter_arg.is_some() {
            format!("{row_count} row(s) · filtered function")
        } else {
            format!("{row_count} row(s) · follows selected instruction")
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
            .child(div().w(px(72.0)).flex_shrink_0().child("KIND"))
            .child(div().flex_1().min_w_0().child("NAME / VALUE"))
            .child(div().w(px(270.0)).flex_shrink_0().child("DETAIL"));

        let root = self.root.clone();
        let rows = Rc::new(rows);
        let rows_for_list = rows.clone();
        let mono_rows = mono.clone();
        let body: AnyElement = if row_count == 0 {
            div()
                .p_3()
                .text_size(px(10.5))
                .text_color(rgb(theme::MUTED))
                .child("No function context for the selected instruction.")
                .into_any_element()
        } else {
            uniform_list(
                "function-summary-rows",
                row_count,
                move |range, _window, _cx| {
                    let mut out = Vec::with_capacity(range.len());
                    for ix in range {
                        match rows_for_list[ix].clone() {
                            Row::Header(title, count) => {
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
                            Row::Empty(text) => {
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
                                        .child(text.to_string())
                                        .into_any_element(),
                                );
                            }
                            Row::Info(name, detail) => {
                                out.push(
                                    h_flex()
                                        .h(px(ROW_HEIGHT))
                                        .w_full()
                                        .px_2()
                                        .gap_2()
                                        .items_center()
                                        .bg(rgb(theme::HEX_BG))
                                        .font_family(mono_rows.clone())
                                        .text_size(px(10.0))
                                        .child(
                                            div()
                                                .w(px(72.0))
                                                .flex_shrink_0()
                                                .text_color(rgb(theme::SUCCESS))
                                                .child("function"),
                                        )
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .text_color(rgb(theme::TEXT))
                                                .child(name),
                                        )
                                        .child(
                                            div()
                                                .w(px(270.0))
                                                .flex_shrink_0()
                                                .overflow_hidden()
                                                .whitespace_nowrap()
                                                .text_size(px(9.0))
                                                .text_color(rgb(theme::MUTED))
                                                .child(detail),
                                        )
                                        .into_any_element(),
                                );
                            }
                            Row::Entry {
                                tag,
                                name,
                                detail,
                                address,
                                section_offset,
                                section_name,
                            } => {
                                let target_root = root.clone();
                                out.push(
                                    h_flex()
                                        .id(("function-summary-entry", ix))
                                        .h(px(ROW_HEIGHT))
                                        .w_full()
                                        .px_2()
                                        .gap_2()
                                        .items_center()
                                        .bg(rgb(if ix % 2 == 0 {
                                            theme::HEX_BG
                                        } else {
                                            theme::PANEL_BG
                                        }))
                                        .font_family(mono_rows.clone())
                                        .text_size(px(10.0))
                                        .cursor_pointer()
                                        .on_click(move |_, window, cx| {
                                            if let Some(root) = target_root.upgrade() {
                                                let section_name = section_name.clone();
                                                root.update(cx, |root, cx| {
                                                    root.reveal_disasm(
                                                        doc_id,
                                                        section_offset,
                                                        section_name,
                                                        address,
                                                        window,
                                                        cx,
                                                    );
                                                });
                                            }
                                        })
                                        .child(
                                            div()
                                                .w(px(72.0))
                                                .flex_shrink_0()
                                                .text_color(rgb(theme::OFFSET_TEXT))
                                                .child(tag),
                                        )
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .overflow_hidden()
                                                .whitespace_nowrap()
                                                .text_color(rgb(theme::ACCENT))
                                                .child(name),
                                        )
                                        .child(
                                            div()
                                                .w(px(270.0))
                                                .flex_shrink_0()
                                                .text_size(px(9.0))
                                                .text_color(rgb(theme::MUTED))
                                                .child(detail),
                                        )
                                        .into_any_element(),
                                );
                            }
                            Row::StringRef {
                                value,
                                address,
                                offset,
                            } => {
                                let target_root = root.clone();
                                let clickable = offset.is_some();
                                let mut row = h_flex()
                                    .id(("function-summary-string", ix))
                                    .h(px(ROW_HEIGHT))
                                    .w_full()
                                    .px_2()
                                    .gap_2()
                                    .items_center()
                                    .bg(rgb(if ix % 2 == 0 {
                                        theme::HEX_BG
                                    } else {
                                        theme::PANEL_BG
                                    }))
                                    .font_family(mono_rows.clone())
                                    .text_size(px(10.0))
                                    .child(
                                        div()
                                            .w(px(72.0))
                                            .flex_shrink_0()
                                            .text_color(rgb(theme::SUCCESS))
                                            .child("string"),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .overflow_hidden()
                                            .whitespace_nowrap()
                                            .text_color(rgb(theme::TEXT))
                                            .child(value),
                                    )
                                    .child(
                                        div()
                                            .w(px(270.0))
                                            .flex_shrink_0()
                                            .text_size(px(9.0))
                                            .text_color(rgb(theme::OFFSET_TEXT))
                                            .child(format!("{address:08X}")),
                                    );
                                if let Some(offset) = offset {
                                    row = row.cursor_pointer().on_click(move |_, window, cx| {
                                        if let Some(root) = target_root.upgrade() {
                                            root.update(cx, |root, cx| {
                                                root.reveal_range(doc_id, offset, 1, window, cx);
                                            });
                                        }
                                    });
                                } else {
                                    let _ = clickable;
                                }
                                out.push(row.into_any_element());
                            }
                        }
                    }
                    out
                },
            )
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
                            .text_color(rgb(theme::MUTED))
                            .child(status),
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
                            .id("function-summary-scrollbar")
                            .mode(ScrollbarMode::Always)
                            .viewport_from_layout(),
                    ),
            )
    }
}
