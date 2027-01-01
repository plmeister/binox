//! Binary comparison panel (BIN-012).
//!
//! Compares the active document against another file using the shared diff
//! model in [`crate::compare`]. Changed byte ranges and matching sections are
//! listed with both sides' offsets; clicking either side's offset reveals the
//! corresponding range in that document's hex view (opening the comparison
//! file as a workspace if needed).

use std::path::PathBuf;
use std::rc::Rc;

use gpui_kit::base::{Scrollbar, ScrollbarMode};
use gpui_kit::component::dock::{BasePanel, Panel, PanelEvent};
use gpui_kit::component::{
    ActiveTheme as _, Sizable as _, StyledExt as _,
    button::Button,
    h_flex,
    input::{Input, InputEvent, InputState},
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::buffer::DocumentBuffer;
use crate::compare::{self, BinaryComparison, SectionStatus};
use crate::document::Document;
use crate::theme;
use crate::util::{hex_offset, resolve_path};
use crate::workspace::Binox;
use crate::workspace_view::Workspace;

const ROW_HEIGHT: f32 = 21.0;

#[derive(Clone)]
enum RowData {
    Section {
        name: String,
        status: SectionStatus,
        executable: bool,
        first_offset: Option<u64>,
        first_size: u64,
        second_offset: Option<u64>,
        second_size: u64,
        change_count: usize,
        first_click: Option<(u64, u64)>,
        second_click: Option<(u64, u64)>,
    },
    Change {
        label: String,
        first_range: String,
        second_range: String,
        first_click: (u64, u64),
        second_click: (u64, u64),
    },
    Semantic {
        label: &'static str,
        detail: String,
        color: u32,
    },
}

pub struct ComparePanel {
    focus_handle: FocusHandle,
    doc: Entity<Document>,
    root: WeakEntity<Workspace>,
    host: WeakEntity<Binox>,
    path_input: Entity<InputState>,
    comparison: Option<BinaryComparison>,
    compared_generation: Option<u64>,
    compared_path: Option<PathBuf>,
    stale: bool,
    error: Option<String>,
    status: SharedString,
    scroll: UniformListScrollHandle,
    _subscriptions: Vec<Subscription>,
}

impl ComparePanel {
    pub fn new(
        doc: Entity<Document>,
        root: WeakEntity<Workspace>,
        host: WeakEntity<Binox>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let path_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Path to comparison file"));
        let path_sub = cx.subscribe_in(
            &path_input,
            window,
            |this, state, ev: &InputEvent, _window, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    let raw = state.read(cx).value().to_string();
                    this.run_compare(&raw, cx);
                }
            },
        );
        let doc_sub = cx.observe(&doc, |this, doc, cx| {
            let generation = doc.read(cx).generation;
            if this.compared_generation.is_some()
                && this.compared_generation != Some(generation)
                && !this.stale
            {
                this.stale = true;
                cx.notify();
            }
        });
        Self {
            focus_handle: cx.focus_handle(),
            doc,
            root,
            host,
            path_input,
            comparison: None,
            compared_generation: None,
            compared_path: None,
            stale: false,
            error: None,
            status: "Choose a file to compare".into(),
            scroll: UniformListScrollHandle::new(),
            _subscriptions: vec![path_sub, doc_sub],
        }
    }

    fn run_compare(&mut self, raw: &str, cx: &mut Context<Self>) {
        let raw = raw.trim();
        if raw.is_empty() {
            self.error = Some("Enter a path to the comparison file".into());
            cx.notify();
            return;
        }
        let path = match resolve_path(raw) {
            Ok(path) => path,
            Err(err) => {
                self.error = Some(err);
                cx.notify();
                return;
            }
        };
        let other = match DocumentBuffer::open(&path) {
            Ok(buffer) => buffer,
            Err(err) => {
                self.error = Some(format!("Could not open {}: {err}", path.display()));
                cx.notify();
                return;
            }
        };
        let other_info = compare::parse_buffer_info(&other).ok().flatten();
        let other_label = path.display().to_string();
        let comparison = {
            let doc = self.doc.read(cx);
            let first_label = doc
                .path
                .as_ref()
                .map(|path| path.display().to_string())
                .unwrap_or_else(|| doc.name.to_string());
            compare::compare_buffers(
                &first_label,
                &doc.buffer,
                doc.binary_info.as_ref(),
                &other_label,
                &other,
                other_info.as_ref(),
            )
        };
        let generation = self.doc.read(cx).generation;
        self.status = compare::summary_line(&comparison).into();
        self.comparison = Some(comparison);
        self.compared_generation = Some(generation);
        self.compared_path = Some(path);
        self.stale = false;
        self.error = None;
        self.scroll.scroll_to_item(0, ScrollStrategy::Top);
        cx.notify();
    }

    fn rerun(&mut self, cx: &mut Context<Self>) {
        let Some(path) = self.compared_path.clone() else {
            return;
        };
        let raw = path.display().to_string();
        self.run_compare(&raw, cx);
    }

    fn build_rows(&self) -> Vec<RowData> {
        let Some(comparison) = &self.comparison else {
            return Vec::new();
        };
        let mut rows = Vec::new();
        if let Some(semantic) = &comparison.semantic {
            fn summarize(names: &[String]) -> String {
                let shown: Vec<&str> = names.iter().take(6).map(String::as_str).collect();
                let mut text = shown.join(", ");
                if names.len() > shown.len() {
                    text.push_str(&format!(" (+{} more)", names.len() - shown.len()));
                }
                text
            }
            if !semantic.functions_added.is_empty() {
                rows.push(RowData::Semantic {
                    label: "fn added",
                    detail: summarize(&semantic.functions_added),
                    color: theme::SUCCESS,
                });
            }
            if !semantic.functions_removed.is_empty() {
                rows.push(RowData::Semantic {
                    label: "fn removed",
                    detail: summarize(&semantic.functions_removed),
                    color: theme::DIRTY,
                });
            }
            if !semantic.functions_changed.is_empty() {
                rows.push(RowData::Semantic {
                    label: "fn changed",
                    detail: summarize(&semantic.functions_changed),
                    color: theme::ACCENT,
                });
            }
            if !semantic.imports_added.is_empty() {
                rows.push(RowData::Semantic {
                    label: "imp added",
                    detail: summarize(&semantic.imports_added),
                    color: theme::SUCCESS,
                });
            }
            if !semantic.imports_removed.is_empty() {
                rows.push(RowData::Semantic {
                    label: "imp removed",
                    detail: summarize(&semantic.imports_removed),
                    color: theme::DIRTY,
                });
            }
            if semantic.strings_added > 0 {
                rows.push(RowData::Semantic {
                    label: "str added",
                    detail: format!(
                        "{} added{}",
                        semantic.strings_added,
                        if semantic.string_samples_added.is_empty() {
                            String::new()
                        } else {
                            format!(" · {}", summarize(&semantic.string_samples_added))
                        }
                    ),
                    color: theme::SUCCESS,
                });
            }
            if semantic.strings_removed > 0 {
                rows.push(RowData::Semantic {
                    label: "str removed",
                    detail: format!(
                        "{} removed{}",
                        semantic.strings_removed,
                        if semantic.string_samples_removed.is_empty() {
                            String::new()
                        } else {
                            format!(" · {}", summarize(&semantic.string_samples_removed))
                        }
                    ),
                    color: theme::DIRTY,
                });
            }
        }
        for section in &comparison.sections {
            let first_click = section
                .first_offset
                .filter(|_| section.first_size > 0)
                .map(|offset| (offset, section.first_size));
            let second_click = section
                .second_offset
                .filter(|_| section.second_size > 0)
                .map(|offset| (offset, section.second_size));
            rows.push(RowData::Section {
                name: section.name.clone(),
                status: section.status,
                executable: section.executable,
                first_offset: section.first_offset,
                first_size: section.first_size,
                second_offset: section.second_offset,
                second_size: section.second_size,
                change_count: section.changes.len(),
                first_click,
                second_click,
            });
        }
        for change in &comparison.changes {
            let first_range = if change.first_len == 0 {
                format!("{:08X}+0", change.first_start)
            } else {
                format!("{:08X}..{:08X}", change.first_start, change.first_end())
            };
            let second_range = if change.second_len == 0 {
                format!("{:08X}+0", change.second_start)
            } else {
                format!("{:08X}..{:08X}", change.second_start, change.second_end())
            };
            rows.push(RowData::Change {
                label: change.kind.label().to_string(),
                first_range,
                second_range,
                first_click: (change.first_start, change.first_len.max(1)),
                second_click: (change.second_start, change.second_len.max(1)),
            });
        }
        rows
    }
}

impl EventEmitter<PanelEvent> for ComparePanel {}

impl Focusable for ComparePanel {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl BasePanel for ComparePanel {
    fn panel_name(&self) -> &'static str {
        "ComparePanel"
    }

    fn closable(&self, _: &App) -> bool {
        true
    }

    fn zoomable(&self, _: &App) -> bool {
        false
    }
}

impl Panel for ComparePanel {
    fn tab_name(&self, _: &App) -> Option<SharedString> {
        Some("Compare".into())
    }

    fn title(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        "Binary Compare"
    }

    fn inner_padding(&self, _: &App) -> bool {
        false
    }
}

impl Render for ComparePanel {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let mono = cx.theme().mono_font_family.clone();
        let doc_id = self.doc.read(cx).id;
        let rows = Rc::new(self.build_rows());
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
                    .child("COMPARE"),
            )
            .child(
                div()
                    .w(px(320.0))
                    .child(Input::new(&self.path_input).small()),
            )
            .child(
                Button::new("compare-run")
                    .xsmall()
                    .outline()
                    .label("Compare")
                    .on_click(cx.listener(|this, _, _, cx| {
                        let raw = this.path_input.read(cx).value().to_string();
                        this.run_compare(&raw, cx);
                    })),
            )
            .when(self.stale, |el| {
                el.child(
                    Button::new("compare-refresh")
                        .xsmall()
                        .outline()
                        .label("Refresh")
                        .on_click(cx.listener(|this, _, _, cx| this.rerun(cx))),
                )
            });

        let mut info_line = h_flex()
            .gap_2()
            .items_center()
            .text_size(px(10.0))
            .text_color(rgb(theme::MUTED));
        if let Some(error) = &self.error {
            info_line = info_line.child(div().text_color(rgb(theme::DIRTY)).child(error.clone()));
        } else if self.stale {
            info_line = info_line.child(
                div()
                    .text_color(rgb(theme::DIRTY))
                    .child("Current document changed since compare — click Refresh"),
            );
        } else {
            info_line = info_line.child(self.status.clone());
        }

        let table_header = h_flex()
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
            .child(div().w(px(70.0)).flex_shrink_0().child("KIND"))
            .child(div().w(px(190.0)).flex_shrink_0().child("SECTION / FIRST"))
            .child(div().w(px(190.0)).flex_shrink_0().child("FIRST / SECOND"))
            .child(div().flex_1().child("SECOND / DETAIL"));

        let root = self.root.clone();
        let host = self.host.clone();
        let compared_path = self.compared_path.clone();
        let rows_for_list = rows.clone();
        let mono_rows = mono.clone();
        let body: AnyElement = if self.comparison.is_none() {
            div()
                .p_3()
                .text_size(px(10.5))
                .text_color(rgb(theme::MUTED))
                .child("Enter a path to another file and click Compare to diff bytes and sections.")
                .into_any_element()
        } else if row_count == 0 {
            div()
                .p_3()
                .text_size(px(10.5))
                .text_color(rgb(theme::SUCCESS))
                .child("Files are identical.")
                .into_any_element()
        } else {
            uniform_list("compare-listing", row_count, move |range, _window, _cx| {
                let mut out = Vec::with_capacity(range.len());
                for ix in range {
                    let row = rows_for_list[ix].clone();
                    let mut line = h_flex()
                        .id(("compare-row", ix))
                        .h(px(ROW_HEIGHT))
                        .w_full()
                        .gap_2()
                        .items_center()
                        .font_family(mono_rows.clone())
                        .text_size(px(10.0))
                        .bg(rgb(if ix % 2 == 0 {
                            theme::HEX_BG
                        } else {
                            theme::PANEL_BG
                        }))
                        .px_2();
                    match row {
                        RowData::Section {
                            name,
                            status,
                            executable,
                            first_offset,
                            first_size,
                            second_offset,
                            second_size,
                            change_count,
                            first_click,
                            second_click,
                        } => {
                            let color = match status {
                                SectionStatus::Identical => theme::SUCCESS,
                                SectionStatus::Modified => theme::ACCENT,
                                SectionStatus::Added => theme::SUCCESS,
                                SectionStatus::Removed => theme::DIRTY,
                            };
                            let first = first_offset
                                .map(|offset| format!("{} ({})", hex_offset(offset), first_size))
                                .unwrap_or_else(|| "-".into());
                            let second = second_offset
                                .map(|offset| format!("{} ({})", hex_offset(offset), second_size))
                                .unwrap_or_else(|| "-".into());
                            let mut first_cell = div()
                                .id(("compare-section-first", ix))
                                .w(px(190.0))
                                .flex_shrink_0()
                                .text_color(rgb(theme::MUTED))
                                .child(first);
                            if let Some((offset, len)) = first_click {
                                let row_root = root.clone();
                                first_cell =
                                    first_cell.cursor_pointer().on_click(move |_, window, cx| {
                                        if let Some(root) = row_root.upgrade() {
                                            root.update(cx, |root, cx| {
                                                root.reveal_range(doc_id, offset, len, window, cx);
                                            });
                                        }
                                    });
                            }
                            let mut second_cell = div()
                                .id(("compare-section-second", ix))
                                .w(px(190.0))
                                .flex_shrink_0()
                                .text_color(rgb(theme::MUTED))
                                .child(format!(
                                    "{second}{}",
                                    if change_count > 0 {
                                        format!(" · {change_count} change(s)")
                                    } else {
                                        String::new()
                                    }
                                ));
                            if let (Some((offset, len)), Some(path)) =
                                (second_click, compared_path.clone())
                            {
                                let row_host = host.clone();
                                second_cell =
                                    second_cell.cursor_pointer().on_click(move |_, window, cx| {
                                        let path = path.clone();
                                        if let Some(host) = row_host.upgrade() {
                                            host.update(cx, |host, cx| {
                                                host.reveal_path_range(
                                                    path, offset, len, window, cx,
                                                );
                                            });
                                        }
                                    });
                            }
                            line = line
                                .child(
                                    div()
                                        .w(px(70.0))
                                        .flex_shrink_0()
                                        .text_color(rgb(color))
                                        .child(status.label().to_string()),
                                )
                                .child(
                                    div()
                                        .w(px(190.0))
                                        .flex_shrink_0()
                                        .text_color(rgb(theme::TEXT))
                                        .child(format!(
                                            "{name}{}",
                                            if executable { " [code]" } else { "" }
                                        )),
                                )
                                .child(first_cell)
                                .child(second_cell);
                        }
                        RowData::Change {
                            label,
                            first_range,
                            second_range,
                            first_click,
                            second_click,
                        } => {
                            let (first_offset, first_len) = first_click;
                            let (second_offset, second_len) = second_click;
                            let row_root = root.clone();
                            let row_host = host.clone();
                            let row_path = compared_path.clone();
                            let first_cell = div()
                                .id(("compare-change-first", ix))
                                .w(px(190.0))
                                .flex_shrink_0()
                                .text_color(rgb(theme::OFFSET_TEXT))
                                .child(first_range)
                                .cursor_pointer()
                                .on_click(move |_, window, cx| {
                                    if let Some(root) = row_root.upgrade() {
                                        root.update(cx, |root, cx| {
                                            root.reveal_range(
                                                doc_id,
                                                first_offset,
                                                first_len,
                                                window,
                                                cx,
                                            );
                                        });
                                    }
                                });
                            let mut second_cell = div()
                                .id(("compare-change-second", ix))
                                .w(px(190.0))
                                .flex_shrink_0()
                                .text_color(rgb(theme::MUTED))
                                .child(second_range);
                            if let Some(path) = row_path {
                                second_cell =
                                    second_cell.cursor_pointer().on_click(move |_, window, cx| {
                                        let path = path.clone();
                                        if let Some(host) = row_host.upgrade() {
                                            host.update(cx, |host, cx| {
                                                host.reveal_path_range(
                                                    path,
                                                    second_offset,
                                                    second_len,
                                                    window,
                                                    cx,
                                                );
                                            });
                                        }
                                    });
                            }
                            line = line
                                .child(
                                    div()
                                        .w(px(70.0))
                                        .flex_shrink_0()
                                        .text_color(rgb(theme::ACCENT))
                                        .child(label),
                                )
                                .child(first_cell)
                                .child(second_cell)
                                .child(
                                    div()
                                        .flex_1()
                                        .text_color(rgb(theme::FAINT))
                                        .child("click either offset to reveal that side"),
                                );
                        }
                        RowData::Semantic {
                            label,
                            detail,
                            color,
                        } => {
                            line = line
                                .child(
                                    div()
                                        .w(px(70.0))
                                        .flex_shrink_0()
                                        .text_color(rgb(color))
                                        .child(label),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .text_color(rgb(theme::ACCENT))
                                        .child(detail),
                                );
                        }
                    }
                    out.push(line);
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
                    .child(info_line),
            )
            .child(table_header)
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
                            .id("compare-scrollbar")
                            .mode(ScrollbarMode::Always)
                            .viewport_from_layout(),
                    ),
            )
    }
}
