//! Instruction/value search panel (BIN-013).
//!
//! Accepts the same query syntax as console `isearch` (`imm`, `seq`, `reg`,
//! `target`, plus `reads:`/`writes:` filters). Decoding runs on the background
//! executor over bounded executable-section snapshots, so large files do not
//! block the UI. Clicking a result opens/focuses disassembly at that
//! instruction.

use std::rc::Rc;

use gpui_kit::base::{Scrollbar, ScrollbarMode};
use gpui_kit::component::dock::{BasePanel, Panel, PanelEvent};
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Sizable as _, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::{Input, InputEvent, InputState},
    v_flex,
};
use gpui_kit::*;

use crate::app_model::AppModel;
use crate::disasm::Arch;
use crate::document::Document;
use crate::instruction_search::{
    InstructionHit, InstructionQuery, SearchLimits, SearchReport, collect_sections,
    search_sections,
};
use crate::theme;
use crate::workspace_view::Workspace;

const ROW_HEIGHT: f32 = 20.0;
const HEADER_ADDRESS: f32 = 84.0;
const HEADER_SIZE: f32 = 36.0;
const HEADER_TEXT: f32 = 250.0;
const HEADER_SECTION: f32 = 110.0;

pub struct InstructionSearchPanel {
    focus_handle: FocusHandle,
    doc: Entity<Document>,
    app: Entity<AppModel>,
    root: WeakEntity<Workspace>,
    arch: Arch,
    query_input: Entity<InputState>,
    results: Vec<InstructionHit>,
    report: Option<SearchReport>,
    error: Option<String>,
    searching: bool,
    generation: u64,
    doc_key: Option<(u64, u64)>,
    status_query: Option<String>,
    scroll: UniformListScrollHandle,
    _subscriptions: Vec<Subscription>,
}

impl InstructionSearchPanel {
    pub fn new(
        doc: Entity<Document>,
        app: Entity<AppModel>,
        root: WeakEntity<Workspace>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let arch = app.read(cx).disasm_arch;
        let query_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("imm 0x1234 | seq mov eax, 1 | ret | reg rax write | target 0x401000 call")
        });
        let query_sub = cx.subscribe_in(
            &query_input,
            window,
            |this, state, ev: &InputEvent, window, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    let raw = state.read(cx).value().to_string();
                    this.run_search(&raw, window, cx);
                }
            },
        );
        let app_sub = cx.observe(&app, |this, app, cx| {
            let arch = app.read(cx).disasm_arch;
            if arch != this.arch {
                this.arch = arch;
                this.results.clear();
                this.report = None;
                this.error = None;
                this.searching = false;
                this.generation = this.generation.wrapping_add(1);
            }
            cx.notify();
        });
        let doc_sub = cx.observe(&doc, |this, doc, cx| {
            let generation = doc.read(cx).generation;
            let metadata = doc.read(cx).metadata_revision;
            let key = (generation, metadata);
            if this.doc_key != Some(key) {
                if this.doc_key.is_some() {
                    this.results.clear();
                    this.report = None;
                    this.error = None;
                    this.searching = false;
                    this.generation = this.generation.wrapping_add(1);
                }
                this.doc_key = Some(key);
            }
            cx.notify();
        });
        let doc_key = {
            let doc = doc.read(cx);
            Some((doc.generation, doc.metadata_revision))
        };
        Self {
            focus_handle: cx.focus_handle(),
            doc,
            app,
            root,
            arch,
            query_input,
            results: Vec::new(),
            report: None,
            error: None,
            searching: false,
            generation: 0,
            doc_key,
            status_query: None,
            scroll: UniformListScrollHandle::new(),
            _subscriptions: vec![query_sub, app_sub, doc_sub],
        }
    }

    pub fn run_search(&mut self, raw: &str, window: &mut Window, cx: &mut Context<Self>) {
        let raw = raw.trim();
        let query = match InstructionQuery::parse(raw) {
            Ok(query) => query,
            Err(err) => {
                self.error = Some(err);
                self.searching = false;
                self.results.clear();
                self.report = None;
                cx.notify();
                return;
            }
        };
        let (sections, snapshot_truncated) = {
            let doc = self.doc.read(cx);
            let len = doc.buffer.len();
            collect_sections(doc.binary_info.as_ref(), len, |offset, read_len| {
                doc.buffer.slice(offset, read_len)
            })
        };
        if sections.is_empty() {
            self.error = Some("No executable sections to search".into());
            self.results.clear();
            self.searching = false;
            cx.notify();
            return;
        }
        let arch = self.arch;
        let options = self.app.read(cx).disasm_options;
        let generation = self.generation.wrapping_add(1);
        self.generation = generation;
        self.searching = true;
        self.error = None;
        self.results.clear();
        self.report = None;
        self.status_query = Some(query.description());
        cx.notify();

        let limits = SearchLimits::default();
        let this = cx.entity().downgrade();
        cx.spawn(async move |_, cx| {
            let mut report = cx
                .background_spawn(async move {
                    search_sections(arch, &sections, &query, options, limits)
                })
                .await;
            report.truncated |= snapshot_truncated;
            let _ = this.update(cx, |panel, cx| {
                if panel.generation != generation {
                    return;
                }
                panel.searching = false;
                panel.error = if report.hits.is_empty() && !report.errors.is_empty() {
                    Some(report.errors.join("; "))
                } else {
                    None
                };
                panel.results = report.hits.clone();
                panel.report = Some(report);
                panel.scroll.scroll_to_item(0, ScrollStrategy::Top);
                cx.notify();
            });
        })
        .detach();
        let _ = window;
    }

    fn clear(&mut self, cx: &mut Context<Self>) {
        self.generation = self.generation.wrapping_add(1);
        self.searching = false;
        self.results.clear();
        self.report = None;
        self.error = None;
        self.status_query = None;
        cx.notify();
    }
}

impl EventEmitter<PanelEvent> for InstructionSearchPanel {}

impl Focusable for InstructionSearchPanel {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl BasePanel for InstructionSearchPanel {
    fn panel_name(&self) -> &'static str {
        "InstructionSearchPanel"
    }

    fn closable(&self, _: &App) -> bool {
        true
    }

    fn zoomable(&self, _: &App) -> bool {
        false
    }
}

impl Panel for InstructionSearchPanel {
    fn tab_name(&self, _: &App) -> Option<SharedString> {
        Some("Code Search".into())
    }

    fn title(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        "Code Search"
    }

    fn inner_padding(&self, _: &App) -> bool {
        false
    }
}

impl Render for InstructionSearchPanel {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let mono = cx.theme().mono_font_family.clone();
        let doc_id = self.doc.read(cx).id;
        let query_text = self.query_input.read(cx).value().to_string();
        let arch_label = self.arch.label();

        let controls = h_flex()
            .gap_2()
            .items_center()
            .flex_wrap()
            .child(
                div()
                    .text_size(px(10.0))
                    .font_semibold()
                    .text_color(rgb(theme::MUTED))
                    .child("CODE SEARCH"),
            )
            .child(
                div()
                    .text_size(px(9.5))
                    .text_color(rgb(theme::FAINT))
                    .child(arch_label),
            )
            .child(
                div()
                    .flex_1()
                    .min_w(px(240.0))
                    .child(Input::new(&self.query_input).small()),
            )
            .child(
                Button::new("isearch-run")
                    .xsmall()
                    .outline()
                    .label(if self.searching { "Searching…" } else { "Search" })
                    .disabled(self.searching)
                    .on_click(cx.listener(|this, _, window, cx| {
                        let raw = this.query_input.read(cx).value().to_string();
                        this.run_search(&raw, window, cx);
                    })),
            )
            .child(
                Button::new("isearch-clear")
                    .xsmall()
                    .ghost()
                    .label("Clear")
                    .on_click(cx.listener(|this, _, _, cx| this.clear(cx))),
            );

        let info = if self.searching {
            "Searching executable sections in background…".to_string()
        } else if let Some(error) = &self.error {
            error.clone()
        } else if let Some(report) = &self.report {
            let mut text = format!(
                "{} {}: {} match(es) · scanned {} instruction(s) in {} section(s){}",
                report.arch,
                report.query,
                report.hits.len(),
                report.instructions_scanned,
                report.sections_scanned,
                if report.truncated { " · truncated" } else { "" }
            );
            if !report.errors.is_empty() {
                text.push_str(" · ");
                text.push_str(&report.errors.join("; "));
            }
            text
        } else {
            "Enter a query and press Enter (imm, seq, reg, target; reads:/writes: filters)".to_string()
        };
        let info_color = if self.error.is_some() {
            theme::DIRTY
        } else if self.searching {
            theme::ACCENT
        } else {
            theme::MUTED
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
            .child(div().w(px(HEADER_ADDRESS)).flex_shrink_0().child("ADDRESS"))
            .child(div().w(px(HEADER_SIZE)).flex_shrink_0().child("SIZE"))
            .child(div().w(px(HEADER_TEXT)).flex_shrink_0().child("INSTRUCTION"))
            .child(div().flex_1().min_w_0().child("DETAIL"))
            .child(div().w(px(HEADER_SECTION)).flex_shrink_0().child("SECTION"));

        let rows = Rc::new(self.results.clone());
        let row_count = rows.len();
        let root = self.root.clone();
        let rows_for_list = rows.clone();
        let mono_rows = mono.clone();
        let body: AnyElement = if row_count == 0 {
            let text = if self.searching {
                "Searching…"
            } else if query_text.trim().is_empty() {
                "Example: seq mov eax, 1 | add eax, 2 | ret"
            } else {
                "No matches"
            };
            div()
                .p_3()
                .text_size(px(10.5))
                .text_color(rgb(theme::MUTED))
                .child(text)
                .into_any_element()
        } else {
            uniform_list("isearch-results", row_count, move |range, _window, _cx| {
                let mut out = Vec::with_capacity(range.len());
                for ix in range {
                    let hit = rows_for_list[ix].clone();
                    let row_root = root.clone();
                    let hit_address = hit.address;
                    let hit_section_offset = hit.section_offset;
                    let hit_section_name = hit.section_name.clone();
                    let line = h_flex()
                        .id(("isearch-row", ix))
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
                            if let Some(root) = row_root.upgrade() {
                                let section_name = hit_section_name.clone();
                                root.update(cx, |root, cx| {
                                    root.reveal_disasm(
                                        doc_id,
                                        hit_section_offset,
                                        section_name,
                                        hit_address,
                                        window,
                                        cx,
                                    );
                                });
                            }
                        })
                        .child(
                            div()
                                .w(px(HEADER_ADDRESS))
                                .flex_shrink_0()
                                .text_color(rgb(theme::OFFSET_TEXT))
                                .child(format!("{:08X}", hit.address)),
                        )
                        .child(
                            div()
                                .w(px(HEADER_SIZE))
                                .flex_shrink_0()
                                .text_color(rgb(theme::FAINT))
                                .child(format!("{}", hit.size)),
                        )
                        .child(
                            div()
                                .w(px(HEADER_TEXT))
                                .flex_shrink_0()
                                .min_w_0()
                                .text_color(rgb(theme::TEXT))
                                .child(hit.text.clone()),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_color(rgb(theme::SUCCESS))
                                .child(hit.detail.clone()),
                        )
                        .child(
                            div()
                                .w(px(HEADER_SECTION))
                                .flex_shrink_0()
                                .text_color(rgb(theme::MUTED))
                                .child(hit.section_name.clone()),
                        );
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
                    .child(
                        div()
                            .text_size(px(10.0))
                            .text_color(rgb(info_color))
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
                            .id("isearch-scrollbar")
                            .mode(ScrollbarMode::Always)
                            .viewport_from_layout(),
                    ),
            )
    }
}
