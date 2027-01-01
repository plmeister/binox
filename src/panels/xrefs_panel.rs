//! Cross-reference panel: find instructions whose operands reference a given
//! address, symbol or string. Target defaults to the selected instruction in
//! the active disassembly listing.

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

use crate::app_model::AppModel;
use crate::binary;
use crate::document::Document;
use crate::theme;
use crate::util::parse_offset;
use crate::workspace_view::Workspace;
use crate::xrefs::CodeRef;

const ROW_HEIGHT: f32 = 20.0;
const MAX_CODE_SECTION_BYTES: u64 = 8 * 1024 * 1024;
const MAX_CODE_INSTRUCTIONS: usize = 100_000;

pub struct XrefsPanel {
    focus_handle: FocusHandle,
    doc: Entity<Document>,
    app: Entity<AppModel>,
    root: WeakEntity<Workspace>,
    target_input: Entity<InputState>,
    refs: Vec<CodeRef>,
    target_label: Option<String>,
    targets: Vec<u64>,
    scanned: bool,
    error: Option<String>,
    doc_key: Option<(u64, u64)>,
    scroll: UniformListScrollHandle,
    _subscriptions: Vec<Subscription>,
}

impl XrefsPanel {
    pub fn new(
        doc: Entity<Document>,
        app: Entity<AppModel>,
        root: WeakEntity<Workspace>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let target_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Address, symbol or string (empty = selected instruction)")
        });
        let target_sub = cx.subscribe_in(
            &target_input,
            window,
            |this, state, ev: &InputEvent, window, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    let raw = state.read(cx).value().to_string();
                    this.find(&raw, window, cx);
                }
            },
        );
        let doc_key = {
            let doc = doc.read(cx);
            Some((doc.generation, doc.metadata_revision))
        };
        let doc_sub = cx.observe(&doc, |this, doc, cx| {
            let key = {
                let doc = doc.read(cx);
                (doc.generation, doc.metadata_revision)
            };
            if this.doc_key != Some(key) {
                if this.doc_key.is_some() {
                    this.refs.clear();
                    this.target_label = None;
                    this.targets.clear();
                    this.scanned = false;
                    this.error = None;
                }
                this.doc_key = Some(key);
            }
            cx.notify();
        });
        Self {
            focus_handle: cx.focus_handle(),
            doc,
            app,
            root,
            target_input,
            refs: Vec::new(),
            target_label: None,
            targets: Vec::new(),
            scanned: false,
            error: None,
            doc_key,
            scroll: UniformListScrollHandle::new(),
            _subscriptions: vec![target_sub, doc_sub],
        }
    }

    fn use_selection(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some((_, _, address)) = self
            .root
            .upgrade()
            .and_then(|root| root.read(cx).selected_instruction(cx))
        else {
            self.error = Some("Select an instruction in a disassembly listing first".into());
            cx.notify();
            return;
        };
        let text = format!("{address:#x}");
        self.target_input
            .update(cx, |input, cx| input.set_value(text, window, cx));
        self.find("", window, cx);
    }

    fn find(&mut self, raw: &str, _window: &mut Window, cx: &mut Context<Self>) {
        let raw = raw.trim().to_string();
        let selected = self
            .root
            .upgrade()
            .and_then(|root| root.read(cx).selected_instruction(cx));
        let raw = if raw.is_empty() {
            match selected {
                Some((_, _, address)) => format!("{address:#x}"),
                None => {
                    self.error = Some("Enter an address, symbol or string".into());
                    self.scanned = false;
                    self.refs.clear();
                    cx.notify();
                    return;
                }
            }
        } else {
            raw
        };

        let (arch, options) = {
            let app = self.app.read(cx);
            (app.disasm_arch, app.disasm_options)
        };
        let doc = self.doc.read(cx);
        let buffer = &doc.buffer;
        let info = doc.binary_info.clone();
        let all_sections = info
            .as_ref()
            .map(|info| info.sections.clone())
            .unwrap_or_default();
        let image_base = info.as_ref().map(|info| info.image_base).unwrap_or(0);
        let len = buffer.len();
        let sections: Vec<_> = info
            .as_ref()
            .map(|info| {
                let executable: Vec<_> = info
                    .sections
                    .iter()
                    .filter(|section| section.executable && !section.nobits && section.size > 0)
                    .cloned()
                    .collect();
                if executable.is_empty() {
                    vec![binary::raw_section(len)]
                } else {
                    executable
                }
            })
            .unwrap_or_else(|| vec![binary::raw_section(len)]);

        let mut targets: Vec<u64> = Vec::new();
        let mut target_label = raw.clone();
        if let Ok(target) = parse_offset(&raw) {
            targets.push(target);
            if image_base != 0
                && let Some(rva) = target.checked_sub(image_base)
            {
                targets.push(rva);
            }
            if let Some(address) = crate::xrefs::map_offset_to_address(target, &all_sections) {
                targets.push(address);
            }
        } else {
            let needle = raw.to_lowercase();
            if let Ok(hits) =
                crate::strings::scan(len, &|offset, read_len| buffer.slice(offset, read_len), 4)
            {
                for hit in hits
                    .into_iter()
                    .filter(|hit| hit.value.to_lowercase().contains(&needle))
                    .take(64)
                {
                    targets.push(hit.offset);
                    if let Some(address) =
                        crate::xrefs::map_offset_to_address(hit.offset, &all_sections)
                    {
                        targets.push(address);
                    }
                    target_label = hit.value;
                }
            }
            if let Some(info) = info.as_ref() {
                for symbol in info
                    .symbols
                    .iter()
                    .filter(|symbol| symbol.display_name().to_lowercase().contains(&needle))
                    .take(64)
                {
                    targets.push(symbol.address);
                    if let Some(offset) = info.address_to_offset(symbol.address) {
                        targets.push(offset);
                    }
                }
            }
        }
        targets.sort_unstable();
        targets.dedup();
        if targets.is_empty() {
            self.error = Some(format!("No address, string or symbol matches {raw}"));
            self.refs.clear();
            self.targets.clear();
            self.target_label = None;
            self.scanned = false;
            cx.notify();
            return;
        }
        let refs = crate::xrefs::find_code_refs_with_options(
            arch,
            &sections,
            &|offset, read_len| buffer.slice(offset, read_len),
            &targets,
            MAX_CODE_SECTION_BYTES,
            MAX_CODE_INSTRUCTIONS,
            options,
        );
        self.refs = refs;
        self.targets = targets;
        self.target_label = Some(target_label);
        self.scanned = true;
        self.error = None;
        self.scroll.scroll_to_item(0, ScrollStrategy::Top);
        cx.notify();
    }
}

impl EventEmitter<PanelEvent> for XrefsPanel {}

impl Focusable for XrefsPanel {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl BasePanel for XrefsPanel {
    fn panel_name(&self) -> &'static str {
        "XrefsPanel"
    }

    fn closable(&self, _: &App) -> bool {
        true
    }

    fn zoomable(&self, _: &App) -> bool {
        false
    }
}

impl Panel for XrefsPanel {
    fn tab_name(&self, _: &App) -> Option<SharedString> {
        Some("Xrefs".into())
    }

    fn title(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        "Cross References"
    }

    fn inner_padding(&self, _: &App) -> bool {
        false
    }
}

impl Render for XrefsPanel {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let mono = cx.theme().mono_font_family.clone();
        let doc_id = self.doc.read(cx).id;
        let arch_label = self.app.read(cx).disasm_arch.label().to_string();

        let controls = h_flex()
            .gap_2()
            .items_center()
            .flex_wrap()
            .child(
                div()
                    .text_size(px(10.0))
                    .font_semibold()
                    .text_color(rgb(theme::MUTED))
                    .child("XREFS"),
            )
            .child(
                div()
                    .w(px(260.0))
                    .child(Input::new(&self.target_input).small()),
            )
            .child(
                Button::new("xrefs-find")
                    .xsmall()
                    .outline()
                    .label("Find refs")
                    .on_click(cx.listener(|this, _, window, cx| {
                        let raw = this.target_input.read(cx).value().to_string();
                        this.find(&raw, window, cx);
                    })),
            )
            .child(
                Button::new("xrefs-selection")
                    .xsmall()
                    .ghost()
                    .label("Use selection")
                    .on_click(cx.listener(|this, _, window, cx| this.use_selection(window, cx))),
            );

        let info = if let Some(error) = &self.error {
            error.clone()
        } else if let Some(label) = &self.target_label {
            format!(
                "{} reference(s) to {label} · {} target(s) · {}",
                self.refs.len(),
                self.targets.len(),
                arch_label
            )
        } else if self.scanned {
            format!("0 reference(s) · {arch_label}")
        } else {
            "Enter an address, symbol or string, or use the selected instruction".to_string()
        };
        let info_color = if self.error.is_some() {
            theme::DIRTY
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
            .child(div().w(px(96.0)).flex_shrink_0().child("ADDRESS"))
            .child(div().w(px(120.0)).flex_shrink_0().child("SECTION"))
            .child(div().flex_1().min_w_0().child("INSTRUCTION"));

        let root = self.root.clone();
        let rows = Rc::new(self.refs.clone());
        let row_count = rows.len();
        let rows_for_list = rows.clone();
        let mono_rows = mono.clone();
        let body: AnyElement = if row_count == 0 {
            let text = if self.scanned {
                "No instruction operands reference this target."
            } else {
                "Run Find refs to scan executable sections for cross references."
            };
            div()
                .p_3()
                .text_size(px(10.5))
                .text_color(rgb(theme::MUTED))
                .child(text)
                .into_any_element()
        } else {
            uniform_list("xrefs-results", row_count, move |range, _window, _cx| {
                let mut out = Vec::with_capacity(range.len());
                for ix in range {
                    let reference = rows_for_list[ix].clone();
                    let target_root = root.clone();
                    let address = reference.address;
                    let section_offset = reference.section_offset;
                    let section_name = reference.section_name.clone();
                    out.push(
                        h_flex()
                            .id(("xrefs-row", ix))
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
                                    .w(px(96.0))
                                    .flex_shrink_0()
                                    .text_color(rgb(theme::OFFSET_TEXT))
                                    .child(format!("{:08X}", reference.address)),
                            )
                            .child(
                                div()
                                    .w(px(120.0))
                                    .flex_shrink_0()
                                    .text_color(rgb(theme::MUTED))
                                    .child(reference.section_name.clone()),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_color(rgb(theme::TEXT))
                                    .child(reference.text.clone()),
                            )
                            .into_any_element(),
                    );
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
                            .id("xrefs-scrollbar")
                            .mode(ScrollbarMode::Always)
                            .viewport_from_layout(),
                    ),
            )
    }
}
