//! Rendering for the Strings Explorer tab.

use super::*;
use super::details::details;
use gpui_kit::base::{Scrollbar, ScrollbarMode};

fn semantic_chip(tag: StringTag) -> AnyElement {
    div()
        .px_1()
        .rounded_sm()
        .border_1()
        .border_color(rgb(tag_color(tag)))
        .text_size(px(8.5))
        .text_color(rgb(tag_color(tag)))
        .child(tag.label())
        .into_any_element()
}

fn user_tag_chip(tag: &str) -> AnyElement {
    div()
        .px_1()
        .rounded_sm()
        .border_1()
        .border_color(rgb(theme::ACCENT))
        .bg(rgb(theme::CARD_BG))
        .text_size(px(8.5))
        .text_color(rgb(theme::ACCENT))
        .child(tag.to_string())
        .into_any_element()
}

impl Render for StringsPanel {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let mono = cx.theme().mono_font_family.clone();
        let format_label = self
            .format
            .map(|format| format.label())
            .unwrap_or("raw bytes");
        let total = self.hits.len();
        let shown = self.filtered.len();

        let controls = h_flex()
            .gap_2()
            .items_center()
            .flex_wrap()
            .child(
                div()
                    .text_size(px(9.5))
                    .font_semibold()
                    .text_color(rgb(theme::FAINT))
                    .child("MIN LEN"),
            )
            .child(div().w(px(56.0)).child(Input::new(&self.min_input).small()))
            .child(
                Button::new("strings-scan")
                    .xsmall()
                    .ghost()
                    .label("Scan")
                    .tooltip("Scan with the minimum length (or press Enter)")
                    .on_click(cx.listener(|this, _, _window, cx| {
                        let raw = this.min_input.read(cx).value().to_string();
                        this.set_min_len(&raw, cx);
                    })),
            )
            .child(
                div()
                    .w(px(1.0))
                    .h(px(16.0))
                    .mx_1()
                    .bg(rgb(theme::BORDER)),
            )
            .child(
                div()
                    .text_size(px(9.5))
                    .font_semibold()
                    .text_color(rgb(theme::FAINT))
                    .child("FILTER"),
            )
            .child(
                div()
                    .w(px(260.0))
                    .child(Input::new(&self.filter_input).small()),
            )
            .child(
                div()
                    .text_size(px(10.0))
                    .text_color(rgb(theme::MUTED))
                    .child(format!("{shown} / {total}")),
            );

        // Selected string details + pointer references.
        let details = details(self, cx);

        let status = div()
            .text_size(px(10.0))
            .text_color(rgb(if self.error.is_some() {
                theme::DIRTY
            } else {
                theme::MUTED
            }))
            .child(match &self.error {
                Some(err) => format!("{} · {err}", self.status),
                None => self.status.to_string(),
            });

        let table_header = h_flex()
            .w_full()
            .px_2()
            .h(px(22.0))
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
            .child(div().w(px(86.0)).flex_shrink_0().child("OFFSET"))
            .child(div().w(px(66.0)).flex_shrink_0().child("FORMAT"))
            .child(div().w(px(48.0)).flex_shrink_0().child("LEN"))
            .child(div().w(px(190.0)).flex_shrink_0().child("TAGS"))
            .child(div().flex_1().child("VALUE"));

        let row_count = self.filtered.len();
        let filtered = self.filtered.clone();
        let hits = self.hits.clone();
        let selected = self.selected;
        let annotations = self.annotations.clone();
        let weak = cx.entity().downgrade();
        let body = if let Some(err) = &self.error {
            div()
                .p_3()
                .text_size(px(11.0))
                .text_color(rgb(theme::DIRTY))
                .child(err.clone())
                .into_any_element()
        } else if row_count == 0 {
            div()
                .p_3()
                .text_size(px(11.0))
                .text_color(rgb(theme::MUTED))
                .child(if total == 0 {
                    format!("No strings of at least {} characters found.", self.min_len)
                } else {
                    "No strings match the filter.".to_string()
                })
                .into_any_element()
        } else {
            let mono_rows = mono.clone();
            uniform_list("strings-listing", row_count, move |range, _window, _cx| {
                let mut out = Vec::with_capacity(range.len());
                for ix in range {
                    let hit_index = filtered[ix];
                    let hit = &hits[hit_index];
                    let is_selected = selected == Some(hit_index);
                    let user_tags = annotations.tags(Location::offset(hit.offset));
                    let weak = weak.clone();
                    let mut line = h_flex()
                        .id(("strings-row", ix))
                        .h(px(ROW_HEIGHT))
                        .w_full()
                        .px_2()
                        .gap_2()
                        .items_center()
                        .font_family(mono_rows.clone())
                        .text_size(px(10.5))
                        .bg(rgb(if is_selected {
                            theme::SELECTION_BG
                        } else if ix % 2 == 0 {
                            theme::HEX_BG
                        } else {
                            theme::PANEL_BG
                        }))
                        .child(
                            div()
                                .w(px(86.0))
                                .flex_shrink_0()
                                .text_color(rgb(theme::OFFSET_TEXT))
                                .child(format!("{:08X}", hit.offset)),
                        )
                        .child(
                            div()
                                .w(px(66.0))
                                .flex_shrink_0()
                                .text_size(px(9.5))
                                .text_color(rgb(format_color(hit.format)))
                                .child(hit.format.label()),
                        )
                        .child(
                            div()
                                .w(px(48.0))
                                .flex_shrink_0()
                                .text_color(rgb(theme::MUTED))
                                .child(format!("{}", hit.length)),
                        )
                        .child(
                            h_flex()
                                .w(px(190.0))
                                .flex_shrink_0()
                                .gap_1()
                                .items_center()
                                .overflow_hidden()
                                .children(hit.tags.iter().copied().map(semantic_chip))
                                .children(user_tags.iter().map(|tag| user_tag_chip(tag))),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_color(rgb(if hit.tags.is_empty() {
                                    theme::HEX_TEXT
                                } else {
                                    theme::DIRTY
                                }))
                                .child(truncate(&hit.value, 140)),
                        );
                    if !is_selected {
                        line = line.cursor_pointer();
                    }
                    out.push(line.on_click(move |_, _window, cx| {
                        if let Some(panel) = weak.upgrade() {
                            panel.update(cx, |panel, cx| panel.select_hit(hit_index, cx));
                        }
                    }));
                }
                out
            })
            .track_scroll(&self.scroll)
            .size_full()
            .into_any_element()
        };

        let legend = h_flex()
            .gap_2()
            .items_center()
            .children(StringTag::ALL_ORDER.into_iter().map(|tag| {
                h_flex()
                    .gap_1()
                    .items_center()
                    .child(
                        div()
                            .w(px(7.0))
                            .h(px(7.0))
                            .rounded_sm()
                            .bg(rgb(tag_color(tag))),
                    )
                    .child(
                        div()
                            .text_size(px(9.0))
                            .text_color(rgb(theme::FAINT))
                            .child(tag.label()),
                    )
            }));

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
                        h_flex()
                            .w_full()
                            .gap_3()
                            .items_center()
                            .justify_between()
                            .child(status)
                            .child(legend),
                    )
                    .child(details),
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
                            .id("strings-scrollbar")
                            .mode(ScrollbarMode::Always)
                            .viewport_from_layout(),
                    ),
            )
    }
}

impl StringTag {
    const ALL_ORDER: [StringTag; 5] = [
        StringTag::Url,
        StringTag::FilePath,
        StringTag::Guid,
        StringTag::IpAddress,
        StringTag::Timestamp,
    ];
}
