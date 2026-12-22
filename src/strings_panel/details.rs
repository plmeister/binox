//! Selected-string details: value, pointer references, user tags and code
//! cross-references.

use super::*;

pub(super) fn details(panel: &StringsPanel, cx: &mut Context<StringsPanel>) -> AnyElement {
    let selected_hit = panel.selected.and_then(|ix| panel.hits.get(ix).cloned());
    let mono = cx.theme().mono_font_family.clone();
    if let Some(hit) = &selected_hit {
        let text = truncate(&hit.value, 140);
        let value_row = h_flex()
            .w_full()
            .gap_2()
            .items_center()
            .child(
                div()
                    .flex_shrink_0()
                    .text_size(px(9.5))
                    .font_semibold()
                    .text_color(rgb(theme::FAINT))
                    .child("SELECTED"),
            )
            .child(
                div()
                    .flex_shrink_0()
                    .px_1()
                    .rounded_sm()
                    .bg(rgb(theme::CARD_BG))
                    .text_size(px(9.5))
                    .text_color(rgb(format_color(hit.format)))
                    .child(hit.format.label()),
            )
            .child(
                div()
                    .flex_shrink_0()
                    .font_family(mono.clone())
                    .text_size(px(10.5))
                    .text_color(rgb(theme::OFFSET_TEXT))
                    .child(format!(
                        "{} · {} bytes",
                        hex_offset(hit.offset),
                        hit.length
                    )),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .font_family(mono.clone())
                    .text_size(px(10.5))
                    .text_color(rgb(theme::TEXT))
                    .child(text),
            )
            .child(
                Button::new("strings-jump")
                    .xsmall()
                    .ghost()
                    .label("Jump to location")
                    .tooltip("Select the string's bytes in the hex view")
                    .on_click(cx.listener(|this, _, window, cx| {
                        if let Some(ix) = this.selected {
                            if let Some(hit) = this.hits.get(ix).cloned() {
                                this.jump_to(hit.offset, hit.length, window, cx);
                            }
                        }
                    })),
            );

        let mut refs_row = h_flex()
            .w_full()
            .gap_1()
            .items_center()
            .flex_wrap()
            .child(
                div()
                    .pr_1()
                    .text_size(px(9.5))
                    .font_semibold()
                    .text_color(rgb(theme::FAINT))
                    .child(format!("REFERENCES ({})", panel.refs.len())),
            );
        if panel.refs_scanned && panel.refs.is_empty() {
            refs_row = refs_row.child(
                div()
                    .text_size(px(10.0))
                    .text_color(rgb(theme::MUTED))
                    .child("no pointer-sized values match this offset/address"),
            );
        }
        if panel.refs_scanned {
            for (ix, reference) in panel.refs.iter().enumerate().take(MAX_REF_BUTTONS) {
                let offset = reference.offset;
                let width = reference.width as u64;
                refs_row = refs_row.child(
                    Button::new(("strings-ref", ix))
                        .xsmall()
                        .ghost()
                        .label(format!("{}·{}b", hex_offset(offset), reference.width))
                        .tooltip("Jump to this likely pointer reference")
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.jump_to(offset, width, window, cx);
                        })),
                );
            }
            if panel.refs.len() > MAX_REF_BUTTONS {
                refs_row = refs_row.child(
                    div()
                        .text_size(px(9.5))
                        .text_color(rgb(theme::MUTED))
                        .child(format!("+{} more", panel.refs.len() - MAX_REF_BUTTONS)),
                );
            }
        }
        // User tags: remove existing, add new ones (saved to the sidecar).
        let user_tags: Vec<String> = panel
            .annotations
            .tags(Location::offset(hit.offset))
            .to_vec();
        let mut tags_row = h_flex()
            .w_full()
            .gap_1()
            .items_center()
            .flex_wrap()
            .child(
                div()
                    .pr_1()
                    .text_size(px(9.5))
                    .font_semibold()
                    .text_color(rgb(theme::FAINT))
                    .child("TAGS"),
            );
        if user_tags.is_empty() {
            tags_row = tags_row.child(
                div()
                    .pr_1()
                    .text_size(px(10.0))
                    .text_color(rgb(theme::MUTED))
                    .child("none"),
            );
        }
        for (ix, tag) in user_tags.iter().enumerate() {
            let tag_label = tag.clone();
            tags_row = tags_row.child(
                Button::new(("strings-remove-tag", ix))
                    .xsmall()
                    .ghost()
                    .label(format!("{tag} ×"))
                    .tooltip("Remove this tag from the string")
                    .on_click(cx.listener(move |this, _, _window, cx| {
                        this.remove_tag(tag_label.clone(), cx);
                    })),
            );
        }
        tags_row = tags_row
            .child(
                div()
                    .w(px(170.0))
                    .child(Input::new(&panel.tag_input).small()),
            )
            .child(
                Button::new("strings-add-tag")
                    .xsmall()
                    .ghost()
                    .label("Add tag")
                    .tooltip("Attach the typed tag(s) to this string and save the sidecar")
                    .on_click(cx.listener(|this, _, window, cx| this.apply_tag(window, cx))),
            );

        // Disassembly references to this string.
        let mut code_row = h_flex()
            .w_full()
            .gap_1()
            .items_center()
            .flex_wrap()
            .child(
                div()
                    .pr_1()
                    .text_size(px(9.5))
                    .font_semibold()
                    .text_color(rgb(theme::FAINT))
                    .child(format!("CODE REFERENCES ({})", panel.code_refs.len())),
            )
            .child(
                Button::new("strings-find-code")
                    .xsmall()
                    .ghost()
                    .label("Find in disassembly")
                    .tooltip(
                        "Decode executable sections and list instructions that reference this string",
                    )
                    .on_click(cx.listener(|this, _, _window, cx| this.find_code_refs(cx))),
            );
        if panel.code_refs_scanned && panel.code_refs.is_empty() {
            code_row = code_row.child(
                div()
                    .text_size(px(10.0))
                    .text_color(rgb(theme::MUTED))
                    .child("no instruction operands reference this string"),
            );
        }
        for (ix, reference) in panel.code_refs.iter().enumerate().take(MAX_CODE_REF_BUTTONS) {
            let label = format!(
                "{} + {:08X}",
                reference.section_name, reference.address
            );
            let tooltip = format!(
                "{} + {:08X}: {}\nJump to this instruction in the disassembly tab",
                reference.section_name, reference.address, reference.text
            );
            code_row = code_row.child(
                Button::new(("strings-code-ref", ix))
                    .xsmall()
                    .ghost()
                    .label(label)
                    .tooltip(tooltip)
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.goto_code_ref(ix, window, cx);
                    })),
            );
        }
        if panel.code_refs.len() > MAX_CODE_REF_BUTTONS {
            code_row = code_row.child(
                div()
                    .text_size(px(9.5))
                    .text_color(rgb(theme::MUTED))
                    .child(format!("+{} more", panel.code_refs.len() - MAX_CODE_REF_BUTTONS)),
            );
        }

        v_flex()
            .w_full()
            .gap_1()
            .child(value_row)
            .child(tags_row)
            .child(refs_row)
            .child(code_row)
            .into_any_element()
    } else {
        h_flex()
            .gap_2()
            .items_center()
            .child(
                div()
                    .text_size(px(9.5))
                    .font_semibold()
                    .text_color(rgb(theme::FAINT))
                    .child("SELECTED"),
            )
            .child(
                div()
                    .text_size(px(10.0))
                    .text_color(rgb(theme::MUTED))
                    .child("click a string to see its details and pointer references"),
            )
            .into_any_element()
    }
}
