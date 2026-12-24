//! Annotation editor and references rows for the Disassembly tab.

use super::*;
use gpui_kit::component::Disableable as _;

/// Inputs for the selected instruction's label, note and tags.
pub(super) fn annotation_editor(panel: &DisasmPanel, cx: &mut Context<DisasmPanel>) -> AnyElement {
    let mono = cx.theme().mono_font_family.clone();
    let selected_info = panel.rows.get(panel.selected_row).map(|row| {
        (
            row.instruction.address_u64(),
            panel.annotations
                .label(Location::va(row.instruction.address_u64()))
                .unwrap_or("")
                .to_string(),
        )
    });
    let mut editor = h_flex().gap_2().items_center().flex_wrap();
    editor = editor.child(
        div()
            .text_size(px(9.5))
            .font_semibold()
            .text_color(rgb(theme::FAINT))
            .child("ANNOTATE"),
    );
    if let Some((address, existing)) = selected_info {
        editor = editor.child(
            div()
                .text_size(px(10.0))
                .font_family(mono.clone())
                .text_color(rgb(theme::ACCENT))
                .child(hex_offset(address)),
        );
        if !existing.is_empty() {
            editor = editor.child(
                div()
                    .text_size(px(10.0))
                    .text_color(rgb(theme::SUCCESS))
                    .child(existing),
            );
        }
    } else {
        editor = editor.child(
            div()
                .text_size(px(10.0))
                .text_color(rgb(theme::MUTED))
                .child("click an instruction row to select it"),
        );
    }
    editor = editor
        .child(div().w(px(170.0)).child(Input::new(&panel.label_input).small()))
        .child(div().flex_1().min_w(px(160.0)).child(Input::new(&panel.note_input).small()))
        .child(div().w(px(140.0)).child(Input::new(&panel.tags_input).small()))
        .child(
            Button::new("disasm-apply")
                .xsmall()
                .primary()
                .label("Apply")
                .tooltip("Set the label, note and tags on the selected address; empty fields clear them")
                .on_click(cx.listener(|this, _, _window, cx| this.apply_annotation(cx))),
        )
        .child(
            Button::new("disasm-nop")
                .xsmall()
                .ghost()
                .label("NOP")
                .tooltip("Overwrite the selected instruction with architecture NOPs (undoable, unsaved)")
                .disabled(panel.rows.get(panel.selected_row).is_none())
                .on_click(cx.listener(|this, _, _window, cx| this.nop_selected(cx))),
        )
        .child(
            Button::new("disasm-jump-target")
                .xsmall()
                .ghost()
                .label("Jump target")
                .tooltip("Jump to the selected instruction's branch/call target")
                .disabled(
                    panel
                        .rows
                        .get(panel.selected_row)
                        .and_then(|row| row.target)
                        .is_none(),
                )
                .on_click(cx.listener(|this, _, window, cx| {
                    this.goto_selected_target(window, cx)
                })),
        )
        .child(
            Button::new("disasm-copy-addr")
                .xsmall()
                .ghost()
                .label("Copy addr")
                .tooltip("Copy the selected instruction's address")
                .disabled(panel.rows.get(panel.selected_row).is_none())
                .on_click(cx.listener(|this, _, _window, cx| this.copy_selected_address(cx))),
        )
        .child(
            Button::new("disasm-copy-bytes")
                .xsmall()
                .ghost()
                .label("Copy bytes")
                .tooltip("Copy the selected instruction's raw bytes as hex")
                .disabled(panel.rows.get(panel.selected_row).is_none())
                .on_click(cx.listener(|this, _, _window, cx| this.copy_selected_bytes(cx))),
        );
    editor.into_any_element()
}

/// Incoming branch references to the selected address.
pub(super) fn references_row(panel: &DisasmPanel, cx: &mut Context<DisasmPanel>) -> AnyElement {
    let selected_address = panel
        .rows
        .get(panel.selected_row)
        .map(|row| row.instruction.address_u64());
    let local_refs: Vec<usize> = selected_address
        .map(|address| panel.local_refs(address))
        .unwrap_or_default();
    let mut refs_row = h_flex().gap_1().items_center().flex_wrap().child(
        div()
            .pr_1()
            .text_size(px(9.5))
            .font_semibold()
            .text_color(rgb(theme::FAINT))
            .child(match selected_address {
                Some(address) => match panel.annotations.label(Location::va(address)) {
                    Some(label) => format!("REFERENCES TO {label} ({})", hex_offset(address)),
                    None => format!("REFERENCES TO {}", hex_offset(address)),
                },
                None => "REFERENCES".to_string(),
            }),
    );
    match selected_address {
        Some(_) => {
            if local_refs.is_empty() {
                refs_row = refs_row.child(
                    div()
                        .text_size(px(10.0))
                        .text_color(rgb(theme::MUTED))
                        .child("none in this section"),
                );
            }
            for ix in local_refs.iter().take(12).copied() {
                let address = panel
                    .rows
                    .get(ix)
                    .map(|row| row.instruction.address_u64())
                    .unwrap_or(0);
                let text = panel
                    .rows
                    .get(ix)
                    .map(|row| row.instruction.text())
                    .unwrap_or_default();
                refs_row = refs_row.child(
                    Button::new(("disasm-ref", ix))
                        .xsmall()
                        .ghost()
                        .label(format!("{address:08X}  {text}"))
                        .tooltip("Select the referencing instruction")
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.select_row(ix, window, cx);
                        })),
                );
            }
            if panel.external_refs_target == selected_address
                && !panel.external_refs.is_empty()
            {
                for (ix, reference) in panel.external_refs.iter().enumerate().take(12) {
                    let section = panel
                        .sections
                        .get(reference.section)
                        .map(|section| section.name.clone())
                        .unwrap_or_default();
                    refs_row = refs_row.child(
                        Button::new(("disasm-extref", ix))
                            .xsmall()
                            .ghost()
                            .label(format!("{section} + {:08X}", reference.address))
                            .tooltip(reference.text.clone())
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.goto_external(ix, window, cx);
                            })),
                    );
                }
            }
            refs_row = refs_row.child(
                Button::new("disasm-find-refs")
                    .xsmall()
                    .ghost()
                    .label("Find all sections")
                    .tooltip(
                        "Decode the other executable sections and list every branch to this address",
                    )
                    .on_click(cx.listener(|this, _, _window, cx| this.find_references(cx))),
            );
        }
        None => {
            refs_row = refs_row.child(
                div()
                    .text_size(px(10.0))
                    .text_color(rgb(theme::MUTED))
                    .child("select an instruction row"),
            );
        }
    }
    refs_row.into_any_element()
}
