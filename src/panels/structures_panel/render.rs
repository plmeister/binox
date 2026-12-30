use super::*;
use super::data::{collect_rows, RowData};

impl Render for StructuresPanel {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let mono = cx.theme().mono_font_family.clone();
        let doc_id = self.doc.read(cx).id;
        let len = self.doc.read(cx).buffer.len();
        let def_buttons: Vec<(String, bool)> = self
            .definitions
            .iter()
            .enumerate()
            .map(|(index, def)| (def.name.clone(), index == self.selected))
            .collect();
        let base_raw = self.base_input.read(cx).value().to_string();
        let mut base_error: Option<String> = None;
        let base = match parse_offset(&base_raw) {
            Ok(base) => Some(base),
            Err(err) => {
                base_error = Some(err);
                None
            }
        };
        let parsed = base.and_then(|base| self.parse_selected(cx, base));
        let mut rows: Vec<RowData> = Vec::new();
        if let Some(parsed) = &parsed {
            collect_rows(&parsed.fields, 0, len, &mut rows);
        }
        let rows = Rc::new(rows);
        let row_count = rows.len();

        let mut definition_row = h_flex().gap_1().items_center().flex_wrap();
        if def_buttons.is_empty() {
            definition_row = definition_row.child(
                div()
                    .text_size(px(10.0))
                    .text_color(rgb(theme::FAINT))
                    .child("No definitions yet — load a JSON definition file below or run `struct add <file>` in the console."),
            );
        } else {
            for (index, (name, selected)) in def_buttons.into_iter().enumerate() {
                definition_row = definition_row.child(
                    Button::new(("struct-def", index))
                        .xsmall()
                        .ghost()
                        .label(name)
                        .selected(selected)
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.select_definition(index, cx);
                        })),
                );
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
                    .child("STRUCTURES"),
            )
            .child(
                div()
                    .text_size(px(9.5))
                    .text_color(rgb(theme::FAINT))
                    .child("base"),
            )
            .child(div().w(px(100.0)).child(Input::new(&self.base_input).small()))
            .child(
                Button::new("struct-base-cursor")
                    .xsmall()
                    .ghost()
                    .label("At cursor")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.set_base_at_cursor(window, cx);
                    })),
            )
            .child(
                Button::new("struct-reload")
                    .xsmall()
                    .ghost()
                    .label("Reload")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.reload_from_sidecar(cx);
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
                    .w(px(230.0))
                    .child(Input::new(&self.json_path_input).small()),
            )
            .child(
                Button::new("struct-load")
                    .xsmall()
                    .outline()
                    .label("Load JSON")
                    .on_click(cx.listener(|this, _, _, cx| {
                        let raw = this.json_path_input.read(cx).value().to_string();
                        this.load_structures_path(&raw, cx);
                    })),
            );

        let mut info_line = h_flex()
            .gap_2()
            .items_center()
            .text_size(px(10.0))
            .text_color(rgb(theme::MUTED));
        if let Some(parsed) = &parsed {
            info_line = info_line.child(format!(
                "{} @ {} · {} bytes{}",
                parsed.name,
                hex_offset(parsed.base_offset),
                parsed.size,
                if parsed.truncated { " · truncated (past EOF)" } else { "" }
            ));
        }
        if let Some(error) = self.error.as_ref().or(base_error.as_ref()) {
            info_line = info_line.child(
                div()
                    .text_color(rgb(theme::DIRTY))
                    .child(error.clone()),
            );
        } else if self.error.is_none() {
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
            .child(div().w(px(86.0)).flex_shrink_0().child("OFFSET"))
            .child(div().w(px(46.0)).flex_shrink_0().child("SIZE"))
            .child(div().w(px(90.0)).flex_shrink_0().child("TYPE"))
            .child(div().w(px(190.0)).flex_shrink_0().child("FIELD"))
            .child(div().flex_1().child("VALUE"))
            .child(div().w(px(150.0)).flex_shrink_0().child("REFERENCE"));

        let root = self.root.clone();
        let rows_for_list = rows.clone();
        let mono_rows = mono.clone();
        let body: AnyElement = if parsed.is_none() {
            div()
                .p_3()
                .text_size(px(10.5))
                .text_color(rgb(theme::MUTED))
                .child("Select or load a structure definition to parse fields.")
                .into_any_element()
        } else if row_count == 0 {
            div()
                .p_3()
                .text_size(px(10.5))
                .text_color(rgb(theme::MUTED))
                .child("This structure has no fields.")
                .into_any_element()
        } else {
            uniform_list("structures-listing", row_count, move |range, _window, _cx| {
                let mut out = Vec::with_capacity(range.len());
                for ix in range {
                    let row = rows_for_list[ix].clone();
                    let selection = row.selection;
                    let row_root = root.clone();
                    let mut line = h_flex()
                        .id(("structure-row", ix))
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
                        .pl(px(8.0 + row.depth as f32 * 14.0))
                        .pr_2()
                        .child(
                            div()
                                .w(px(86.0))
                                .flex_shrink_0()
                                .text_color(rgb(theme::OFFSET_TEXT))
                                .child(format!("{:08X}", row.offset)),
                        )
                        .child(
                            div()
                                .w(px(46.0))
                                .flex_shrink_0()
                                .text_color(rgb(theme::MUTED))
                                .child(format!("{}", row.size)),
                        )
                        .child(
                            div()
                                .w(px(90.0))
                                .flex_shrink_0()
                                .text_color(rgb(theme::ACCENT))
                                .child(row.type_name.clone()),
                        )
                        .child(
                            div()
                                .w(px(190.0))
                                .flex_shrink_0()
                                .text_color(rgb(theme::TEXT))
                                .child(row.name.clone()),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_color(rgb(if row.error.is_some() || row.truncated {
                                    theme::DIRTY
                                } else {
                                    theme::SUCCESS
                                }))
                                .child(row.display.clone()),
                        );
                    if let Some((space, _target, resolved)) = row.reference {
                        let button_label = match resolved {
                            Some(offset) => {
                                format!("{}→{}", space.label(), hex_offset(offset))
                            }
                            None => format!("{} unresolved", space.label()),
                        };
                        let ref_root = root.clone();
                        line = line.child(
                            div().w(px(150.0)).flex_shrink_0().child(
                                Button::new(("structure-ref", ix))
                                    .xsmall()
                                    .ghost()
                                    .label(button_label)
                                    .on_click(move |_, window, cx| {
                                        if let (Some(offset), Some(root)) = (resolved, ref_root.upgrade()) {
                                            root.update(cx, |root, cx| {
                                                root.reveal_range(doc_id, offset, 1, window, cx);
                                            });
                                        }
                                    }),
                            ),
                        );
                    } else {
                        line = line.child(div().w(px(150.0)).flex_shrink_0());
                    }
                    if let Some(error) = &row.error {
                        line = line.child(
                            div()
                                .max_w(px(260.0))
                                .text_color(rgb(theme::FAINT))
                                .child(error.clone()),
                        );
                    }
                    if let Some((row_offset, row_end)) = selection {
                        let row_size = row_end - row_offset;
                        line = line.cursor_pointer().on_click(move |_, window, cx| {
                            if let Some(root) = row_root.upgrade() {
                                root.update(cx, |root, cx| {
                                    root.reveal_range(doc_id, row_offset, row_size, window, cx);
                                });
                            }
                        });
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
                    .child(definition_row)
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
                            .id("structures-scrollbar")
                            .mode(ScrollbarMode::Always)
                            .viewport_from_layout(),
                    ),
            )
    }
}
