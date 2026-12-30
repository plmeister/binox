use super::*;

impl FilePanel {
    fn render_overview(&self, cx: &mut Context<Self>) -> gpui::AnyElement {
        let Some(image) = self.overview.clone() else {
            return div()
                .w(px(OVERVIEW_DISPLAY_WIDTH))
                .h_full()
                .flex_shrink_0()
                .into_any_element();
        };
        let total_rows = self.total_rows().max(1) as f32;
        let visible_rows = self.visible_rows() as f32;
        let visible_ratio = (visible_rows / total_rows).clamp(0.0, 1.0);
        let top_ratio = (self.scroll_row as f32 / total_rows).clamp(0.0, 1.0 - visible_ratio);
        let this = cx.entity().downgrade();
        div()
            .w(px(OVERVIEW_DISPLAY_WIDTH))
            .h_full()
            .flex_shrink_0()
            .mr(px(SCROLLBAR_GUTTER))
            .border_l_1()
            .border_color(rgb(theme::HEX_BORDER))
            .child(
                div()
                    .id("hex-overview")
                    .relative()
                    .w_full()
                    .h_full()
                    .overflow_hidden()
                    .on_prepaint(move |bounds, _window, cx| {
                        let _ = this.update(cx, |panel, _| {
                            panel.overview_bounds = Some(bounds);
                        });
                    })
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(Self::click_overview),
                    )
                    .on_mouse_move(cx.listener(Self::drag_overview))
                    .on_mouse_up(
                        MouseButton::Left,
                        cx.listener(|this, _ev: &MouseUpEvent, _window, _cx| {
                            this.stop_overview_drag();
                        }),
                    )
                    .on_mouse_up_out(
                        MouseButton::Left,
                        cx.listener(|this, _ev: &MouseUpEvent, _window, _cx| {
                            this.stop_overview_drag();
                        }),
                    )
                    .child(
                        img(ImageSource::Render(image))
                            .w_full()
                            .h_full()
                            .object_fit(ObjectFit::Fill),
                    )
                    .child(
                        div()
                            .absolute()
                            .left_0()
                            .right_0()
                            .top(relative(top_ratio))
                            .h(relative(visible_ratio))
                            .min_h(px(4.0))
                            .bg(rgba(0x7AA2F733))
                            .border_1()
                            .border_color(rgba(0x7AA2F7CC)),
                    ),
            )
            .into_any_element()
    }

    fn render_header(&self) -> gpui::AnyElement {
        let layout = self.layout;
        let bpr = layout.bytes_per_row();
        let group = layout.group_size();
        let mut row = div()
            .flex()
            .flex_row()
            .items_center()
            .h(px(HEADER_HEIGHT))
            .w_full()
            .bg(rgb(theme::HEX_HEADER_BG))
            .border_b_1()
            .border_color(rgb(theme::HEX_BORDER))
            .text_size(px(layout.header_font_size()))
            .font_semibold()
            .text_color(rgb(theme::HEADER_TEXT));

        row = row.child(
            div()
                .w(px(layout.offset_width()))
                .flex_shrink_0()
                .pr(px(10.0))
                .flex()
                .justify_end()
                .child("OFFSET"),
        );
        for col in 0..bpr {
            if col > 0 && col % group == 0 {
                row = row.child(div().w(px(layout.group_gap())).flex_shrink_0());
            }
            row = row.child(
                div()
                    .w(px(layout.hex_cell_width()))
                    .flex_shrink_0()
                    .flex()
                    .justify_center()
                    .child(format!("{col:02X}")),
            );
        }
        row = row.child(
            div()
                .w(px(layout.ascii_pad()))
                .flex_shrink_0()
                .h_full()
                .border_l_1()
                .border_color(rgb(theme::HEX_BORDER)),
        );
        row = row.child(
            div()
                .flex_1()
                .min_w_0()
                .pl(px(8.0))
                .child("ASCII"),
        );
        row.into_any_element()
    }

    fn render_hex_row(&self, row_index: u64, cx: &mut Context<Self>) -> gpui::AnyElement {
        let layout = self.layout;
        let bpr = layout.bytes_per_row();
        let group = layout.group_size();
        let len = self.len;
        let row_base = row_index * bpr;
        if row_base >= len {
            return div().h(px(ROW_HEIGHT)).into_any_element();
        }
        let bytes = self.doc.read(cx).buffer.slice(row_base, bpr as usize);
        let selection = self.selection();
        let shared_highlights = self.shared_highlights.clone();
        let mono = cx.theme().mono_font_family.clone();

        let mut row = div()
            .flex()
            .flex_row()
            .items_center()
            .h(px(ROW_HEIGHT))
            .w_full()
            .font_family(mono)
            .text_size(px(layout.font_size()));

        row = row.child(
            div()
                .w(px(layout.offset_width()))
                .flex_shrink_0()
                .pr(px(10.0))
                .flex()
                .justify_end()
                .text_color(rgb(theme::OFFSET_TEXT))
                .child(format!("{row_base:08X}")),
        );

        for col in 0..bpr {
            if col > 0 && col % group == 0 {
                row = row.child(div().w(px(layout.group_gap())).flex_shrink_0());
            }
            let Some(&byte) = bytes.get(col as usize) else {
                row = row
                    .child(div().w(px(layout.hex_cell_width())).flex_shrink_0());
                continue;
            };
            let offset = row_base + col;
            let is_cursor = offset == self.cursor;
            let selected = selection.is_some_and(|(start, end)| offset >= start && offset < end);
            let shared = shared_highlights
                .iter()
                .any(|&(start, end)| offset >= start && offset < end);
            let bg = if is_cursor && (selected || shared) {
                Some(theme::SELECTION_CURSOR_BG)
            } else if is_cursor {
                Some(theme::CURSOR_BG)
            } else if selected {
                Some(theme::SELECTION_BG)
            } else if shared {
                Some(theme::REFERENCE_BG)
            } else {
                None
            };
            let fg = if is_cursor {
                theme::CURSOR_TEXT
            } else {
                theme::HEX_TEXT
            };
            let mut cell = div()
                .id(("hex-cell", offset))
                .w(px(layout.hex_cell_width()))
                .h(px(ROW_HEIGHT))
                .flex_shrink_0()
                .flex()
                .items_center()
                .justify_center()
                .text_color(rgb(fg))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, ev: &MouseDownEvent, window, cx| {
                        this.click_byte(offset, FocusCol::Hex, ev.modifiers.shift, window, cx);
                    }),
                );
            if let Some(bg) = bg {
                cell = cell.bg(rgb(bg));
            }
            if is_cursor && self.focus_col == FocusCol::Hex && self.nibble.is_some() {
                // Pending high nibble: mark the cell with an accent underline.
                cell = cell.border_b_2().border_color(rgb(theme::ACCENT));
            }
            row = row.child(cell.child(format!("{byte:02X}")));
        }

        row = row.child(
            div()
                .w(px(layout.ascii_pad()))
                .flex_shrink_0()
                .h_full()
                .border_l_1()
                .border_color(rgb(theme::HEX_BORDER)),
        );

        for (col, &byte) in bytes.iter().enumerate() {
            let col = col as u64;
            let offset = row_base + col;
            let is_cursor = offset == self.cursor;
            let selected = selection.is_some_and(|(start, end)| offset >= start && offset < end);
            let shared = shared_highlights
                .iter()
                .any(|&(start, end)| offset >= start && offset < end);
            let printable = (0x20..=0x7E).contains(&byte);
            let bg = if is_cursor && (selected || shared) {
                Some(theme::SELECTION_CURSOR_BG)
            } else if is_cursor {
                Some(theme::CURSOR_BG)
            } else if selected {
                Some(theme::SELECTION_BG)
            } else if shared {
                Some(theme::REFERENCE_BG)
            } else {
                None
            };
            let fg = if is_cursor {
                theme::CURSOR_TEXT
            } else if printable {
                theme::ASCII_PRINT
            } else {
                theme::ASCII_DOT
            };
            let ch = if printable { byte as char } else { '.' };
            let mut cell = div()
                .id(("ascii-cell", offset))
                .w(px(layout.ascii_cell_width()))
                .h(px(ROW_HEIGHT))
                .flex_shrink_0()
                .flex()
                .items_center()
                .justify_center()
                .text_color(rgb(fg))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, ev: &MouseDownEvent, window, cx| {
                        this.click_byte(offset, FocusCol::Ascii, ev.modifiers.shift, window, cx);
                    }),
                );
            if let Some(bg) = bg {
                cell = cell.bg(rgb(bg));
            }
            row = row.child(cell.child(ch.to_string()));
        }

        row.into_any_element()
    }

    fn render_empty_state(&self) -> gpui::AnyElement {
        div()
            .flex()
            .flex_col()
            .items_center()
            .justify_center()
            .gap(px(8.0))
            .flex_1()
            .w_full()
            .child(
                div()
                    .text_size(px(15.0))
                    .font_semibold()
                    .text_color(rgb(theme::TEXT))
                    .child("Empty file"),
            )
            .child(
                div()
                    .text_size(px(12.0))
                    .text_color(rgb(theme::MUTED))
                    .child("Type a hex digit to append the first byte, or use Insert 0x00 in Tools."),
            )
            .into_any_element()
    }
}

impl EventEmitter<PanelEvent> for FilePanel {}

impl Focusable for FilePanel {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl BasePanel for FilePanel {
    fn panel_name(&self) -> &'static str {
        "FilePanel"
    }

    fn closable(&self, cx: &App) -> bool {
        // Keep at least one tab per workspace, and refuse to discard unsaved
        // edits from the tab strip's close button. Close asks first.
        let more_than_one = self
            .workspace
            .upgrade()
            .is_some_and(|ws| ws.read(cx).center_tab_count(cx) > 1);
        more_than_one && !self.dirty
    }

    fn set_active(&mut self, active: bool, _window: &mut Window, cx: &mut Context<Self>) {
        if active {
            if let Some(app) = self.app.upgrade() {
                let id = self.id;
                let panel_id = PanelId::from(cx.entity().entity_id());
                app.update(cx, |app, cx| {
                    app.set_active_panel(id, PanelSlot::Hex, panel_id);
                    cx.notify();
                });
            }
        }
    }

    fn on_removed(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        if let Some(app) = self.app.upgrade() {
            let id = self.id;
            let panel_id = PanelId::from(cx.entity().entity_id());
            app.update(cx, |app, cx| {
                app.clear_active_panel(id, PanelSlot::Hex, panel_id);
                cx.notify();
            });
        }
    }
}

impl Panel for FilePanel {
    fn tab_name(&self, _: &App) -> Option<SharedString> {
        Some(self.name.clone())
    }

    fn title(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        let dirty = self.dirty;
        h_flex()
            .gap_1p5()
            .items_center()
            .child(if dirty {
                div()
                    .w(px(7.0))
                    .h(px(7.0))
                    .rounded_full()
                    .bg(rgb(theme::DIRTY))
                    .into_any_element()
            } else {
                div()
                    .w(px(7.0))
                    .h(px(7.0))
                    .rounded_full()
                    .bg(rgb(theme::FAINT))
                    .into_any_element()
            })
            .child(self.name.clone())
    }

    fn inner_padding(&self, _: &App) -> bool {
        false
    }
}


impl Render for FilePanel {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let len = self.len;
        // Apply any pixel offset dragged on the scrollbar since the last frame.
        if let Some(row) = self
            .scrollbar
            .take_pending_row(ROW_HEIGHT, self.max_scroll_row())
        {
            self.scroll_row = row;
        }
        // Keep state sane if the buffer changed underneath us.
        self.cursor = self.cursor.min(self.max_cursor());
        self.scroll_row = self.scroll_row.min(self.max_scroll_row());
        let visible = self.visible_rows();
        let scroll_row = self.scroll_row;
        let body_height = f32::from(px(ROW_HEIGHT)) * visible as f32;
        let viewport_height = (self.view_height - HEADER_HEIGHT).max(ROW_HEIGHT);
        let total_rows = self.total_rows();
        self.scrollbar.sync(
            -(scroll_row as f32 * ROW_HEIGHT),
            viewport_height,
            total_rows as f32 * ROW_HEIGHT,
        );
        self.ensure_overview(cx);
        let overview = self.render_overview(cx);
        let mono = cx.theme().mono_font_family.clone();

        let mut rows: Vec<gpui::AnyElement> = Vec::new();
        if len > 0 {
            for ix in 0..visible {
                rows.push(self.render_hex_row(scroll_row + ix, cx));
            }
        }

        let body: gpui::AnyElement = if len == 0 {
            self.render_empty_state()
        } else {
            div()
                .id("hex-rows")
                .flex()
                .flex_col()
                .w_full()
                .h(px(body_height))
                .children(rows)
                .into_any_element()
        };

        let this = cx.entity().downgrade();
        div()
            .id("file-editor")
            .track_focus(&self.focus_handle)
            .on_key_down(cx.listener(Self::on_key_down))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _ev: &MouseDownEvent, window, cx| {
                    window.focus(&this.focus_handle, cx);
                    cx.notify();
                }),
            )
            .on_scroll(cx.listener(|this, ev: &ScrollEvent, _window, cx| {
                let delta = ev.delta.pixel_delta(px(ROW_HEIGHT));
                let dy = f32::from(delta.y);
                if dy.abs() > 0.01 {
                    let rows = (dy / ROW_HEIGHT).round() as i64;
                    // Wheel-up is positive in GPUI and should reveal earlier rows.
                    this.scroll_by(-rows.max(-50).min(50));
                    cx.notify();
                }
            }))
            .on_prepaint({
                let this = this.clone();
                move |bounds, window, cx| {
                    let height = f32::from(bounds.size.height);
                    let changed = this
                        .update(cx, |panel, _| {
                            if (panel.view_height - height).abs() > 0.5 {
                                panel.view_height = height;
                                true
                            } else {
                                false
                            }
                        })
                        .unwrap_or(false);
                    if changed {
                        let this = this.clone();
                        window.on_next_frame(move |_, cx| {
                            let _ = this.update(cx, |_, cx| cx.notify());
                        });
                    }
                }
            })
            .flex()
            .flex_col()
            .size_full()
            .bg(rgb(theme::HEX_BG))
            .text_color(rgb(theme::HEX_TEXT))
            .font_family(mono)
            .overflow_hidden()
            .child(self.render_header())
            .child(
                div()
                    .relative()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_hidden()
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .flex_1()
                            .min_h_0()
                            .w_full()
                            .overflow_hidden()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .h_full()
                                    .overflow_hidden()
                                    .child(body),
                            )
                            .child(overview),
                    )
                    .child(
                        Scrollbar::vertical(&self.scrollbar)
                            .id("hex-scrollbar")
                            .mode(ScrollbarMode::Always)
                            .viewport_from_layout(),
                    ),
            )
    }
}
