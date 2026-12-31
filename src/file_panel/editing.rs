use super::*;

impl FilePanel {
    pub fn set_layout(&mut self, layout: HexLayout, cx: &mut Context<Self>) {
        if self.layout == layout {
            return;
        }
        let old_bpr = self.bytes_per_row();
        let visible = self.visible_rows();
        let cursor_row = self.cursor / old_bpr;
        let cursor_was_visible =
            cursor_row >= self.scroll_row && cursor_row < self.scroll_row.saturating_add(visible);
        let top_byte = self.scroll_row.saturating_mul(old_bpr);

        self.layout = layout;
        let bpr = self.bytes_per_row();
        self.scroll_row = (top_byte / bpr).min(self.max_scroll_row());
        self.cursor = self.cursor.min(self.max_cursor());
        if let Some(anchor) = self.anchor {
            self.anchor = if self.len == 0 {
                None
            } else {
                Some(anchor.min(self.max_cursor()))
            };
        }
        self.nibble = None;
        if cursor_was_visible {
            self.ensure_cursor_visible();
        }
        self.publish(cx);
        cx.notify();
    }

    /// Push view cursor/selection metadata into the shared workspace model and
    /// publish the selection in the shared document model.
    pub fn publish(&self, cx: &mut Context<Self>) {
        let Some(app) = self.app.upgrade() else {
            return;
        };
        let id = self.id;
        let cursor = self.cursor;
        let selection = self.selection();
        let owned_bytes = self.doc.read(cx).buffer.owned_bytes();
        let meta = self.doc.read(cx).meta();
        app.update(cx, |app, cx| {
            app.update_workspace_document(meta);
            app.update_workspace_view(id, cursor, selection, owned_bytes);
            cx.notify();
        });

        let source = self.selection_source;
        let len = self.len;
        let mut state = SelectionState::default();
        match selection {
            Some((start, end)) if end > start => {
                state.select_range(
                    SelectionRange::new(AddressSpace::FileOffset, start, end - start),
                    source,
                );
            }
            _ if cursor < len => {
                state.select_range(
                    SelectionRange::new(AddressSpace::FileOffset, cursor, 1),
                    source,
                );
            }
            _ => {
                state.select_point(DocumentLocation::file_offset(cursor), source);
            }
        }
        let doc = self.doc.clone();
        doc.update(cx, |doc, cx| {
            if doc.publish_selection(source, state) {
                cx.notify();
            }
        });
    }

    /// Overwrite a byte range as a single undoable edit.
    #[allow(dead_code)]
    pub fn overwrite_range(
        &mut self,
        offset: u64,
        data: &[u8],
        cx: &mut Context<Self>,
    ) -> Result<usize, String> {
        let doc = self.doc.clone();
        let changed = doc
            .update(cx, |doc, cx| {
                let result = doc.edit(|buffer| buffer.overwrite(offset, data));
                if result.is_ok() {
                    cx.notify();
                }
                result
            })
            .map_err(|err| err.to_string())?;
        self.anchor = None;
        self.nibble = None;
        self.clamp_state();
        self.publish(cx);
        cx.notify();
        Ok(if changed { data.len() } else { 0 })
    }

    /// Insert a zero byte at the cursor (or at offset 0 in an empty file).
    pub fn insert_zero(&mut self, cx: &mut Context<Self>) -> Result<(), String> {
        let offset = if self.len == 0 {
            0
        } else {
            self.cursor
        };
        let doc = self.doc.clone();
        doc.update(cx, |doc, cx| {
            let _ = doc.edit(|buffer| buffer.insert(offset, &[0]));
            cx.notify();
        });
        self.cursor = offset;
        self.anchor = None;
        self.nibble = None;
        self.clamp_state();
        self.publish(cx);
        cx.notify();
        Ok(())
    }

    /// Delete the byte at the cursor.
    pub fn delete_at_cursor(&mut self, cx: &mut Context<Self>) -> Result<bool, String> {
        if self.len == 0 {
            return Ok(false);
        }
        let offset = self.cursor;
        let doc = self.doc.clone();
        doc.update(cx, |doc, cx| {
            let _ = doc.edit(|buffer| buffer.delete(offset, 1));
            cx.notify();
        });
        self.anchor = None;
        self.nibble = None;
        self.clamp_state();
        self.publish(cx);
        cx.notify();
        Ok(true)
    }

    pub fn undo(&mut self, cx: &mut Context<Self>) -> bool {
        let doc = self.doc.clone();
        if !doc.update(cx, |doc, cx| {
            let changed = doc.edit(|buffer| buffer.undo());
            if changed {
                cx.notify();
            }
            changed
        }) {
            return false;
        }
        self.anchor = None;
        self.nibble = None;
        self.clamp_state();
        self.publish(cx);
        cx.notify();
        true
    }

    pub fn redo(&mut self, cx: &mut Context<Self>) -> bool {
        let doc = self.doc.clone();
        if !doc.update(cx, |doc, cx| {
            let changed = doc.edit(|buffer| buffer.redo());
            if changed {
                cx.notify();
            }
            changed
        }) {
            return false;
        }
        self.anchor = None;
        self.nibble = None;
        self.clamp_state();
        self.publish(cx);
        cx.notify();
        true
    }

    /// Save to `path`, then update the display name and dirty state.
    #[allow(dead_code)]
    pub fn save_to(&mut self, path: PathBuf, cx: &mut Context<Self>) -> Result<u64, String> {
        let doc = self.doc.clone();
        let written = doc.update(cx, |doc, cx| {
            let result = doc.save_to(path);
            if result.is_ok() {
                cx.notify();
            }
            result
        })?;
        let doc = self.doc.read(cx);
        self.name = doc.name.clone();
        self.path = doc.path.clone();
        self.dirty = doc.buffer.is_dirty();
        self.len = doc.buffer.len();
        self.publish(cx);
        cx.notify();
        Ok(written)
    }

    pub(super) fn type_hex_digit(&mut self, digit: u8, cx: &mut Context<Self>) {
        let mut inserted = false;
        let mut wrote = false;
        let cursor = self.cursor;
        let pending_nibble = self.nibble;
        let doc = self.doc.clone();
        doc.update(cx, |doc, cx| {
            let (inserted_now, wrote_now) = doc.edit(|buffer| {
                if buffer.len() == 0 {
                    let value = digit << 4;
                    return (buffer.insert(0, &[value]).is_ok(), false);
                }
                let current = buffer.read_byte(cursor).unwrap_or(0);
                if let Some(high) = pending_nibble {
                    let value = (high << 4) | digit;
                    (false, buffer.write_byte(cursor, value).is_ok())
                } else {
                    let value = (current & 0x0F) | (digit << 4);
                    (false, buffer.write_byte(cursor, value).is_ok())
                }
            });
            inserted = inserted_now;
            wrote = wrote_now;
            cx.notify();
        });
        if inserted {
            self.cursor = 0;
            self.anchor = None;
            self.nibble = Some(digit);
        } else if wrote {
            if let Some(high) = self.nibble.take() {
                let _ = high;
                self.anchor = None;
                self.cursor = (self.cursor + 1).min(self.max_cursor());
            } else {
                self.anchor = None;
                self.nibble = Some(digit);
            }
        }
        self.ensure_cursor_visible();
        self.publish(cx);
        cx.notify();
    }

    pub(super) fn type_ascii(&mut self, byte: u8, cx: &mut Context<Self>) {
        let cursor = self.cursor;
        let len = self.len;
        let mut inserted = false;
        let mut wrote = false;
        let doc = self.doc.clone();
        doc.update(cx, |doc, cx| {
            let (inserted_now, wrote_now) = doc.edit(|buffer| {
                if len == 0 {
                    (buffer.insert(0, &[byte]).is_ok(), false)
                } else {
                    (false, buffer.write_byte(cursor, byte).is_ok())
                }
            });
            inserted = inserted_now;
            wrote = wrote_now;
            cx.notify();
        });
        if inserted {
            self.cursor = 0;
            self.anchor = None;
        } else if wrote {
            self.anchor = None;
            self.cursor = (self.cursor + 1).min(self.max_cursor());
        }
        self.nibble = None;
        self.ensure_cursor_visible();
        self.publish(cx);
        cx.notify();
    }

    pub(super) fn on_key_down(&mut self, ev: &KeyDownEvent, _window: &mut Window, cx: &mut Context<Self>) {
        let key = ev.keystroke.key.as_str();
        let lower = key.to_ascii_lowercase();
        let mods = ev.keystroke.modifiers;
        let extend = mods.shift;

        // Ctrl+Home / Ctrl+End jump to the document extremes; Ctrl+Left/Right
        // jump by 256 bytes. Other modified keys are left to global actions.
        if mods.control || mods.platform {
            match lower.as_str() {
                "home" => self.move_cursor(0, extend, cx),
                "end" => self.move_cursor(self.max_cursor(), extend, cx),
                "left" | "right" if !mods.alt => {
                    let step = if lower == "left" { -256 } else { 256 };
                    self.move_delta(step, extend, cx);
                }
                _ => {}
            }
            return;
        }
        if mods.alt {
            return;
        }

        let bpr = self.bytes_per_row() as i64;
        match lower.as_str() {
            "left" => {
                if !extend {
                    if let Some((start, _)) = self.selection() {
                        self.move_cursor(start, false, cx);
                        return;
                    }
                }
                self.move_delta(-1, extend, cx);
            }
            "right" => {
                if !extend {
                    if let Some((_, end)) = self.selection() {
                        self.move_cursor(end.saturating_sub(1), false, cx);
                        return;
                    }
                }
                self.move_delta(1, extend, cx);
            }
            "up" => self.move_delta(-bpr, extend, cx),
            "down" => self.move_delta(bpr, extend, cx),
            "pageup" => {
                let rows = self.visible_rows().max(1) as i64;
                self.move_delta(-(rows * bpr), extend, cx);
            }
            "pagedown" => {
                let rows = self.visible_rows().max(1) as i64;
                self.move_delta(rows * bpr, extend, cx);
            }
            "home" => {
                let row_start = (self.cursor / bpr as u64) * bpr as u64;
                self.move_cursor(row_start, extend, cx);
            }
            "end" => {
                let row_start = (self.cursor / bpr as u64) * bpr as u64;
                self.move_cursor(
                    (row_start + bpr as u64 - 1).min(self.max_cursor()),
                    extend,
                    cx,
                );
            }
            "tab" => {
                let next = match self.focus_col {
                    FocusCol::Hex => FocusCol::Ascii,
                    FocusCol::Ascii => FocusCol::Hex,
                };
                self.set_focus_col(next, cx);
            }
            "escape" => {
                self.anchor = None;
                self.nibble = None;
                self.publish(cx);
                cx.notify();
            }
            "backspace" => {
                if self.nibble.take().is_some() {
                    self.publish(cx);
                    cx.notify();
                } else {
                    self.move_delta(-1, false, cx);
                }
            }
            "delete" => {
                if let Err(err) = self.delete_at_cursor(cx) {
                    let _ = err;
                }
            }
            "insert" => {
                let _ = self.insert_zero(cx);
            }
            "space" if self.focus_col == FocusCol::Ascii => self.type_ascii(b' ', cx),
            _ => {
                let typed = ev
                    .keystroke
                    .key_char
                    .as_deref()
                    .filter(|s| s.chars().count() == 1)
                    .unwrap_or(key);
                let mut chars = typed.chars();
                if let (Some(ch), None) = (chars.next(), chars.next()) {
                    match self.focus_col {
                        FocusCol::Hex => {
                            if let Some(digit) = ch.to_digit(16) {
                                self.type_hex_digit(digit as u8, cx);
                            }
                        }
                        FocusCol::Ascii => {
                            if ch.is_ascii() && !ch.is_ascii_control() {
                                self.type_ascii(ch as u8, cx);
                            }
                        }
                    }
                }
            }
        }
    }
}
