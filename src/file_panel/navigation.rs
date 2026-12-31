use super::*;

impl FilePanel {
    pub(super) fn bytes_per_row(&self) -> u64 {
        self.layout.bytes_per_row()
    }

    pub(super) fn visible_rows(&self) -> u64 {
        let body = (self.view_height - HEADER_HEIGHT).max(ROW_HEIGHT);
        ((body / ROW_HEIGHT).floor() as u64).max(1)
    }

    pub(super) fn total_rows(&self) -> u64 {
        self.len.div_ceil(self.bytes_per_row()).max(1)
    }

    pub(super) fn max_scroll_row(&self) -> u64 {
        self.total_rows().saturating_sub(self.visible_rows())
    }

    pub(super) fn max_cursor(&self) -> u64 {
        self.len.saturating_sub(1)
    }

    pub(super) fn clamp_state(&mut self) {
        let max_cursor = self.max_cursor();
        self.cursor = self.cursor.min(max_cursor);
        if let Some(anchor) = self.anchor {
            self.anchor = if self.len == 0 {
                None
            } else {
                Some(anchor.min(max_cursor))
            };
        }
        self.scroll_row = self.scroll_row.min(self.max_scroll_row());
        self.ensure_cursor_visible();
    }

    pub(super) fn ensure_cursor_visible(&mut self) {
        let visible = self.visible_rows();
        let bpr = self.bytes_per_row();
        let cursor_row = self.cursor / bpr;
        if cursor_row < self.scroll_row {
            self.scroll_row = cursor_row;
        } else if cursor_row >= self.scroll_row.saturating_add(visible) {
            self.scroll_row = cursor_row + 1 - visible;
        }
        self.scroll_row = self.scroll_row.min(self.max_scroll_row());
    }

    pub(super) fn scroll_by(&mut self, rows: i64) {
        let current = self.scroll_row as i64;
        let next = (current + rows).clamp(0, self.max_scroll_row() as i64);
        self.scroll_row = next as u64;
    }

    pub(super) fn move_cursor(&mut self, target: u64, extend: bool, cx: &mut Context<Self>) {
        let target = target.min(self.max_cursor());
        if extend {
            if self.anchor.is_none() && !self.len == 0 {
                self.anchor = Some(self.cursor);
            }
        } else {
            self.anchor = None;
        }
        self.cursor = target;
        self.nibble = None;
        self.ensure_cursor_visible();
        self.publish(cx);
        cx.notify();
    }

    pub(super) fn move_delta(&mut self, delta: i64, extend: bool, cx: &mut Context<Self>) {
        let target = (self.cursor as i64 + delta).clamp(0, self.max_cursor() as i64) as u64;
        self.move_cursor(target, extend, cx);
    }

    pub(super) fn set_focus_col(&mut self, col: FocusCol, cx: &mut Context<Self>) {
        if self.focus_col != col {
            self.focus_col = col;
            self.nibble = None;
            self.publish(cx);
            cx.notify();
        }
    }

    pub(super) fn click_byte(
        &mut self,
        offset: u64,
        col: FocusCol,
        extend: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        window.focus(&self.focus_handle, cx);
        let offset = offset.min(self.max_cursor());
        if extend {
            if self.anchor.is_none() && !self.len == 0 {
                self.anchor = Some(self.cursor);
            }
        } else {
            self.anchor = None;
        }
        self.cursor = offset;
        self.focus_col = col;
        self.nibble = None;
        self.ensure_cursor_visible();
        self.publish(cx);
        cx.notify();
    }

    /// Jump to an absolute offset. Empty buffers reject every offset.
    /// Build the narrow bitmap outline of the document if it is missing.
    /// Each pixel averages a slice of the file in row-major order, matching
    /// the Byte Map's value mode but only `OVERVIEW_PIXELS_W` columns wide.
    pub(super) fn ensure_overview(&mut self, cx: &mut Context<Self>) {
        if self.overview.is_some() || self.len == 0 {
            return;
        }
        let image = {
            let doc = self.doc.read(cx);
            build_overview_image(&doc.buffer)
        };
        self.overview = image.map(Arc::new);
    }

    /// Jump the viewport (and cursor) to the file position under a click on
    /// the overview strip. `ratio` is the vertical position within the strip.
    pub(super) fn jump_overview(&mut self, ratio: f32, window: &mut Window, cx: &mut Context<Self>) {
        if self.len == 0 {
            return;
        }
        let total_rows = self.total_rows();
        let visible = self.visible_rows();
        let target_row = ((ratio.clamp(0.0, 1.0) * total_rows as f32).floor() as u64)
            .min(total_rows.saturating_sub(1));
        self.scroll_row = target_row
            .saturating_sub(visible / 2)
            .min(self.max_scroll_row());
        let bpr = self.bytes_per_row();
        self.cursor = target_row.saturating_mul(bpr).min(self.max_cursor());
        self.anchor = None;
        self.nibble = None;
        self.focus_col = FocusCol::Hex;
        window.focus(&self.focus_handle, cx);
        self.publish(cx);
        cx.notify();
    }

    pub(super) fn overview_ratio(&self, position: Point<Pixels>) -> Option<f32> {
        let bounds = self.overview_bounds?;
        let height = f32::from(bounds.size.height);
        if height <= 0.0 {
            return None;
        }
        Some(((f32::from(position.y) - f32::from(bounds.origin.y)) / height).clamp(0.0, 1.0))
    }

    pub(super) fn click_overview(&mut self, ev: &MouseDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        self.overview_dragging = true;
        let Some(ratio) = self.overview_ratio(ev.position) else {
            return;
        };
        self.jump_overview(ratio, window, cx);
    }

    pub(super) fn drag_overview(&mut self, ev: &MouseMoveEvent, window: &mut Window, cx: &mut Context<Self>) {
        if !self.overview_dragging {
            return;
        }
        if !ev.dragging() {
            self.overview_dragging = false;
            return;
        }
        let Some(ratio) = self.overview_ratio(ev.position) else {
            return;
        };
        self.jump_overview(ratio, window, cx);
        cx.stop_propagation();
    }

    pub(super) fn stop_overview_drag(&mut self) {
        self.overview_dragging = false;
    }

    /// Human-readable address for the cursor (VA/RVA/section) when the
    /// document is a recognised binary format.
    pub fn cursor_address_text(&self, cx: &App) -> Option<String> {
        let info = self.doc.read(cx).binary_info.clone()?;
        let described = info.describe_offset_with_base(self.cursor, None)?;
        let mut parts = Vec::new();
        if let Some(va) = described.va {
            parts.push(format!("VA {va:#x}"));
        }
        if let Some(rva) = described.rva {
            parts.push(format!("RVA {rva:#x}"));
        }
        if let Some(section) = described.section {
            parts.push(section);
        }
        (!parts.is_empty()).then(|| parts.join(" · "))
    }

    /// Resolve a go-to input: a plain file offset, `va:`, `rva:`, `file:`,
    /// a symbol/import name, or a `func:`/`fn:`/`method:` function name.
    pub fn resolve_goto(&self, cx: &App, raw: &str) -> Result<u64, String> {
        let info = self.doc.read(cx).binary_info.clone();
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("Enter an offset, address (va:/rva:) or symbol/function name".into());
        }
        let (spec, rest) = match trimmed.split_once(':') {
            Some((prefix, value))
                if matches!(
                    prefix.to_ascii_lowercase().as_str(),
                    "va"
                        | "v"
                        | "rva"
                        | "r"
                        | "file"
                        | "f"
                        | "off"
                        | "offset"
                        | "func"
                        | "fn"
                        | "method"
                        | "sym"
                        | "symbol"
                ) =>
            {
                (Some(prefix.to_ascii_lowercase()), value.trim())
            }
            _ => (None, trimmed),
        };
        match spec.as_deref() {
            Some("file" | "f" | "off" | "offset") => crate::util::parse_offset(rest),
            Some("va" | "v") => {
                let info = info
                    .as_ref()
                    .ok_or_else(|| "No recognised binary format for VA lookup".to_string())?;
                let value = crate::util::parse_offset(rest)?;
                info.describe_address(value)
                    .offset
                    .ok_or_else(|| format!("VA {value:#x} is not inside a mapped section"))
            }
            Some("rva" | "r") => {
                let info = info
                    .as_ref()
                    .ok_or_else(|| "No recognised binary format for RVA lookup".to_string())?;
                let value = crate::util::parse_offset(rest)?;
                info.address_to_offset(value)
                    .ok_or_else(|| format!("RVA {value:#x} is not inside a mapped section"))
            }
            Some("func" | "fn" | "method") => {
                let info = info
                    .as_ref()
                    .ok_or_else(|| "No recognised binary format for function lookup".to_string())?;
                resolve_code_name(info, rest, true)?
                    .ok_or_else(|| format!("No function matches '{rest}'"))
            }
            Some("sym" | "symbol") => {
                let info = info
                    .as_ref()
                    .ok_or_else(|| "No recognised binary format for symbol lookup".to_string())?;
                resolve_code_name(info, rest, false)?
                    .ok_or_else(|| format!("No symbol matches '{rest}'"))
            }
            _ => match crate::util::parse_offset(trimmed) {
                Ok(offset) => Ok(offset),
                Err(parse_err) => {
                    let Some(info) = info.as_ref() else {
                        return Err(parse_err);
                    };
                    resolve_code_name(info, trimmed, false)?.ok_or_else(|| {
                        format!("{parse_err} (and no symbol or function matches '{trimmed}')")
                    })
                }
            },
        }
    }

    pub fn goto_offset(&mut self, offset: u64, cx: &mut Context<Self>) -> Result<(), String> {
        if self.len == 0 {
            return Err("The file is empty; there is no offset to jump to".to_string());
        }
        if offset >= self.len {
            return Err(format!(
                "Offset {} is past the end of the file (last offset {})",
                crate::util::hex_offset(offset),
                crate::util::hex_offset(self.len - 1)
            ));
        }
        self.anchor = None;
        self.cursor = offset;
        self.nibble = None;
        self.ensure_cursor_visible();
        self.publish(cx);
        cx.notify();
        Ok(())
    }

    /// Select a byte range (start + length), used when jumping from the
    /// Strings explorer. The range is normalized and clamped to the buffer.
    pub fn select_range(&mut self, start: u64, length: u64, cx: &mut Context<Self>) {
        let len = self.len;
        if len == 0 {
            return;
        }
        let start = start.min(len - 1);
        let end = start
            .saturating_add(length.max(1).saturating_sub(1))
            .min(len - 1);
        self.cursor = start;
        self.anchor = (end > start).then_some(end);
        self.nibble = None;
        self.ensure_cursor_visible();
        self.publish(cx);
        cx.notify();
    }

    /// Search for the next occurrence of any needle from the cursor, wrapping
    /// around the document. Selects the match and returns `(offset, length)`.
    pub fn find_needles(&mut self, needles: &[Vec<u8>], cx: &mut Context<Self>) -> Option<(u64, usize)> {
        let from = self
            .selection()
            .map(|(_, end)| end)
            .unwrap_or_else(|| self.cursor.saturating_add(1))
            .min(self.len);
        let found = {
            let doc = self.doc.read(cx);
            crate::search::find_next(&doc.buffer, needles, from)
        };
        let (start, length) = found?;
        let len = self.len;
        let end = start.saturating_add(length as u64).min(len);
        self.cursor = start;
        self.anchor = (end > start + 1).then_some(end - 1);
        self.nibble = None;
        self.ensure_cursor_visible();
        self.publish(cx);
        cx.notify();
        Some((start, length))
    }

    /// Find the next occurrence of `needle`, wrapping around the file. A hit
    /// selects every matched byte with the cursor on the first one.
    #[allow(dead_code)]
    pub fn find_pattern(&mut self, needle: &[u8], cx: &mut Context<Self>) -> bool {
        let len = self.len;
        if needle.is_empty() || needle.len() as u64 > len {
            return false;
        }
        let from = self
            .selection()
            .map(|(_, end)| end)
            .unwrap_or_else(|| self.cursor.saturating_add(1))
            .min(len);
        let hit = {
            let doc = self.doc.read(cx);
            doc.buffer.find(needle, from).or_else(|| {
                if from == 0 {
                    None
                } else {
                    doc.buffer.find(needle, 0).filter(|&at| at < from)
                }
            })
        };
        let Some(start) = hit else {
            return false;
        };
        let end = start + needle.len() as u64;
        self.anchor = Some(end - 1);
        self.cursor = start;
        self.nibble = None;
        self.scroll_row = start / self.bytes_per_row();
        self.ensure_cursor_visible();
        self.publish(cx);
        cx.notify();
        true
    }
}

/// Build a small RGBA bitmap summarising the whole document. Pixels are laid
/// out row-major, each averaging the bytes mapped to that cell.
fn build_overview_image(buffer: &crate::buffer::DocumentBuffer) -> Option<RenderImage> {
    let len = buffer.len();
    if len == 0 {
        return None;
    }
    let cells = OVERVIEW_PIXELS_W * OVERVIEW_PIXELS_H;
    let mut rgba = Vec::with_capacity(cells * 4);
    for cell in 0..cells {
        let start = ((len as u128 * cell as u128) / cells as u128) as u64;
        let end = ((len as u128 * (cell + 1) as u128) / cells as u128) as u64;
        let mut sum = 0u64;
        let mut count = 0u64;
        if end > start {
            let span = end - start;
            if span <= 64 {
                let bytes = buffer.slice(start, span as usize);
                for byte in bytes {
                    sum += byte as u64;
                    count += 1;
                }
            } else {
                for i in 0..64u64 {
                    let offset = start + span * i / 64;
                    if let Some(byte) = buffer.read_byte(offset) {
                        sum += byte as u64;
                        count += 1;
                    }
                }
            }
        }
        if count == 0 {
            // Empty rounding cells blend into the editor background.
            rgba.extend_from_slice(&[0x0D, 0x11, 0x19, 255]);
        } else {
            let value = (sum / count) as u8;
            rgba.extend_from_slice(&[value, value, value, 255]);
        }
    }
    // GPUI image frames expect BGRA bytes.
    for pixel in rgba.chunks_exact_mut(4) {
        pixel.swap(0, 2);
    }
    let image = image::RgbaImage::from_raw(
        OVERVIEW_PIXELS_W as u32,
        OVERVIEW_PIXELS_H as u32,
        rgba,
    )?;
    Some(RenderImage::new(vec![image::Frame::new(image)]))
}

fn stored_to_file_offset(info: &crate::binary::BinaryInfo, address: u64) -> Option<u64> {
    if let Some(offset) = info.describe_address(address).offset {
        return Some(offset);
    }
    info.sections.iter().find_map(|section| {
        (section.address == 0
            && address >= section.offset
            && address < section.offset.saturating_add(section.size))
        .then(|| address)
    })
}

/// Resolve a symbol, import or function name to a file offset. Exact matches
/// win over substring matches; ambiguous matches report an error.
pub(super) fn resolve_code_name(
    info: &crate::binary::BinaryInfo,
    needle: &str,
    functions_only: bool,
) -> Result<Option<u64>, String> {
    let needle = needle.trim();
    if needle.is_empty() {
        return Err("Enter a symbol or function name".into());
    }
    let lower = needle.to_ascii_lowercase();
    let mut names: Vec<(String, u64)> = Vec::new();
    for symbol in &info.symbols {
        if functions_only && symbol.kind != crate::binary::SymbolKind::Function {
            continue;
        }
        if let Some(offset) = stored_to_file_offset(info, symbol.address) {
            names.push((symbol.display_name().into_owned(), offset));
            names.push((symbol.name.clone(), offset));
        }
    }
    if !functions_only {
        for import in &info.imports {
            if let Some(address) = import.stub.or(import.slot)
                && let Some(offset) = stored_to_file_offset(info, address)
            {
                names.push((import.display_name().into_owned(), offset));
                names.push((import.name.clone(), offset));
            }
        }
    }
    if let Some(dwarf) = info.dwarf.as_ref() {
        for function in &dwarf.functions {
            if let Some(offset) = stored_to_file_offset(info, function.low_pc) {
                names.push((function.name.clone(), offset));
                if let Some(linkage) = &function.linkage_name {
                    names.push((linkage.clone(), offset));
                }
            }
        }
    }
    if let Some(wasm) = info.wasm.as_ref() {
        for function in &wasm.functions {
            if let Some(offset) = function.code_offset {
                if let Some(name) = &function.name {
                    names.push((name.clone(), offset));
                }
                names.push((format!("func_{}", function.index), offset));
            }
        }
    }
    if let Some(clr) = info.clr.as_ref() {
        for method in &clr.methods {
            names.push((method.name.clone(), method.il_offset));
        }
    }
    if let Some(java) = info.java.as_ref() {
        for method in &java.methods {
            names.push((method.name.clone(), method.code_offset));
        }
    }
    if let Some(dex) = info.dex.as_ref() {
        for method in &dex.methods {
            if method.has_code() {
                names.push((method.name.clone(), method.code_offset));
                if !method.short_name.is_empty() {
                    names.push((method.short_name.clone(), method.code_offset));
                }
            }
        }
    }
    if let Some(apk) = info.apk.as_ref() {
        for member in &apk.dexes {
            if !member.stored {
                continue;
            }
            for method in &member.dex.methods {
                if !method.has_code() {
                    continue;
                }
                names.push((method.name.clone(), method.code_offset));
                if !method.short_name.is_empty() {
                    names.push((method.short_name.clone(), method.code_offset));
                }
            }
        }
    }

    let collect = |exact: bool| -> Vec<u64> {
        let mut offsets: Vec<u64> = names
            .iter()
            .filter(|(name, _)| {
                let name = name.to_ascii_lowercase();
                if exact {
                    name == lower
                } else {
                    name.contains(&lower)
                }
            })
            .map(|(_, offset)| *offset)
            .collect();
        offsets.sort_unstable();
        offsets.dedup();
        offsets
    };
    let exact = collect(true);
    if exact.len() == 1 {
        return Ok(exact.first().copied());
    }
    if exact.len() > 1 {
        return Err(format!(
            "{} entries match '{needle}'; refine the name",
            exact.len()
        ));
    }
    let partial = collect(false);
    match partial.len() {
        0 => Ok(None),
        1 => Ok(partial.first().copied()),
        count => Err(format!(
            "{count} entries match '{needle}'; refine the name"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::resolve_code_name;
    use crate::binary::dex::{DexInfo, DexMethod};
    use crate::binary::{BinaryFormat, BinaryInfo};

    fn dex_info() -> BinaryInfo {
        BinaryInfo {
            format: BinaryFormat::Dex,
            sections: Vec::new(),
            image_base: 0,
            entry: None,
            little_endian: true,
            symbols: Vec::new(),
            imports: Vec::new(),
            clr: None,
            java: None,
            dex: Some(DexInfo {
                version: "035".into(),
                methods: vec![
                    DexMethod {
                        name: "Lcom/example/Hello;->add(II)I".into(),
                        class_name: "Lcom/example/Hello;".into(),
                        short_name: "add".into(),
                        descriptor: "(II)I".into(),
                        access_flags: 0,
                        code_offset: 0x180,
                        code: vec![0x0f, 0x00],
                        registers_size: 3,
                        ins_size: 2,
                        outs_size: 0,
                        parameters: vec!["I".into(), "I".into()],
                        return_type: "I".into(),
                    },
                    DexMethod {
                        name: "Lcom/example/Hello;->nativeCall()V".into(),
                        class_name: "Lcom/example/Hello;".into(),
                        short_name: "nativeCall".into(),
                        descriptor: "()V".into(),
                        access_flags: 0x0101,
                        code_offset: 0,
                        code: Vec::new(),
                        registers_size: 0,
                        ins_size: 0,
                        outs_size: 0,
                        parameters: Vec::new(),
                        return_type: "V".into(),
                    },
                ],
                ..DexInfo::default()
            }),
            apk: None,
            pdb: None,
            wasm: None,
            dwarf: None,
            go_pclntab: None,
        }
    }

    #[test]
    fn resolves_dex_methods_by_full_reference_and_short_name() {
        let info = dex_info();
        assert_eq!(
            resolve_code_name(&info, "Lcom/example/Hello;->add(II)I", true).unwrap(),
            Some(0x180)
        );
        assert_eq!(resolve_code_name(&info, "add", true).unwrap(), Some(0x180));
        assert_eq!(resolve_code_name(&info, "nativeCall", true).unwrap(), None);
    }
}
