use super::*;

impl Workspace {
    /// Switch the active Mach-O universal slice and refresh dependent views.
    pub fn select_macho_slice(&mut self, index: usize, cx: &mut Context<Self>) {
        let result = self.doc.update(cx, |doc, cx| {
            let result = doc.select_macho_slice(index);
            if result.is_ok() {
                cx.notify();
            }
            result
        });
        match result {
            Ok(()) => {
                let label = self
                    .doc
                    .read(cx)
                    .macho_slices()
                    .get(index)
                    .map(|slice| slice.label())
                    .unwrap_or_else(|| format!("slice {index}"));
                let arch = self
                    .doc
                    .read(cx)
                    .macho_slices()
                    .get(index)
                    .and_then(|slice| match slice.arch {
                        "x86_64" => Some(Arch::X86_64),
                        "x86" => Some(Arch::X86_32),
                        "arm64" | "arm64_32" => Some(Arch::Arm64),
                        "arm" => Some(Arch::Arm),
                        _ => None,
                    });
                if let Some(arch) = arch {
                    let tabs: Vec<_> = self
                        .disasm_tabs
                        .iter()
                        .filter_map(|weak| self.weak_in_dock(weak, cx))
                        .collect();
                    for tab in tabs {
                        tab.update(cx, |panel, cx| panel.set_arch(arch, cx));
                    }
                    self.app.update(cx, |app, cx| {
                        if app.disasm_arch != arch {
                            app.disasm_arch = arch;
                            cx.notify();
                        }
                    });
                }
                self.set_status(format!("Mach-O slice: {label}"), cx);
            }
            Err(err) => self.set_status(err, cx),
        }
    }

    pub fn goto_offset(&mut self, raw: &str, window: &mut Window, cx: &mut Context<Self>) {
        let Some(panel) = self.current_hex_panel(cx) else {
            self.set_status("Open a hex view first", cx);
            return;
        };
        let resolved = panel.read(cx).resolve_goto(cx, raw);
        match resolved {
            Ok(offset) => {
                let result = panel.update(cx, |panel, cx| panel.goto_offset(offset, cx));
                match result {
                    Ok(()) => {
                        let panel_id = PanelId::from(panel.entity_id());
                        self.active_dock_area().update(cx, |area, cx| {
                            area.select_panel(panel_id, window, cx);
                        });
                        let label = panel
                            .read(cx)
                            .cursor_address_text(cx)
                            .map(|text| format!(" ({text})"))
                            .unwrap_or_default();
                        window.focus(&panel.read(cx).focus_handle(cx), cx);
                        self.set_status(
                            format!("Jumped to {}{label}", hex_offset(offset)),
                            cx,
                        );
                    }
                    Err(err) => self.set_status(err, cx),
                }
            }
            Err(err) => self.set_status(err, cx),
        }
    }

    /// Navigate this workspace's views to a binary address (symbol/import/
    /// function): open or focus a disassembly view at the containing section,
    /// or fall back to the hex view for bytecode/file-offset addresses.
    pub fn navigate_to_address(
        &mut self,
        address: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(info) = self.doc.read(cx).binary_info.clone() else {
            self.set_status(
                format!("No binary metadata for address {}", hex_offset(address)),
                cx,
            );
            return;
        };
        let is_il_offset = info.clr.as_ref().is_some_and(|clr| {
            clr.methods.iter().any(|method| {
                address >= method.il_offset
                    && address < method.il_offset.saturating_add(method.il.len() as u64)
            })
        });
        if is_il_offset {
            self.goto_hex_offset(address, window, cx);
            self.set_status(format!("Bytecode offset {}", hex_offset(address)), cx);
            return;
        }

        let desc = info.describe_address(address);
        let file_offset = desc.offset.or_else(|| {
            info.sections.iter().find_map(|section| {
                (address >= section.offset
                    && address < section.offset.saturating_add(section.size))
                .then_some(address)
            })
        });
        let target_section = file_offset.and_then(|offset| {
            info.sections
                .iter()
                .filter(|section| {
                    offset >= section.offset
                        && offset < section.offset.saturating_add(section.size)
                })
                .min_by_key(|section| !section.executable)
                .map(|section| (section.clone(), offset))
        });
        if let Some((section, offset)) = target_section {
            let in_stored = address >= section.address
                && address < section.address.saturating_add(section.size);
            let listing_address = if in_stored {
                address
            } else if section.address != 0 {
                section.address + (offset - section.offset)
            } else {
                offset
            };
            let id = self.id;
            self.reveal_disasm(
                id,
                section.offset,
                section.name,
                listing_address,
                window,
                cx,
            );
            return;
        }
        if let Some(offset) = file_offset {
            self.goto_hex_offset(offset, window, cx);
            self.set_status(
                format!(
                    "Address {} -> file offset {}",
                    hex_offset(address),
                    hex_offset(offset)
                ),
                cx,
            );
            return;
        }
        self.set_status(
            format!("Address {} is outside mapped sections", hex_offset(address)),
            cx,
        );
    }

    pub(super) fn goto_hex_offset(
        &mut self,
        offset: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(panel) = self.current_hex_panel(cx) {
            let panel_id = PanelId::from(panel.entity_id());
            self.active_dock_area().update(cx, |area, cx| {
                area.select_panel(panel_id, window, cx);
            });
            let _ = panel.update(cx, |panel, cx| panel.goto_offset(offset, cx));
            window.focus(&panel.read(cx).focus_handle(cx), cx);
        }
    }

    /// Open a source file from a PDB/DWARF location in its own workspace and
    /// place the hex cursor at the requested 1-based line/column.
    pub fn open_source_location(
        &mut self,
        path: &str,
        line: u32,
        column: u32,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let mut resolved = PathBuf::from(path);
        if !resolved.exists() && !resolved.is_absolute() {
            if let Some(dir) = self
                .doc
                .read(cx)
                .path
                .clone()
                .and_then(|path| path.parent().map(|parent| parent.to_path_buf()))
            {
                let candidate = dir.join(path);
                if candidate.exists() {
                    resolved = candidate;
                }
            }
        }
        if !resolved.exists() {
            self.set_status(format!("Source file not found: {path}"), cx);
            return;
        }
        let bytes = match std::fs::read(&resolved) {
            Ok(bytes) => bytes,
            Err(err) => {
                self.set_status(format!("Could not read {}: {err}", resolved.display()), cx);
                return;
            }
        };
        let offset = crate::source_map::line_col_to_offset(&bytes, line, column);
        let existing = self
            .app
            .read(cx)
            .find_by_path(&resolved)
            .map(|entry| entry.id);
        let id = existing.or_else(|| {
            let Some(host) = self.host.upgrade() else {
                return None;
            };
            host.update(cx, |host, cx| {
                host.open_resolved_path(resolved.clone(), window, cx)
            })
        });
        if let Some(id) = id {
            if let Some(host) = self.host.upgrade() {
                host.update(cx, |host, cx| host.activate_workspace(id, window, cx));
                let target = host.read(cx).workspace_entity(id, cx);
                if let Some(target) = target {
                    target.update(cx, |ws, cx| {
                        ws.goto_hex_offset(offset, window, cx);
                    });
                }
            }
            self.set_status(
                format!(
                    "Source {}:{} (offset {})",
                    crate::binary::dwarf::short_path(path),
                    line,
                    hex_offset(offset)
                ),
                cx,
            );
        }
    }

    pub fn find_next(&mut self, raw: &str, window: &mut Window, cx: &mut Context<Self>) {
        let Some(panel) = self.current_hex_panel(cx) else {
            return;
        };
        let mode = match crate::search::parse_query(raw) {
            Ok(mode) => mode,
            Err(err) => {
                self.set_status(err, cx);
                return;
            }
        };
        let needles = match mode.needles() {
            Ok(needles) => needles,
            Err(err) => {
                self.set_status(err, cx);
                return;
            }
        };
        let found = panel.update(cx, |panel, cx| panel.find_needles(&needles, cx));
        if let Some((at, length)) = found {
            window.focus(&panel.read(cx).focus_handle(cx), cx);
            self.set_status(
                format!(
                    "Found {} match ({} byte{}) at {}",
                    mode.label(),
                    length,
                    if length == 1 { "" } else { "s" },
                    hex_offset(at)
                ),
                cx,
            );
        } else {
            self.set_status("Pattern not found", cx);
        }
    }

    pub fn insert_zero(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(panel) = self.current_hex_panel(cx) else {
            return;
        };
        let result = panel.update(cx, |panel, cx| panel.insert_zero(cx));
        match result {
            Ok(()) => {
                window.focus(&panel.read(cx).focus_handle(cx), cx);
                self.set_status("Inserted 0x00 at cursor", cx);
            }
            Err(err) => self.set_status(err, cx),
        }
    }

    pub fn delete_byte(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(panel) = self.current_hex_panel(cx) else {
            return;
        };
        let result = panel.update(cx, |panel, cx| panel.delete_at_cursor(cx));
        match result {
            Ok(true) => {
                window.focus(&panel.read(cx).focus_handle(cx), cx);
                self.set_status("Deleted byte", cx);
            }
            Ok(false) => self.set_status("Nothing to delete", cx),
            Err(err) => self.set_status(err, cx),
        }
    }

    pub fn undo_active(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(panel) = self.current_hex_panel(cx) else {
            return;
        };
        let changed = panel.update(cx, |panel, cx| panel.undo(cx));
        window.focus(&panel.read(cx).focus_handle(cx), cx);
        if changed {
            self.set_status("Undo", cx);
        }
    }

    pub fn redo_active(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(panel) = self.current_hex_panel(cx) else {
            return;
        };
        let changed = panel.update(cx, |panel, cx| panel.redo(cx));
        window.focus(&panel.read(cx).focus_handle(cx), cx);
        if changed {
            self.set_status("Redo", cx);
        }
    }

    /// Jump to an instruction reference from another view: open or focus a
    /// disassembly view, switch to the section and select the instruction.
    pub fn reveal_disasm(
        &mut self,
        _doc_id: u64,
        section_offset: u64,
        section_name: String,
        address: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let doc_name = self.doc.read(cx).name.clone();
        let tab = self.open_disasm_for(true, window, cx);
        tab.update(cx, |tab, cx| {
            tab.goto_location(section_offset, &section_name, address, window, cx);
        });
        window.focus(&tab.read(cx).focus_handle(cx), cx);
        self.set_status(
            format!("Disassembly: {doc_name} at {address:#X}"),
            cx,
        );
    }

    /// Select a byte range in this workspace's hex view (jump from auxiliary
    /// views).
    pub fn reveal_range(
        &mut self,
        _doc_id: u64,
        start: u64,
        length: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(panel) = self.current_hex_panel(cx) {
            let panel_id = PanelId::from(panel.entity_id());
            self.active_dock_area().update(cx, |area, cx| {
                area.select_panel(panel_id, window, cx);
            });
            panel.update(cx, |panel, cx| panel.select_range(start, length, cx));
            window.focus(&panel.read(cx).focus_handle(cx), cx);
        }
        self.set_status(
            format!("Revealed {} ({} bytes)", hex_offset(start), length),
            cx,
        );
    }
}

