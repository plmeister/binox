//! Row selection, annotation editing and cross-section reference actions.

use super::*;

impl DisasmPanel {
    pub(super) fn select_row(&mut self, row: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(entry) = self.rows.get(row) else {
            return;
        };
        let address = entry.instruction.address_u64();
        let location = Location::va(address);
        let label = self.annotations.label(location).unwrap_or("").to_string();
        let note = self.annotations.note(location).unwrap_or("").to_string();
        let tags = self.annotations.tags(location).join(", ");
        self.selected_row = row;
        if let Some(function_id) = self
            .graph_model
            .as_ref()
            .as_ref()
            .and_then(|model| model.function_at(address))
            && self.graph_focus != Some(function_id)
        {
            self.graph_focus = Some(function_id);
            self.graph_expanded.clear();
            self.graph_expanded.insert(function_id);
            if self.show_graph {
                self.rebuild_graph();
            }
        }
        self.external_refs.clear();
        self.external_refs_target = None;
        self.scroll.scroll_to_item(row, ScrollStrategy::Center);
        self.label_input
            .update(cx, |input, cx| input.set_value(label, window, cx));
        self.note_input
            .update(cx, |input, cx| input.set_value(note, window, cx));
        self.tags_input
            .update(cx, |input, cx| input.set_value(tags, window, cx));
        self.publish_selected_instruction(cx);
        cx.notify();
    }

    /// Jump to the selected instruction's branch/call target, switching
    /// sections when the target lies outside the current one.
    pub(super) fn goto_selected_target(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(target) = self.rows.get(self.selected_row).and_then(|row| row.target) else {
            self.status = "Selected instruction has no in-binary target".into();
            cx.notify();
            return;
        };
        self.goto_address(target, window, cx);
    }

    /// Jump to an arbitrary address in this document's listing, switching
    /// sections if needed. Shared by the Jump target button, clickable branch
    /// labels and the navigator panel.
    pub(super) fn goto_address(
        &mut self,
        target: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(row) = self
            .rows
            .iter()
            .position(|row| row.instruction.address_u64() == target)
        {
            self.select_row(row, window, cx);
            self.status = format!("Jumped to target {}", hex_offset(target)).into();
            cx.notify();
            return;
        }
        let target_section = self.sections.iter().enumerate().find_map(|(index, section)| {
            let base = if section.address != 0 {
                section.address
            } else {
                section.offset
            };
            (target >= base && target < base.saturating_add(section.size))
                .then(|| (index, section.name.clone()))
        });
        if let Some((index, section_name)) = target_section {
            if index != self.selected_section {
                self.selected_section = index;
                self.load_section(cx);
            }
            if let Some(row) = self
                .rows
                .iter()
                .position(|row| row.instruction.address_u64() == target)
            {
                self.select_row(row, window, cx);
                self.status = format!("Jumped to target {}", hex_offset(target)).into();
            } else {
                self.status = format!(
                    "Target {} is in {} but not on a decoded instruction",
                    hex_offset(target),
                    section_name
                )
                .into();
            }
            cx.notify();
            return;
        }
        self.status = format!("Target {} is outside mapped code sections", hex_offset(target)).into();
        cx.notify();
    }

    /// Open the source file/line for a DWARF or PDB source location.
    pub(super) fn goto_source(
        &mut self,
        location: SourceLocation,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(root) = self.root.upgrade() {
            root.update(cx, |root, cx| {
                root.open_source_location(
                    &location.file,
                    location.line,
                    location.column,
                    window,
                    cx,
                );
            });
        } else {
            self.status = "Workspace is no longer available".into();
            cx.notify();
        }
    }

    pub(super) fn apply_annotation(&mut self, cx: &mut Context<Self>) {
        let Some(entry) = self.rows.get(self.selected_row) else {
            self.status = "Select an instruction row first".into();
            cx.notify();
            return;
        };
        let address = entry.instruction.address_u64();
        let location = Location::va(address);
        let label = self.label_input.read(cx).value().to_string();
        let note = self.note_input.read(cx).value().to_string();
        let tags: Vec<String> = self
            .tags_input
            .read(cx)
            .value()
            .split(',')
            .map(|tag| tag.trim().to_string())
            .filter(|tag| !tag.is_empty())
            .collect();
        let mut changed = self.annotations.set_label(location, &label);
        changed |= self.annotations.set_note(location, &note);
        changed |= self.annotations.set_tags(location, &tags);
        if !changed {
            self.status = format!("No annotation changes at {}", hex_offset(address)).into();
            cx.notify();
            return;
        }
        self.annotations
            .set_interpretations(self.interpretations.snapshot());
        self.status = match &self.doc_path {
            Some(path) => match self.annotations.save(path) {
                Ok(()) => format!(
                    "Annotated {} · saved {}",
                    hex_offset(address),
                    Annotations::sidecar_path(path).display()
                )
                .into(),
                Err(err) => {
                    format!("Annotated {} · sidecar save failed: {err}", hex_offset(address)).into()
                }
            },
            None => format!(
                "Annotated {} (untitled document — annotations are not persisted)",
                hex_offset(address)
            )
            .into(),
        };
        self.rebuild();
        cx.notify();
    }

    /// Copy the selected instruction's address to the clipboard.
    pub(super) fn copy_selected_address(&mut self, cx: &mut Context<Self>) {
        let Some(row) = self.rows.get(self.selected_row) else {
            self.status = "Select an instruction row first".into();
            cx.notify();
            return;
        };
        let address = row.instruction.address_u64();
        cx.write_to_clipboard(ClipboardItem::new_string(format!("{address:#x}")));
        self.status = format!("Copied address {}", hex_offset(address)).into();
        cx.notify();
    }

    /// Copy the selected instruction's raw bytes as space-separated hex.
    pub(super) fn copy_selected_bytes(&mut self, cx: &mut Context<Self>) {
        let Some(row) = self.rows.get(self.selected_row) else {
            self.status = "Select an instruction row first".into();
            cx.notify();
            return;
        };
        let bytes = row
            .instruction
            .raw_bytes(self.bytes.as_slice())
            .unwrap_or(&[])
            .to_vec();
        if bytes.is_empty() {
            self.status = "Selected instruction has no bytes in this section".into();
            cx.notify();
            return;
        }
        let text = bytes
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<Vec<_>>()
            .join(" ");
        let address = row.instruction.address_u64();
        cx.write_to_clipboard(ClipboardItem::new_string(text.clone()));
        self.status = format!(
            "Copied {} byte(s) at {}: {text}",
            bytes.len(),
            hex_offset(address)
        )
        .into();
        cx.notify();
    }

    /// Overwrite the selected instruction with NOPs and reload the section.
    pub(super) fn nop_selected(&mut self, cx: &mut Context<Self>) {
        let Some(row) = self.rows.get(self.selected_row) else {
            self.status = "Select an instruction row first".into();
            cx.notify();
            return;
        };
        let Some(section) = self.sections.get(self.selected_section).cloned() else {
            return;
        };
        let instruction = &row.instruction;
        let address = instruction.address_u64();
        let size = instruction.size as u64;
        let base = if section.address != 0 {
            section.address
        } else {
            section.offset
        };
        if address < base || size == 0 {
            self.status = "Selected instruction is not patchable".into();
            cx.notify();
            return;
        }
        let file_offset = section.offset + (address - base);
        let bytes = match patch::nop_fill(self.arch, size) {
            Ok(bytes) => bytes,
            Err(err) => {
                self.status = err.into();
                cx.notify();
                return;
            }
        };
        let result = self.doc.update(cx, |doc, cx| {
            let result = doc
                .edit(|buffer| buffer.overwrite(file_offset, &bytes))
                .map_err(|err| err.to_string());
            if result.is_ok() {
                cx.notify();
            }
            result
        });
        match result {
            Ok(_written) => {
                let selected_row = self.selected_row;
                self.load_section(cx);
                if selected_row < self.rows.len() {
                    self.selected_row = selected_row;
                }
                self.status = format!(
                    "Patched {_written} byte(s) at {} with {} NOPs (unsaved)",
                    hex_offset(file_offset),
                    self.arch.label()
                )
                .into();
            }
            Err(err) => {
                self.status = format!("Patch failed: {err}").into();
            }
        }
        cx.notify();
    }

    /// Scan every other executable section for branches that target the
    /// selected address. This is explicit because it decodes whole sections.
    pub(super) fn find_references(&mut self, cx: &mut Context<Self>) {
        let Some(row) = self.rows.get(self.selected_row) else {
            self.status = "Select an instruction row first".into();
            cx.notify();
            return;
        };
        let target = row.instruction.address_u64();
        let mut found = Vec::new();
        let mut scanned = 0usize;
        for (index, section) in self.sections.iter().enumerate() {
            if index == self.selected_section || !section.executable {
                continue;
            }
            let take = section.size.min(MAX_SECTION_BYTES) as usize;
            let bytes = self.doc.read(cx).buffer.slice(section.offset, take);
            let base = if section.address != 0 {
                section.address
            } else {
                section.offset
            };
            let Ok(instructions) = crate::disasm::disassemble_with_options(
                self.arch,
                &bytes,
                base,
                MAX_INSTRUCTIONS,
                self.options,
            ) else {
                continue;
            };
            scanned += 1;
            for instruction in instructions {
                if listing::is_branch_instruction(&instruction)
                    && listing::branch_target(&instruction) == Some(target)
                {
                    found.push(ExternalRef {
                        section: index,
                        address: instruction.address_u64(),
                        text: instruction.text(),
                    });
                }
            }
        }
        let count = found.len();
        self.external_refs = found;
        self.external_refs_target = Some(target);
        self.status = format!(
            "{count} cross-section reference(s) to {} · scanned {scanned} section(s)",
            hex_offset(target)
        )
        .into();
        cx.notify();
    }

    /// Jump to a cross-section reference: switch section, then select the row.
    pub(super) fn goto_external(&mut self, index: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(reference) = self.external_refs.get(index).cloned() else {
            return;
        };
        if reference.section != self.selected_section {
            self.selected_section = reference.section;
            self.load_section(cx);
        }
        if let Some(row) = self
            .rows
            .iter()
            .position(|row| row.instruction.address_u64() == reference.address)
        {
            self.select_row(row, window, cx);
        }
        cx.notify();
    }

    pub(super) fn local_refs(&self, address: u64) -> Vec<usize> {
        self.refs.get(&address).cloned().unwrap_or_default()
    }

    /// Switch to the section containing a reference and select its row.
    /// Called when another tab (e.g. Strings explorer) jumps to code.
    pub fn goto_location(
        &mut self,
        section_offset: u64,
        section_name: &str,
        address: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(index) = self
            .sections
            .iter()
            .position(|section| section.offset == section_offset && section.name == section_name)
            .or_else(|| {
                self.sections
                    .iter()
                    .position(|section| section.offset == section_offset)
            })
        {
            if index != self.selected_section {
                self.selected_section = index;
                self.load_section(cx);
            }
        }
        if self.show_graph {
            if let Some(function_id) = self
                .graph_model
                .as_ref()
                .as_ref()
                .and_then(|model| model.function_at(address))
            {
                let name = self
                    .graph_model
                    .as_ref()
                    .as_ref()
                    .and_then(|model| model.function(function_id))
                    .map(|function| function.name.clone())
                    .unwrap_or_default();
                self.focus_graph_function(function_id, cx);
                self.status = format!("Graph focus: {name}").into();
            } else {
                self.status = format!(
                    "No function contains {} — graph stays on the current focus",
                    hex_offset(address)
                )
                .into();
            }
            cx.notify();
            return;
        }
        if let Some(row) = self
            .rows
            .iter()
            .position(|row| row.instruction.address_u64() == address)
        {
            self.select_row(row, window, cx);
            self.status = format!("Cross-reference at {}", hex_offset(address)).into();
        } else {
            self.status = format!("{} is not in this listing", hex_offset(address)).into();
        }
        cx.notify();
    }
}
