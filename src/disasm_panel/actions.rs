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
        self.external_refs.clear();
        self.external_refs_target = None;
        self.scroll.scroll_to_item(row, ScrollStrategy::Center);
        self.label_input
            .update(cx, |input, cx| input.set_value(label, window, cx));
        self.note_input
            .update(cx, |input, cx| input.set_value(note, window, cx));
        self.tags_input
            .update(cx, |input, cx| input.set_value(tags, window, cx));
        cx.notify();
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
            let Some(bytes) = self
                .file_panel
                .upgrade()
                .map(|panel| panel.read(cx).buffer().slice(section.offset, take))
            else {
                break;
            };
            let base = if section.address != 0 {
                section.address
            } else {
                section.offset
            };
            let Ok(instructions) = disassemble(self.arch, &bytes, base, MAX_INSTRUCTIONS) else {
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
