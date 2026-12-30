use super::*;

impl StructuresPanel {
    pub(super) fn reload_from_sidecar(&mut self, cx: &mut Context<Self>) {
        let path = self.doc.read(cx).path.clone();
        match path {
            Some(path) => {
                let (annotations, status) = Annotations::load_checked(&path);
                if !status.applied() {
                    self.definitions.clear();
                    self.error = status.warning();
                    self.clamp_selection();
                    self.status = "Project not applied".into();
                    self.scroll.scroll_to_item(0, ScrollStrategy::Top);
                    cx.notify();
                    return;
                }
                match annotations.structure_defs() {
                    Ok(defs) => {
                        self.definitions = defs;
                        self.error = None;
                        self.clamp_selection();
                        self.set_status_from_definitions();
                    }
                    Err(err) => {
                        self.definitions.clear();
                        self.error = Some(err);
                        self.clamp_selection();
                        self.status = "Structure sidecar error".into();
                    }
                }
            }
            None => {
                // Untitled documents keep definitions in memory only.
                self.clamp_selection();
                self.error = None;
            }
        }
        self.scroll.scroll_to_item(0, ScrollStrategy::Top);
        cx.notify();
    }

    pub(super) fn clamp_selection(&mut self) {
        if self.definitions.is_empty() {
            self.selected = 0;
        } else if self.selected >= self.definitions.len() {
            self.selected = self.definitions.len() - 1;
        }
    }

    pub(super) fn set_status_from_definitions(&mut self) {
        self.status = if self.definitions.is_empty() {
            "No structures loaded".into()
        } else {
            format!(
                "{} structure definition(s) · {} selected",
                self.definitions.len(),
                self.definitions[self.selected].name
            )
            .into()
        };
    }

    pub(super) fn load_structures_path(&mut self, raw: &str, cx: &mut Context<Self>) {
        let raw = raw.trim();
        if raw.is_empty() {
            self.error = Some("Enter a path to a structure definition JSON file".into());
            cx.notify();
            return;
        }
        let path = match resolve_path(raw) {
            Ok(path) => path,
            Err(err) => {
                self.error = Some(err);
                cx.notify();
                return;
            }
        };
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(err) => {
                self.error = Some(format!("Could not read {}: {err}", path.display()));
                cx.notify();
                return;
            }
        };
        let defs = match structures::parse_structure_json(&text) {
            Ok(defs) => defs,
            Err(err) => {
                self.error = Some(err);
                cx.notify();
                return;
            }
        };
        let doc_path = self.doc.read(cx).path.clone();
        match doc_path {
            Some(doc_path) => {
                let mut annotations = Annotations::load(&doc_path);
                let mut changed = false;
                for def in &defs {
                    changed |= annotations.set_structure(def);
                }
                if changed {
                    if let Err(err) = annotations.save(&doc_path) {
                        self.error = Some(format!("Could not save annotations: {err}"));
                        cx.notify();
                        return;
                    }
                }
                let selected_name = defs.first().map(|def| def.name.clone());
                self.reload_from_sidecar(cx);
                if let Some(name) = selected_name
                    && let Some(index) = self.definitions.iter().position(|def| def.name == name)
                {
                    self.selected = index;
                }
                self.set_status_from_definitions();
                self.error = None;
                self.scroll.scroll_to_item(0, ScrollStrategy::Top);
            }
            None => {
                for def in &defs {
                    if let Some(existing) = self
                        .definitions
                        .iter_mut()
                        .find(|existing| existing.name == def.name)
                    {
                        *existing = def.clone();
                    } else {
                        self.definitions.push(def.clone());
                    }
                }
                if self.definitions.len() == 1 {
                    self.selected = 0;
                }
                self.clamp_selection();
                self.set_status_from_definitions();
                self.error = None;
                self.status = format!(
                    "{} · loaded from {} (untitled: not persisted)",
                    self.status,
                    path.display()
                )
                .into();
                self.scroll.scroll_to_item(0, ScrollStrategy::Top);
            }
        }
        cx.notify();
    }

    pub(super) fn set_base_at_cursor(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let cursor = self
            .root
            .upgrade()
            .and_then(|root| root.read(cx).active_hex_snapshot(cx))
            .map(|(_, cursor)| cursor);
        if let Some(cursor) = cursor {
            self.base_input
                .update(cx, |input, cx| input.set_value(format!("{cursor:#x}"), window, cx));
        }
        cx.notify();
    }

    pub(super) fn parse_selected(&self, cx: &App, base: u64) -> Option<ParsedStructure> {
        let def = self.definitions.get(self.selected)?;
        let doc = self.doc.read(cx);
        let len = doc.buffer.len();
        let info = doc.binary_info.as_ref();
        let resolver = |space: ReferenceSpace, target: u64| {
            structures::resolve_reference(info, len, None, space, target)
        };
        Some(structures::parse_structure_with(
            def,
            base,
            len,
            |offset, read_len| {
                let end = offset.checked_add(read_len as u64)?;
                (end <= len).then(|| doc.buffer.slice(offset, read_len))
            },
            &resolver,
        ))
    }

    pub(super) fn select_definition(&mut self, index: usize, cx: &mut Context<Self>) {
        if index < self.definitions.len() {
            self.selected = index;
            self.scroll.scroll_to_item(0, ScrollStrategy::Top);
            self.set_status_from_definitions();
            cx.notify();
        }
    }
}
