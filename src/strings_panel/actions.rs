//! Tag editing and string-to-disassembly cross-reference actions.

use super::*;
use crate::xrefs;

impl StringsPanel {
    /// Attach the typed tag(s) to the selected string and persist the sidecar.
    pub(super) fn apply_tag(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(hit_index) = self.selected else {
            self.status = "Select a string first".into();
            cx.notify();
            return;
        };
        let Some(hit) = self.hits.get(hit_index).cloned() else {
            return;
        };
        let raw = self.tag_input.read(cx).value().to_string();
        let tags = parse_tags(&raw);
        if tags.is_empty() {
            self.status = "Type a tag first".into();
            cx.notify();
            return;
        }
        let location = Location::offset(hit.offset);
        let mut added = Vec::new();
        for tag in &tags {
            if self.annotations.add_tag(location, tag) {
                added.push(tag.clone());
            }
        }
        self.tag_input
            .update(cx, |input, cx| input.set_value("", window, cx));
        if added.is_empty() {
            self.status = format!("Tag(s) already present at {}", hex_offset(hit.offset)).into();
            cx.notify();
            return;
        }
        self.persist_status(
            format!(
                "Tagged {} with {}",
                hex_offset(hit.offset),
                added.join(", ")
            ),
            cx,
        );
    }

    pub(super) fn remove_tag(&mut self, tag: String, cx: &mut Context<Self>) {
        let Some(hit_index) = self.selected else {
            return;
        };
        let Some(hit) = self.hits.get(hit_index).cloned() else {
            return;
        };
        if self
            .annotations
            .remove_tag(Location::offset(hit.offset), &tag)
        {
            self.persist_status(
                format!("Removed tag {tag} from {}", hex_offset(hit.offset)),
                cx,
            );
        }
    }

    fn persist_status(&mut self, message: String, cx: &mut Context<Self>) {
        self.status = match &self.doc_path {
            Some(path) => match self.annotations.save(path) {
                Ok(()) => format!(
                    "{message} · saved {}",
                    Annotations::sidecar_path(path).display()
                )
                .into(),
                Err(err) => format!("{message} · sidecar save failed: {err}").into(),
            },
            None => format!("{message} (untitled document — annotations are not persisted)").into(),
        };
        cx.notify();
    }

    /// Decode executable sections and find instructions that reference the
    /// selected string (by virtual address or file offset).
    pub(super) fn find_code_refs(&mut self, cx: &mut Context<Self>) {
        let Some(hit_index) = self.selected else {
            self.status = "Select a string first".into();
            cx.notify();
            return;
        };
        let Some(hit) = self.hits.get(hit_index).cloned() else {
            return;
        };
        let arch = self.app.read(cx).disasm_arch;
        let mut targets = vec![hit.offset];
        let value_address = self.virtual_address(hit.offset);
        if value_address != hit.offset {
            targets.push(value_address);
        }
        let Some(panel) = self.file_panel.upgrade() else {
            self.error = Some("The source document is closed".into());
            cx.notify();
            return;
        };
        let refs = {
            let panel = panel.read(cx);
            let buffer = panel.buffer();
            xrefs::find_code_refs(
                arch,
                &self.sections,
                &|offset, read_len| buffer.slice(offset, read_len),
                &targets,
                MAX_CODE_SECTION_BYTES,
                MAX_CODE_INSTRUCTIONS,
            )
        };
        let count = refs.len();
        self.code_refs = refs;
        self.code_refs_scanned = true;
        self.status = format!(
            "{} · {count} code reference(s) ({})",
            hit.value,
            arch.label()
        )
        .into();
        cx.notify();
    }

    pub(super) fn goto_code_ref(&mut self, index: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(reference) = self.code_refs.get(index).cloned() else {
            return;
        };
        let doc_id = self.doc_id;
        let root = self.root.clone();
        if let Some(root) = root.upgrade() {
            root.update(cx, |root, cx| {
                root.reveal_disasm(
                    doc_id,
                    reference.section_offset,
                    reference.section_name.clone(),
                    reference.address,
                    window,
                    cx,
                );
            });
        } else {
            self.error = Some("Workspace is unavailable".into());
            cx.notify();
        }
    }
}

pub(super) fn parse_tags(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|tag| tag.trim().to_string())
        .filter(|tag| !tag.is_empty())
        .collect()
}

