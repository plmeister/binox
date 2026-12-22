//! Shared application state: the list of open documents and which one is
//! active. Owned by the workspace root, observed by every side panel.

use std::path::{Path, PathBuf};

use gpui_kit::component::dock::PanelId;
use gpui_kit::*;

use crate::disasm::Arch;
use crate::file_panel::{DocMeta, FilePanel};

pub struct DocEntry {
    pub id: u64,
    pub name: SharedString,
    pub path: Option<PathBuf>,
    pub dirty: bool,
    pub len: u64,
    pub cursor: u64,
    pub selection: Option<(u64, u64)>,
    pub owned_bytes: u64,
    pub panel_id: PanelId,
    pub panel: Entity<FilePanel>,
}

pub struct AppModel {
    pub docs: Vec<DocEntry>,
    pub active: Option<u64>,
    pub status: SharedString,
    pub recent: Vec<PathBuf>,
    /// Architecture selected in the disassembly tab.
    pub disasm_arch: Arch,
    /// Panel id of the disassembly tab currently on screen, if any. File tabs
    /// clear it whenever they become active.
    pub active_disasm: Option<PanelId>,
    /// Panel id of the Strings explorer tab currently on screen, if any.
    pub active_strings: Option<PanelId>,
    /// Panel id of the Byte Map / Entropy tab currently on screen, if any.
    pub active_map: Option<PanelId>,
    next_id: u64,
}

impl AppModel {
    pub fn new() -> Self {
        Self {
            docs: Vec::new(),
            active: None,
            status: "Ready — open a file with the path bar or start typing in the hex view."
                .into(),
            recent: Vec::new(),
            disasm_arch: Arch::default(),
            active_disasm: None,
            active_strings: None,
            active_map: None,
            next_id: 1,
        }
    }

    pub fn allocate_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    pub fn register_doc(&mut self, meta: DocMeta, panel: Entity<FilePanel>) {
        let panel_id = PanelId::from(panel.entity_id());
        self.docs.push(DocEntry {
            id: meta.id,
            name: meta.name,
            path: meta.path,
            dirty: meta.dirty,
            len: meta.len,
            cursor: meta.cursor,
            selection: meta.selection,
            owned_bytes: meta.owned_bytes,
            panel_id,
            panel,
        });
        if self.active.is_none() {
            self.active = Some(meta.id);
        }
    }

    pub fn update_doc(&mut self, meta: DocMeta) {
        let Some(entry) = self.docs.iter_mut().find(|entry| entry.id == meta.id) else {
            return;
        };
        entry.name = meta.name;
        entry.path = meta.path;
        entry.dirty = meta.dirty;
        entry.len = meta.len;
        entry.cursor = meta.cursor;
        entry.selection = meta.selection;
        entry.owned_bytes = meta.owned_bytes;
    }

    pub fn remove_doc(&mut self, id: u64) {
        self.docs.retain(|entry| entry.id != id);
        if self.active == Some(id) {
            self.active = self.docs.last().map(|entry| entry.id);
        }
    }

    pub fn set_active(&mut self, id: u64) {
        if self.docs.iter().any(|entry| entry.id == id) {
            self.active = Some(id);
        }
    }

    pub fn doc(&self, id: u64) -> Option<&DocEntry> {
        self.docs.iter().find(|entry| entry.id == id)
    }

    pub fn active_doc(&self) -> Option<&DocEntry> {
        self.active.and_then(|id| self.doc(id))
    }

    pub fn find_by_path(&self, path: &Path) -> Option<&DocEntry> {
        self.docs
            .iter()
            .find(|entry| entry.path.as_deref() == Some(path))
    }

    pub fn push_recent(&mut self, path: PathBuf) {
        self.recent.retain(|existing| existing != &path);
        self.recent.insert(0, path);
        self.recent.truncate(8);
    }

    pub fn set_status(&mut self, status: impl Into<SharedString>) {
        self.status = status.into();
    }
}

impl Default for AppModel {
    fn default() -> Self {
        Self::new()
    }
}
