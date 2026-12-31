//! Shared application state: open workspaces, which workspace is shown in the
//! main window, and their lightweight metadata. Owned by the application
//! manager, observed by the workspace list and workspace shells.

use std::path::{Path, PathBuf};

use gpui_kit::component::dock::PanelId;
use gpui_kit::*;

use crate::disasm::{Arch, DisasmOptions};
use crate::document::DocumentMeta;

/// Which kind of center panel is active in a workspace. Kept in shared state
/// so panels can report activation/removal without re-entering the workspace
/// entity while it is being updated by the dock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PanelSlot {
    Hex,
    Disasm,
    Strings,
    Map,
}

#[derive(Clone)]
pub struct WorkspaceEntry {
    pub id: u64,
    pub name: SharedString,
    pub path: Option<PathBuf>,
    pub dirty: bool,
    pub len: u64,
    pub cursor: u64,
    pub selection: Option<(u64, u64)>,
    pub owned_bytes: u64,
    pub popped: bool,
    pub active_hex: Option<PanelId>,
    pub active_disasm: Option<PanelId>,
    pub active_strings: Option<PanelId>,
    pub active_map: Option<PanelId>,
}

impl WorkspaceEntry {
    pub fn active_slot(&self, slot: PanelSlot) -> Option<PanelId> {
        match slot {
            PanelSlot::Hex => self.active_hex,
            PanelSlot::Disasm => self.active_disasm,
            PanelSlot::Strings => self.active_strings,
            PanelSlot::Map => self.active_map,
        }
    }
}

pub struct AppModel {
    pub workspaces: Vec<WorkspaceEntry>,
    /// Workspace currently shown in the main window.
    pub active: Option<u64>,
    pub status: SharedString,
    pub recent: Vec<PathBuf>,
    /// Architecture selected in disassembly tabs.
    pub disasm_arch: Arch,
    /// Renderer options shared by new disassembly tabs.
    pub disasm_options: DisasmOptions,
    next_id: u64,
}

impl AppModel {
    pub fn new() -> Self {
        Self {
            workspaces: Vec::new(),
            active: None,
            status: "Ready — open a file with the path bar or start typing in the hex view."
                .into(),
            recent: Vec::new(),
            disasm_arch: Arch::default(),
            disasm_options: DisasmOptions::default(),
            next_id: 1,
        }
    }

    pub fn allocate_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    pub fn register_workspace(&mut self, meta: DocumentMeta) {
        self.workspaces.push(WorkspaceEntry {
            id: meta.id,
            name: meta.name,
            path: meta.path,
            dirty: meta.dirty,
            len: meta.len,
            cursor: 0,
            selection: None,
            owned_bytes: meta.owned_bytes,
            popped: false,
            active_hex: None,
            active_disasm: None,
            active_strings: None,
            active_map: None,
        });
        if self.active.is_none() {
            self.active = Some(meta.id);
        }
    }

    pub fn update_workspace_document(&mut self, meta: DocumentMeta) {
        let Some(entry) = self.workspaces.iter_mut().find(|e| e.id == meta.id) else {
            return;
        };
        entry.name = meta.name;
        entry.path = meta.path;
        entry.dirty = meta.dirty;
        entry.len = meta.len;
        entry.owned_bytes = meta.owned_bytes;
    }

    pub fn update_workspace_view(
        &mut self,
        id: u64,
        cursor: u64,
        selection: Option<(u64, u64)>,
        owned_bytes: u64,
    ) {
        let Some(entry) = self.workspaces.iter_mut().find(|e| e.id == id) else {
            return;
        };
        entry.cursor = cursor;
        entry.selection = selection;
        entry.owned_bytes = owned_bytes;
    }

    pub fn remove_workspace(&mut self, id: u64) {
        self.workspaces.retain(|entry| entry.id != id);
        if self.active == Some(id) {
            self.active = self
                .workspaces
                .iter()
                .find(|entry| !entry.popped)
                .or_else(|| self.workspaces.last())
                .map(|entry| entry.id);
        }
    }

    pub fn set_active(&mut self, id: u64) {
        if self.workspaces.iter().any(|entry| entry.id == id) {
            self.active = Some(id);
        }
    }

    pub fn workspace(&self, id: u64) -> Option<&WorkspaceEntry> {
        self.workspaces.iter().find(|entry| entry.id == id)
    }

    #[allow(dead_code)]
    pub fn active_workspace_entry(&self) -> Option<&WorkspaceEntry> {
        self.active.and_then(|id| self.workspace(id))
    }

    pub fn find_by_path(&self, path: &Path) -> Option<&WorkspaceEntry> {
        self.workspaces
            .iter()
            .find(|entry| entry.path.as_deref() == Some(path))
    }

    pub fn set_popped(&mut self, id: u64, popped: bool) {
        if let Some(entry) = self.workspaces.iter_mut().find(|e| e.id == id) {
            entry.popped = popped;
            if popped && self.active == Some(id) {
                self.active = self
                    .workspaces
                    .iter()
                    .find(|e| e.id != id && !e.popped)
                    .map(|e| e.id);
            }
        }
    }

    /// Mark `panel_id` as the active center panel of `slot` in a workspace.
    pub fn set_active_panel(&mut self, workspace_id: u64, slot: PanelSlot, panel_id: PanelId) {
        let Some(entry) = self.workspaces.iter_mut().find(|e| e.id == workspace_id) else {
            return;
        };
        // The center dock shows one tab at a time, so exactly one slot is
        // marked active for a workspace.
        entry.active_hex = None;
        entry.active_disasm = None;
        entry.active_strings = None;
        entry.active_map = None;
        match slot {
            PanelSlot::Hex => entry.active_hex = Some(panel_id),
            PanelSlot::Disasm => entry.active_disasm = Some(panel_id),
            PanelSlot::Strings => entry.active_strings = Some(panel_id),
            PanelSlot::Map => entry.active_map = Some(panel_id),
        }
    }

    /// Clear all active center-panel markers for a workspace.
    pub fn clear_active_panels(&mut self, workspace_id: u64) {
        let Some(entry) = self.workspaces.iter_mut().find(|e| e.id == workspace_id) else {
            return;
        };
        entry.active_hex = None;
        entry.active_disasm = None;
        entry.active_strings = None;
        entry.active_map = None;
    }

    /// Clear a slot's active marker if it still points at `panel_id`.
    pub fn clear_active_panel(&mut self, workspace_id: u64, slot: PanelSlot, panel_id: PanelId) {
        let Some(entry) = self.workspaces.iter_mut().find(|e| e.id == workspace_id) else {
            return;
        };
        let field = match slot {
            PanelSlot::Hex => &mut entry.active_hex,
            PanelSlot::Disasm => &mut entry.active_disasm,
            PanelSlot::Strings => &mut entry.active_strings,
            PanelSlot::Map => &mut entry.active_map,
        };
        if *field == Some(panel_id) {
            *field = None;
        }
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
