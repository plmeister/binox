//! Shared document state for a workspace.
//!
//! One [`Document`] entity is owned by a [`crate::workspace_view::Workspace`]
//! and shared by every hex view, disassembly, strings, map and data-at-cursor
//! panel in that workspace. View-local state (cursor, selection, layout)
//! stays in the individual panels; edits, path, name and parsed binary
//! metadata live here and notify every observer.

use std::path::PathBuf;

use gpui_kit::*;

use crate::buffer::DocumentBuffer;
use crate::util::display_name;

/// Document identity and container metadata mirrored into [`crate::app_model::AppModel`].
#[derive(Clone, Debug)]
pub struct DocumentMeta {
    pub id: u64,
    pub name: SharedString,
    pub path: Option<PathBuf>,
    pub dirty: bool,
    pub len: u64,
    pub owned_bytes: u64,
}

pub struct Document {
    pub id: u64,
    pub name: SharedString,
    pub path: Option<PathBuf>,
    pub buffer: DocumentBuffer,
    /// Parsed container metadata for address conversion, symbols and goto.
    pub binary_info: Option<crate::binary::BinaryInfo>,
}

impl Document {
    pub fn new(id: u64, buffer: DocumentBuffer, path: Option<PathBuf>) -> Self {
        let name: SharedString = match &path {
            Some(path) => display_name(path).into(),
            None => format!("untitled-{id}").into(),
        };
        let mut binary_info = crate::binary::parse_file(buffer.len(), &|off, len| {
            buffer.slice(off, len)
        })
        .ok()
        .flatten();
        if let Some(info) = binary_info.as_mut() {
            crate::binary::attach_sibling_pdb(info, path.as_deref());
        }
        Self {
            id,
            name,
            path,
            buffer,
            binary_info,
        }
    }

    pub fn meta(&self) -> DocumentMeta {
        DocumentMeta {
            id: self.id,
            name: self.name.clone(),
            path: self.path.clone(),
            dirty: self.buffer.is_dirty(),
            len: self.buffer.len(),
            owned_bytes: self.buffer.owned_bytes(),
        }
    }

    /// Save the shared buffer to `path`, then update the workspace path/name.
    pub fn save_to(&mut self, path: PathBuf) -> Result<u64, String> {
        let written = self.buffer.save(&path).map_err(|err| err.to_string())?;
        self.name = display_name(&path).into();
        self.path = Some(path);
        Ok(written)
    }
}
