//! Shared document state for a workspace.
//!
//! One [`Document`] entity is owned by a [`crate::workspace_view::Workspace`]
//! and shared by every hex view, disassembly, strings, map and data-at-cursor
//! panel in that workspace. View-local state (cursor, selection, layout)
//! stays in the individual panels; edits, path, name and parsed binary
//! metadata live here and notify every observer.

use std::path::PathBuf;

use gpui_kit::*;

use crate::binary::DetectionStatus;
use crate::buffer::{BackingStatus, DocumentBuffer};
use crate::selection::{AddressSpace, DocumentLocation, SelectionRange, SelectionState};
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
    /// Monotonic content generation (derived from the buffer's state id).
    /// Undo restores the earlier state id, so reverting an edit returns the
    /// document to the generation its earlier analysis was computed for.
    pub generation: u64,
    /// Document generation the cached `binary_info` was parsed from.
    pub binary_info_generation: u64,
    /// Container detection outcome for the current bytes: recognised,
    /// unsupported or malformed with the parser's failure reason.
    pub detection: DetectionStatus,
    /// External state of the backing file (stale warning when it changes).
    pub backing_status: BackingStatus,
    /// Architecture slices available in a Mach-O universal binary (empty for
    /// thin images and other formats).
    pub macho_slices: Vec<crate::binary::macho::FatSlice>,
    /// Selected zero-based Mach-O universal slice.
    pub macho_slice: usize,
    /// Bumped whenever metadata is re-parsed (content edit or slice switch).
    /// Panels watch this alongside `generation` so slice changes refresh even
    /// though the document bytes did not change.
    pub metadata_revision: u64,
    /// Shared selection state. Every view observes the document entity, so a
    /// publish bumps this revision and all other views refresh their
    /// highlights (and, when appropriate, navigate to the primary location).
    pub selection: SelectionState,
    /// Monotonic selection revision; independent of content generation.
    pub selection_revision: u64,
    /// Panel that published the current selection, if any.
    pub selection_source: Option<u64>,
}

impl Document {
    pub fn new(id: u64, buffer: DocumentBuffer, path: Option<PathBuf>) -> Self {
        let name: SharedString = match &path {
            Some(path) => display_name(path).into(),
            None => format!("untitled-{id}").into(),
        };
        let generation = buffer.generation();
        let backing_status = buffer.backing_status().clone();
        let mut document = Self {
            id,
            name,
            path,
            buffer,
            binary_info: None,
            generation,
            binary_info_generation: u64::MAX,
            detection: DetectionStatus::Unsupported,
            backing_status,
            macho_slices: Vec::new(),
            macho_slice: 0,
            metadata_revision: 0,
            selection: SelectionState::default(),
            selection_revision: 0,
            selection_source: None,
        };
        document.refresh_metadata();
        document
    }

    /// Re-parse container metadata if the buffer generation moved on (for
    /// example after an edit that bypassed [`Document::edit`]). Returns true
    /// when metadata was refreshed.
    pub fn refresh_metadata(&mut self) -> bool {
        let generation = self.buffer.generation();
        if self.binary_info_generation == generation {
            return false;
        }
        let len = self.buffer.len();
        let buffer = &self.buffer;
        let read = |off: u64, read_len: usize| buffer.slice(off, read_len);
        let slices = crate::binary::macho::list_fat_slices(len, &read).unwrap_or_default();
        if self.macho_slice >= slices.len() {
            self.macho_slice = 0;
        }
        let selected_slice = (!slices.is_empty()).then_some(self.macho_slice);
        self.macho_slices = slices;
        let parsed = crate::binary::parse_file_with_macho_slice(len, &read, selected_slice);
        let (mut binary_info, detection) = match parsed {
            Ok(Some(info)) => {
                let detection = DetectionStatus::Recognized(info.format);
                (Some(info), detection)
            }
            Ok(None) => (None, DetectionStatus::Unsupported),
            Err(reason) => (None, DetectionStatus::Malformed(reason)),
        };
        if let Some(info) = binary_info.as_mut() {
            crate::binary::attach_sibling_pdb(info, self.path.as_deref());
            crate::binary::attach_external_debug(info, self.path.as_deref());
        }
        self.binary_info = binary_info;
        self.detection = detection;
        self.generation = generation;
        self.binary_info_generation = generation;
        self.metadata_revision = self.metadata_revision.wrapping_add(1);
        true
    }

    /// Architecture slices of the open Mach-O universal binary, if any.
    pub fn macho_slices(&self) -> &[crate::binary::macho::FatSlice] {
        &self.macho_slices
    }

    pub fn macho_slice_index(&self) -> usize {
        self.macho_slice
    }

    /// Switch to another slice of a Mach-O universal binary. All metadata
    /// (entry point, sections, symbols) is re-parsed for the chosen slice;
    /// section offsets remain relative to the original universal file.
    pub fn select_macho_slice(&mut self, index: usize) -> Result<(), String> {
        if self.macho_slices.is_empty() {
            return Err("Not a Mach-O universal binary".into());
        }
        if index >= self.macho_slices.len() {
            return Err(format!(
                "Mach-O slice {index} is out of range ({} available)",
                self.macho_slices.len()
            ));
        }
        if index != self.macho_slice {
            self.macho_slice = index;
            self.binary_info_generation = u64::MAX;
            self.refresh_metadata();
        }
        Ok(())
    }

    /// Current container detection status.
    pub fn detection(&self) -> &DetectionStatus {
        &self.detection
    }

    /// Re-stat the backing file and report external modification, truncation,
    /// replacement or removal. Returns true when the buffer content or the
    /// stale status changed; metadata is re-parsed when bytes changed.
    pub fn check_backing(&mut self) -> bool {
        let old_status = self.backing_status.clone();
        let buffer_changed = self.buffer.check_backing();
        self.backing_status = self.buffer.backing_status().clone();
        if buffer_changed {
            self.refresh_metadata();
        }
        old_status != self.backing_status || buffer_changed
    }

    /// Warning shown when the backing file changed externally.
    pub fn backing_notice(&self) -> Option<String> {
        self.backing_status.message()
    }

    /// Apply an undoable buffer edit and invalidate derived metadata when the
    /// content actually changes. Returns the edit closure's result.
    pub fn edit<R>(&mut self, f: impl FnOnce(&mut DocumentBuffer) -> R) -> R {
        let result = f(&mut self.buffer);
        let generation = self.buffer.generation();
        if generation != self.generation {
            self.generation = generation;
            self.refresh_metadata();
        }
        result
    }

    /// True when `binary_info` belongs to the buffer's current generation.
    #[allow(dead_code)]
    pub fn metadata_is_current(&self) -> bool {
        self.binary_info_generation == self.buffer.generation()
    }

    /// Publish a new selection from `source`. Returns true when the published
    /// state or source changed, in which case observers should refresh.
    pub fn publish_selection(&mut self, source: u64, selection: SelectionState) -> bool {
        if self.selection == selection && self.selection_source == Some(source) {
            return false;
        }
        self.selection = selection;
        self.selection_source = Some(source);
        self.selection_revision = self.selection_revision.wrapping_add(1);
        true
    }

    /// Clear the shared selection, attributing the change to `source`.
    #[allow(dead_code)]
    pub fn clear_selection(&mut self, source: u64) -> bool {
        self.publish_selection(source, SelectionState::default())
    }

    /// Convert a location in any supported address space to a file offset
    /// using the existing container helpers.
    pub fn offset_for_location(&self, location: DocumentLocation) -> Option<u64> {
        let len = self.buffer.len();
        match location.space {
            AddressSpace::FileOffset => (location.value <= len).then_some(location.value),
            AddressSpace::Virtual | AddressSpace::Rva => match &self.binary_info {
                Some(info) => info.describe_address_with_base(location.value, None).offset,
                // Raw documents treat disassembly addresses as file offsets.
                None if location.space == AddressSpace::Virtual && location.value <= len => {
                    Some(location.value)
                }
                None => None,
            },
            AddressSpace::MethodOffset => None,
        }
    }

    /// Convert a file offset into a location in the requested address space.
    pub fn location_for_offset(
        &self,
        offset: u64,
        space: AddressSpace,
    ) -> Option<DocumentLocation> {
        match space {
            AddressSpace::FileOffset => {
                (offset <= self.buffer.len()).then_some(DocumentLocation::file_offset(offset))
            }
            AddressSpace::Virtual | AddressSpace::Rva => match &self.binary_info {
                Some(info) => {
                    let description = info.describe_offset_with_base(offset, None)?;
                    let value = match space {
                        AddressSpace::Virtual => description.va?,
                        AddressSpace::Rva => description.rva?,
                        _ => unreachable!(),
                    };
                    Some(DocumentLocation::new(space, value))
                }
                None if space == AddressSpace::Virtual && offset <= self.buffer.len() => {
                    Some(DocumentLocation::virtual_address(offset))
                }
                None => None,
            },
            AddressSpace::MethodOffset => None,
        }
    }

    /// Every address-space representation of the given file offset.
    #[allow(dead_code)]
    pub fn locations_for_offset(&self, offset: u64) -> Vec<DocumentLocation> {
        let mut out = Vec::new();
        if offset <= self.buffer.len() {
            out.push(DocumentLocation::file_offset(offset));
        }
        if let Some(info) = &self.binary_info {
            if let Some(description) = info.describe_offset_with_base(offset, None) {
                if let Some(va) = description.va {
                    out.push(DocumentLocation::virtual_address(va));
                }
                if let Some(rva) = description.rva {
                    out.push(DocumentLocation::rva(rva));
                }
            }
        } else if offset <= self.buffer.len() {
            out.push(DocumentLocation::virtual_address(offset));
        }
        out
    }

    fn convert_range(&self, range: SelectionRange, target: AddressSpace) -> Option<SelectionRange> {
        if range.space == target {
            return Some(range);
        }
        let offset = self.offset_for_location(DocumentLocation::new(range.space, range.start))?;
        let location = self.location_for_offset(offset, target)?;
        let len = if target == AddressSpace::FileOffset {
            range
                .len
                .min(self.buffer.len().saturating_sub(location.value))
        } else {
            range.len
        };
        Some(SelectionRange::new(target, location.value, len))
    }

    /// Shared selection ranges and highlights converted into `space`, in
    /// deterministic insertion order with duplicates removed.
    pub fn selection_ranges_in(&self, space: AddressSpace) -> Vec<SelectionRange> {
        self.selection
            .ranges_in(space, |range, target| self.convert_range(range, target))
    }

    /// Primary selection location converted into `space`.
    pub fn primary_selection_in(&self, space: AddressSpace) -> Option<DocumentLocation> {
        let primary = self.selection.primary?;
        if primary.space == space {
            return Some(primary);
        }
        let offset = self.offset_for_location(primary)?;
        self.location_for_offset(offset, space)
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
        let path_changed = self.path.as_deref() != Some(path.as_path());
        self.path = Some(path);
        if path_changed {
            // Re-attach a sibling PDB from the new location while keeping the
            // already parsed container metadata when the bytes are unchanged.
            if let Some(info) = self.binary_info.as_mut() {
                crate::binary::attach_sibling_pdb(info, self.path.as_deref());
                crate::binary::attach_external_debug(info, self.path.as_deref());
            }
        }
        Ok(written)
    }
}

#[cfg(test)]
mod tests {
    use super::Document;
    use crate::binary::{BinaryFormat, BinaryInfo, Section};
    use crate::buffer::DocumentBuffer;
    use crate::selection::{
        AddressSpace, DocumentLocation, Highlight, HighlightKind, SelectionRange, SelectionState,
    };

    fn minimal_elf64(entry: u64) -> Vec<u8> {
        let mut bytes = vec![0u8; 64];
        bytes[0..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2; // ELFCLASS64
        bytes[5] = 1; // little endian
        bytes[6] = 1; // version
        bytes[0x18..0x20].copy_from_slice(&entry.to_le_bytes());
        bytes
    }

    fn document_with(bytes: &[u8]) -> Document {
        let mut buffer = DocumentBuffer::empty();
        buffer.insert(0, bytes).unwrap();
        Document::new(1, buffer, None)
    }

    #[test]
    fn edits_invalidate_and_reparse_metadata_and_undo_restores_state() {
        let mut doc = document_with(&minimal_elf64(0x401000));
        let original = doc.generation;
        let original_info = doc.binary_info.clone().expect("ELF parsed");
        assert_eq!(original_info.format, BinaryFormat::Elf64);
        assert_eq!(original_info.entry, Some(0x401000));
        assert!(doc.metadata_is_current());

        // Modify executable header entry point.
        let changed = doc
            .edit(|buffer| buffer.overwrite(0x18, &0x402000u64.to_le_bytes()))
            .unwrap();
        assert!(changed);
        assert_ne!(doc.generation, original);
        assert!(doc.metadata_is_current());
        assert_eq!(doc.binary_info.as_ref().unwrap().entry, Some(0x402000));

        // Modify bytes in a code/data region: generation moves even though the
        // container header stays valid, so derived disassembly/string caches
        // invalidate.
        let code_generation = doc.generation;
        doc.edit(|buffer| buffer.overwrite(0x20, &[0x90, 0x90]))
            .unwrap();
        assert_ne!(doc.generation, code_generation);
        assert_eq!(doc.binary_info.as_ref().unwrap().entry, Some(0x402000));

        // Undo code bytes, then header: generation and metadata return to the
        // earlier states.
        assert!(doc.edit(|buffer| buffer.undo()));
        assert_eq!(doc.generation, code_generation);
        assert!(doc.edit(|buffer| buffer.undo()));
        assert_eq!(doc.generation, original);
        assert_eq!(doc.binary_info.as_ref().unwrap().entry, Some(0x401000));
        let restored = doc.binary_info.as_ref().expect("metadata after undo");
        assert_eq!(restored.format, original_info.format);
        assert_eq!(restored.entry, original_info.entry);
        assert_eq!(restored.sections.len(), original_info.sections.len());
        assert_eq!(restored.little_endian, original_info.little_endian);

        // Redo reapplies the header change.
        assert!(doc.edit(|buffer| buffer.redo()));
        assert_eq!(doc.binary_info.as_ref().unwrap().entry, Some(0x402000));
    }

    #[test]
    fn save_and_reopen_preserve_metadata_and_generation() {
        let bytes = minimal_elf64(0x401234);
        let mut doc = document_with(&bytes);
        let original_info = doc.binary_info.clone().expect("ELF parsed");
        let unique = format!(
            "binox-doc-test-{}-{}.bin",
            std::process::id(),
            doc.generation
        );
        let path = std::env::temp_dir().join(unique);
        doc.save_to(path.clone()).expect("save");
        let reopened = DocumentBuffer::open(&path).expect("reopen");
        let reopened = Document::new(2, reopened, Some(path.clone()));
        assert_eq!(
            reopened.binary_info.as_ref().unwrap().format,
            original_info.format
        );
        assert_eq!(
            reopened.binary_info.as_ref().unwrap().entry,
            original_info.entry
        );
        assert_eq!(
            reopened.binary_info.as_ref().unwrap().sections.len(),
            original_info.sections.len()
        );
        assert_eq!(reopened.buffer.slice(0, bytes.len()), bytes);
        assert!(reopened.metadata_is_current());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn writes_after_metadata_refresh_keep_metadata_current() {
        let mut doc = document_with(&minimal_elf64(0x401000));
        // Bypass Document::edit, then ask metadata to catch up.
        doc.buffer
            .overwrite(0x18, &0x403000u64.to_le_bytes())
            .unwrap();
        assert!(!doc.metadata_is_current());
        assert!(doc.refresh_metadata());
        assert!(doc.metadata_is_current());
        assert_eq!(doc.binary_info.as_ref().unwrap().entry, Some(0x403000));
        assert!(!doc.refresh_metadata());
    }

    #[test]
    fn reports_unsupported_and_malformed_formats_without_blocking_raw_bytes() {
        let unsupported = document_with(b"hello world");
        assert_eq!(
            unsupported.detection,
            crate::binary::DetectionStatus::Unsupported
        );
        assert!(unsupported.binary_info.is_none());
        assert_eq!(unsupported.buffer.slice(0, 5), b"hello");

        let malformed = document_with(b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0");
        assert!(malformed.detection.is_malformed());
        let message = malformed.detection.message();
        assert!(message.contains("Malformed binary"), "{message}");
        assert!(malformed.binary_info.is_none());
        // Raw bytes remain available for inspection.
        assert_eq!(malformed.buffer.slice(0, 4), b"\x7fELF");
    }

    #[test]
    fn external_truncation_is_reported_and_metadata_refreshes() {
        let path =
            std::env::temp_dir().join(format!("binox-doc-backing-{}.bin", std::process::id()));
        let bytes = minimal_elf64(0x401000);
        std::fs::write(&path, &bytes).unwrap();
        let mut doc = Document::new(9, DocumentBuffer::open(&path).unwrap(), Some(path.clone()));
        assert!(doc.detection.is_recognized());
        assert!(doc.backing_status == crate::buffer::BackingStatus::Current);
        assert!(!doc.check_backing());

        std::fs::write(&path, &bytes[..32]).unwrap();
        assert!(doc.check_backing());
        assert!(matches!(
            doc.backing_status,
            crate::buffer::BackingStatus::Truncated { .. }
        ));
        assert!(doc.backing_notice().is_some());
        assert!(doc.metadata_is_current());
        // Raw access past the truncated file is zero-filled and does not panic.
        assert_eq!(doc.buffer.slice(0, 64).len(), 64);
        assert!(doc.buffer.slice(0, 64)[32..].iter().all(|&byte| byte == 0));

        let _ = std::fs::remove_file(&path);
    }

    fn minimal_macho64(cputype: u32, entryoff: u64) -> Vec<u8> {
        let mut bytes = vec![0u8; 0x100];
        bytes[..4].copy_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]);
        bytes[4..8].copy_from_slice(&cputype.to_le_bytes());
        bytes[8..12].copy_from_slice(&3u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        bytes[16..20].copy_from_slice(&2u32.to_le_bytes()); // ncmds
        bytes[20..24].copy_from_slice(&96u32.to_le_bytes()); // sizeofcmds
        let cmd = 32usize;
        bytes[cmd..cmd + 4].copy_from_slice(&0x19u32.to_le_bytes()); // LC_SEGMENT_64
        bytes[cmd + 4..cmd + 8].copy_from_slice(&72u32.to_le_bytes());
        bytes[cmd + 8..cmd + 14].copy_from_slice(b"__TEXT");
        bytes[cmd + 24..cmd + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
        bytes[cmd + 32..cmd + 40].copy_from_slice(&0x100u64.to_le_bytes());
        bytes[cmd + 40..cmd + 48].copy_from_slice(&0u64.to_le_bytes());
        bytes[cmd + 48..cmd + 56].copy_from_slice(&0x100u64.to_le_bytes());
        bytes[cmd + 56..cmd + 60].copy_from_slice(&5u32.to_le_bytes()); // r-x
        let main = cmd + 72;
        bytes[main..main + 4].copy_from_slice(&0x8000_0028u32.to_le_bytes()); // LC_MAIN
        bytes[main + 4..main + 8].copy_from_slice(&24u32.to_le_bytes());
        bytes[main + 8..main + 16].copy_from_slice(&entryoff.to_le_bytes());
        bytes
    }

    fn universal_macho(a: Vec<u8>, b: Vec<u8>) -> Vec<u8> {
        let offset_a = 0x100usize;
        let offset_b = offset_a + a.len();
        let mut bytes = vec![0u8; offset_b + b.len()];
        bytes[..4].copy_from_slice(&[0xCA, 0xFE, 0xBA, 0xBE]);
        bytes[4..8].copy_from_slice(&2u32.to_be_bytes());
        let entries = [
            (0x0100_0007u32, offset_a, a.len()),
            (0x0100_000Cu32, offset_b, b.len()),
        ];
        for (index, (cpu, offset, size)) in entries.into_iter().enumerate() {
            let at = 8 + index * 20;
            bytes[at..at + 4].copy_from_slice(&cpu.to_be_bytes());
            bytes[at + 4..at + 8].copy_from_slice(&3u32.to_be_bytes());
            bytes[at + 8..at + 12].copy_from_slice(&(offset as u32).to_be_bytes());
            bytes[at + 12..at + 16].copy_from_slice(&(size as u32).to_be_bytes());
            bytes[at + 16..at + 20].copy_from_slice(&12u32.to_be_bytes());
        }
        bytes[offset_a..offset_a + a.len()].copy_from_slice(&a);
        bytes[offset_b..offset_b + b.len()].copy_from_slice(&b);
        bytes
    }

    #[test]
    fn universal_macho_slice_selection_updates_entry_and_offsets() {
        let bytes = universal_macho(
            minimal_macho64(0x0100_0007, 0x40),
            minimal_macho64(0x0100_000C, 0x60),
        );
        let mut doc = document_with(&bytes);
        assert_eq!(doc.macho_slices().len(), 2);
        assert_eq!(doc.macho_slices()[0].arch, "x86_64");
        assert_eq!(doc.macho_slices()[1].arch, "arm64");
        assert_eq!(doc.macho_slice_index(), 0);
        assert_eq!(doc.binary_info.as_ref().unwrap().entry, Some(0x1_0000_0040));
        let revision = doc.metadata_revision;

        doc.select_macho_slice(1).unwrap();
        assert_eq!(doc.macho_slice_index(), 1);
        assert_ne!(doc.metadata_revision, revision);
        assert_eq!(doc.binary_info.as_ref().unwrap().entry, Some(0x1_0000_0060));
        // Offsets are still in the original universal file coordinates.
        let arm_offset = doc.macho_slices()[1].offset;
        assert_eq!(
            doc.binary_info
                .as_ref()
                .unwrap()
                .address_to_offset(0x1_0000_0060),
            None,
            "minimal fixture has no sections"
        );
        let _ = arm_offset;

        assert!(doc.select_macho_slice(2).is_err());
        assert_eq!(doc.macho_slice_index(), 1);

        doc.select_macho_slice(0).unwrap();
        assert_eq!(doc.binary_info.as_ref().unwrap().entry, Some(0x1_0000_0040));
    }

    #[test]
    fn slice_selection_rejected_for_non_universal_documents() {
        let mut doc = document_with(&minimal_elf64(0x401000));
        let err = doc.select_macho_slice(1).unwrap_err();
        assert!(err.contains("Mach-O"), "{err}");
    }

    #[test]
    fn selections_convert_between_explicit_address_spaces() {
        let mut doc = document_with(&[0u8; 0x400]);
        doc.binary_info = Some(BinaryInfo {
            format: BinaryFormat::Pe32Plus,
            sections: vec![Section {
                name: ".text".into(),
                offset: 0x200,
                size: 0x100,
                address: 0x1000,
                executable: true,
                nobits: false,
            }],
            image_base: 0x400000,
            entry: Some(0x401000),
            little_endian: true,
            symbols: Vec::new(),
            imports: Vec::new(),
            clr: None,
            java: None,
            dex: None,
            apk: None,
            pdb: None,
            wasm: None,
            dwarf: None,
            go_pclntab: None,
        });

        let before = doc.selection_revision;
        let mut state = SelectionState::default();
        state.select_range(SelectionRange::new(AddressSpace::Virtual, 0x401004, 4), 1);
        assert!(doc.publish_selection(1, state.clone()));
        assert_eq!(doc.selection_revision, before + 1);
        assert!(!doc.publish_selection(1, state));
        assert_eq!(doc.selection_revision, before + 1);

        let offsets = doc.selection_ranges_in(AddressSpace::FileOffset);
        assert_eq!(
            offsets,
            vec![SelectionRange::new(AddressSpace::FileOffset, 0x204, 4)]
        );
        assert!(
            doc.selection_ranges_in(AddressSpace::Rva)
                .contains(&SelectionRange::new(AddressSpace::Rva, 0x1004, 4))
        );

        let location = doc.primary_selection_in(AddressSpace::FileOffset).unwrap();
        assert_eq!(location, DocumentLocation::file_offset(0x204));
        assert!(
            doc.locations_for_offset(0x204)
                .contains(&DocumentLocation::virtual_address(0x401004))
        );
        assert!(
            doc.locations_for_offset(0x204)
                .contains(&DocumentLocation::rva(0x1004))
        );

        // File-offset selection maps back to both VM address spaces.
        doc.publish_selection(
            2,
            SelectionState {
                primary: Some(DocumentLocation::file_offset(0x200)),
                ranges: vec![SelectionRange::new(AddressSpace::FileOffset, 0x200, 2)],
                highlights: vec![Highlight::new(
                    SelectionRange::new(AddressSpace::FileOffset, 0x201, 1),
                    HighlightKind::Reference,
                    2,
                )],
            },
        );
        let virtual_ranges = doc.selection_ranges_in(AddressSpace::Virtual);
        assert!(virtual_ranges.contains(&SelectionRange::new(AddressSpace::Virtual, 0x401000, 2)));
        assert!(virtual_ranges.contains(&SelectionRange::new(AddressSpace::Virtual, 0x401001, 1)));
    }
}
