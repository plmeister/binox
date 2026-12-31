//! User annotations for arbitrary document locations.
//!
//! Disassembly labels and notes attach to virtual addresses; strings and other
//! raw byte ranges attach to file offsets. Labels, notes and free-form tags all
//! share one location-keyed store, persisted next to the original file as
//! `<file>.binox.json`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use crate::interpretations::SavedInterpretations;
use crate::project::{BinaryFingerprint, ProjectStatus, fingerprint_file};

/// A place in the document an annotation can attach to.
///
/// Disassembly works in virtual addresses; strings and raw byte ranges are
/// identified by file offset. Both live in the same sidecar, so a tag on a
/// string and a label on code are managed the same way.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Location {
    /// Virtual address inside a mapped section.
    Virtual(u64),
    /// Offset from the start of the file.
    FileOffset(u64),
}

impl Location {
    pub const fn va(address: u64) -> Self {
        Location::Virtual(address)
    }

    pub const fn offset(offset: u64) -> Self {
        Location::FileOffset(offset)
    }

    /// Stable sidecar key, e.g. `va:0x401000` or `off:0x1f`.
    pub fn key(self) -> String {
        match self {
            Location::Virtual(address) => format!("va:0x{address:x}"),
            Location::FileOffset(offset) => format!("off:0x{offset:x}"),
        }
    }

    /// Parse a sidecar key.
    ///
    /// Bare numbers are legacy virtual addresses: earlier sidecars stored
    /// labels and notes in a `BTreeMap<u64, String>` whose JSON keys are plain
    /// decimal strings.
    pub fn from_key(text: &str) -> Option<Self> {
        let text = text.trim();
        if let Some(rest) = text.strip_prefix("va:") {
            return parse_number(rest).map(Location::Virtual);
        }
        if let Some(rest) = text.strip_prefix("off:") {
            return parse_number(rest).map(Location::FileOffset);
        }
        parse_number(text).map(Location::Virtual)
    }
}

fn parse_number(text: &str) -> Option<u64> {
    let text = text.trim();
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        text.parse().ok()
    }
}

impl fmt::Display for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.key())
    }
}

impl Serialize for Location {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.key())
    }
}

impl<'de> Deserialize<'de> for Location {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Location::from_key(&raw)
            .ok_or_else(|| serde::de::Error::custom(format!("invalid location key: {raw}")))
    }
}

/// Labels, notes and tags keyed by [`Location`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Annotations {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    labels: BTreeMap<Location, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    notes: BTreeMap<Location, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    tags: BTreeMap<Location, Vec<String>>,
    /// User-defined function starts (virtual addresses). These are fed to
    /// discovery as `FunctionOrigin::UserDefined` boundaries.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    function_starts: BTreeSet<u64>,
    /// User-defined declarative structure definitions keyed by name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    structures: BTreeMap<String, Value>,
    /// Saved alternative decode interpretations over this document.
    #[serde(default, skip_serializing_if = "SavedInterpretations::is_empty")]
    interpretations: SavedInterpretations,
    /// Fingerprint of the binary this project data belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fingerprint: Option<BinaryFingerprint>,
}

impl Annotations {
    /// `<file>.binox.json` beside the binary.
    pub fn sidecar_path(path: &Path) -> PathBuf {
        let mut name = path
            .file_name()
            .map(|name| name.to_os_string())
            .unwrap_or_default();
        name.push(".binox.json");
        path.with_file_name(name)
    }

    /// Load annotations, returning empty annotations when the sidecar is
    /// missing, unreadable, or belongs to a different binary fingerprint.
    pub fn load(path: &Path) -> Self {
        Self::load_checked(path).0
    }

    /// Load annotations together with the project verification status.
    ///
    /// If the sidecar carries a fingerprint that does not match the binary on
    /// disk, the stale annotations are NOT returned; callers get an empty
    /// store and a [`ProjectStatus::Mismatch`] describing both fingerprints.
    pub fn load_checked(path: &Path) -> (Self, ProjectStatus) {
        let sidecar = Self::sidecar_path(path);
        let text = match std::fs::read_to_string(&sidecar) {
            Ok(text) => text,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return (Self::default(), ProjectStatus::Missing);
            }
            Err(err) => {
                return (
                    Self::default(),
                    ProjectStatus::Unverified {
                        reason: format!("could not read {}: {err}", sidecar.display()),
                    },
                );
            }
        };
        let parsed: Self = match serde_json::from_str(&text) {
            Ok(parsed) => parsed,
            Err(err) => {
                return (
                    Self::default(),
                    ProjectStatus::Invalid {
                        reason: format!("{}: {err}", sidecar.display()),
                    },
                );
            }
        };
        let Some(expected) = parsed.fingerprint.clone() else {
            return (parsed, ProjectStatus::Legacy);
        };
        match fingerprint_file(path) {
            Ok(actual) if actual == expected => {
                (parsed, ProjectStatus::Matched { actual })
            }
            Ok(actual) => (
                Self::default(),
                ProjectStatus::Mismatch { expected, actual },
            ),
            Err(err) => (
                Self::default(),
                ProjectStatus::Unverified {
                    reason: format!("could not fingerprint {}: {err}", path.display()),
                },
            ),
        }
    }

    /// Write the sidecar atomically (temp file + rename in the same dir).
    ///
    /// When the binary exists on disk, its current content fingerprint is
    /// stored alongside the project data.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        let mut stored = self.clone();
        if let Ok(fingerprint) = fingerprint_file(path) {
            stored.fingerprint = Some(fingerprint);
        }
        stored.write_sidecar(path)
    }

    fn write_sidecar(&self, path: &Path) -> io::Result<()> {
        let sidecar = Self::sidecar_path(path);
        let parent = sidecar.parent().filter(|p| !p.as_os_str().is_empty());
        let text = serde_json::to_string_pretty(self)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        match parent {
            Some(parent) => {
                std::fs::create_dir_all(parent)?;
                let tmp = sidecar.with_extension("json.tmp");
                std::fs::write(&tmp, text)?;
                std::fs::rename(&tmp, &sidecar)
            }
            None => std::fs::write(&sidecar, text),
        }
    }

    /// Fingerprint of the binary associated with this project, when known.
    #[allow(dead_code)]
    pub fn fingerprint(&self) -> Option<&BinaryFingerprint> {
        self.fingerprint.as_ref()
    }

    /// Attach a binary fingerprint (normally done by [`Annotations::save`]).
    #[allow(dead_code)]
    pub fn set_fingerprint(&mut self, fingerprint: BinaryFingerprint) {
        self.fingerprint = Some(fingerprint);
    }

    /// Saved alternative decode interpretations.
    pub fn interpretations(&self) -> &SavedInterpretations {
        &self.interpretations
    }

    /// Replace saved alternative decode interpretations.
    pub fn set_interpretations(&mut self, interpretations: SavedInterpretations) {
        self.interpretations = interpretations;
    }

    pub fn label(&self, location: Location) -> Option<&str> {
        self.labels.get(&location).map(String::as_str)
    }

    pub fn note(&self, location: Location) -> Option<&str> {
        self.notes.get(&location).map(String::as_str)
    }

    /// User tags attached to a location, in insertion order.
    pub fn tags(&self, location: Location) -> &[String] {
        self.tags
            .get(&location)
            .map(Vec::as_slice)
            .unwrap_or_default()
    }

    /// Labels attached to virtual addresses, for disassembly listings.
    pub fn virtual_labels(&self) -> impl Iterator<Item = (u64, &str)> {
        self.labels.iter().filter_map(|(location, label)| match location {
            Location::Virtual(address) => Some((*address, label.as_str())),
            Location::FileOffset(_) => None,
        })
    }

    /// Set or clear a label. Empty/whitespace values remove the entry.
    pub fn set_label(&mut self, location: Location, label: &str) -> bool {
        let label = label.trim();
        let changed = if label.is_empty() {
            self.labels.remove(&location).is_some()
        } else {
            self.labels.insert(location, label.to_string()).as_deref() != Some(label)
        };
        changed
    }

    /// Set or clear a note. Empty/whitespace values remove the entry.
    pub fn set_note(&mut self, location: Location, note: &str) -> bool {
        let note = note.trim();
        let changed = if note.is_empty() {
            self.notes.remove(&location).is_some()
        } else {
            self.notes.insert(location, note.to_string()).as_deref() != Some(note)
        };
        changed
    }

    /// Add one tag, ignoring blank values and case-insensitive duplicates.
    pub fn add_tag(&mut self, location: Location, tag: &str) -> bool {
        let Some(tag) = normalized_tag(tag) else {
            return false;
        };
        let entry = self.tags.entry(location).or_default();
        if entry
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(&tag))
        {
            return false;
        }
        entry.push(tag);
        true
    }

    /// Remove a tag (case-insensitive). Drops the location when it was the
    /// last tag.
    pub fn remove_tag(&mut self, location: Location, tag: &str) -> bool {
        let tag = tag.trim();
        let Some(entry) = self.tags.get_mut(&location) else {
            return false;
        };
        let before = entry.len();
        entry.retain(|existing| !existing.eq_ignore_ascii_case(tag));
        let changed = entry.len() != before;
        if entry.is_empty() {
            self.tags.remove(&location);
        }
        changed
    }

    /// Replace the tags of a location. Returns whether anything changed.
    pub fn set_tags(&mut self, location: Location, tags: &[String]) -> bool {
        let mut cleaned: Vec<String> = Vec::new();
        for tag in tags {
            let Some(tag) = normalized_tag(tag) else {
                continue;
            };
            if cleaned
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(&tag))
            {
                continue;
            }
            cleaned.push(tag);
        }
        let current = self.tags.get(&location).cloned().unwrap_or_default();
        if cleaned == current {
            return false;
        }
        if cleaned.is_empty() {
            self.tags.remove(&location);
        } else {
            self.tags.insert(location, cleaned);
        }
        true
    }

    /// User-defined function boundaries in ascending address order.
    pub fn function_starts(&self) -> impl Iterator<Item = u64> + '_ {
        self.function_starts.iter().copied()
    }

    /// Mark or clear a user-defined function start. Returns whether the set
    /// changed.
    pub fn set_function_start(&mut self, address: u64, start: bool) -> bool {
        if start {
            self.function_starts.insert(address)
        } else {
            self.function_starts.remove(&address)
        }
    }

    #[allow(dead_code)]
    pub fn is_function_start(&self, address: u64) -> bool {
        self.function_starts.contains(&address)
    }

    /// Stored declarative structure definitions keyed by name.
    pub fn structures(&self) -> &BTreeMap<String, Value> {
        &self.structures
    }

    /// Parse one stored structure definition by name.
    pub fn structure_def(
        &self,
        name: &str,
    ) -> Result<Option<crate::structures::StructureDef>, String> {
        let Some(value) = self.structures.get(name) else {
            return Ok(None);
        };
        crate::structures::StructureDef::from_json_value(value, Some(name))
            .map(Some)
            .map_err(|err| format!("Structure '{name}': {err}"))
    }

    /// Parse every stored structure definition, returning the first error if a
    /// sidecar entry is malformed.
    pub fn structure_defs(&self) -> Result<Vec<crate::structures::StructureDef>, String> {
        let mut defs = Vec::with_capacity(self.structures.len());
        for (name, value) in &self.structures {
            let def = crate::structures::StructureDef::from_json_value(value, Some(name))
                .map_err(|err| format!("Structure '{name}': {err}"))?;
            defs.push(def);
        }
        Ok(defs)
    }

    /// Insert or replace a validated structure definition. Returns whether the
    /// stored value changed.
    pub fn set_structure(&mut self, def: &crate::structures::StructureDef) -> bool {
        let value = def.to_json_value();
        if self.structures.get(&def.name) == Some(&value) {
            false
        } else {
            self.structures.insert(def.name.clone(), value);
            true
        }
    }

    /// Remove a stored structure definition by name.
    pub fn remove_structure(&mut self, name: &str) -> bool {
        self.structures.remove(name).is_some()
    }

    /// Remove all stored structure definitions.
    pub fn clear_structures(&mut self) -> bool {
        if self.structures.is_empty() {
            false
        } else {
            self.structures.clear();
            true
        }
    }

    pub fn label_count(&self) -> usize {
        self.labels.len()
    }

    pub fn note_count(&self) -> usize {
        self.notes.len()
    }

    pub fn tag_count(&self) -> usize {
        self.tags.values().map(Vec::len).sum()
    }

    pub fn function_count(&self) -> usize {
        self.function_starts.len()
    }

    pub fn structure_count(&self) -> usize {
        self.structures.len()
    }

    pub fn interpretation_count(&self) -> usize {
        self.interpretations.items.len()
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.labels.is_empty()
            && self.notes.is_empty()
            && self.tags.is_empty()
            && self.function_starts.is_empty()
            && self.structures.is_empty()
            && self.interpretations.is_empty()
    }
}

fn normalized_tag(tag: &str) -> Option<String> {
    let tag = tag.trim();
    (!tag.is_empty()).then(|| tag.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sidecar_path_appends_extension() {
        let path = Path::new("/tmp/sample.bin");
        assert_eq!(
            Annotations::sidecar_path(path),
            PathBuf::from("/tmp/sample.bin.binox.json")
        );
    }

    #[test]
    fn location_keys_round_trip_and_accept_legacy_numbers() {
        assert_eq!(
            Location::va(0x401000).key(),
            "va:0x401000".to_string()
        );
        assert_eq!(
            Location::offset(0x1f).key(),
            "off:0x1f".to_string()
        );
        assert_eq!(Location::from_key("va:0x401000"), Some(Location::va(0x401000)));
        assert_eq!(Location::from_key("off:0x1f"), Some(Location::offset(0x1f)));
        // Legacy sidecars key labels by decimal virtual address.
        assert_eq!(Location::from_key("4096"), Some(Location::va(4096)));
        assert_eq!(Location::from_key("nonsense"), None);
    }

    #[test]
    fn set_and_clear_labels_and_notes() {
        let mut annotations = Annotations::default();
        let location = Location::va(0x1000);
        assert!(annotations.set_label(location, "main"));
        assert!(!annotations.set_label(location, "main"));
        assert_eq!(annotations.label(location), Some("main"));
        assert!(annotations.set_label(location, "  "));
        assert_eq!(annotations.label(location), None);

        assert!(annotations.set_note(location, "entry point"));
        assert_eq!(annotations.note(location), Some("entry point"));
        assert!(annotations.set_note(location, ""));
        assert!(annotations.is_empty());
    }

    #[test]
    fn tags_are_location_scoped_and_deduplicated() {
        let mut annotations = Annotations::default();
        let string = Location::offset(0x1f);
        let code = Location::va(0x401000);

        assert!(annotations.add_tag(string, "config"));
        assert!(annotations.add_tag(string, "user"));
        assert!(!annotations.add_tag(string, "CONFIG"));
        assert!(!annotations.add_tag(string, "  "));
        assert_eq!(annotations.tags(string), ["config", "user"]);
        assert!(annotations.tags(code).is_empty());

        assert!(annotations.add_tag(code, "entry"));
        assert_eq!(annotations.tags(code), ["entry"]);

        assert!(annotations.remove_tag(string, "CONFIG"));
        assert_eq!(annotations.tags(string), ["user"]);
        assert!(!annotations.remove_tag(string, "missing"));

        assert!(annotations.set_tags(
            string,
            &["  one  ".to_string(), "two".into(), "ONE".into(), "".into()]
        ));
        assert_eq!(annotations.tags(string), ["one", "two"]);
        assert!(annotations.set_tags(string, &[]));
        assert!(annotations.tags(string).is_empty());
        assert!(!annotations.is_empty());
    }

    #[test]
    fn virtual_labels_only_lists_address_locations() {
        let mut annotations = Annotations::default();
        annotations.set_label(Location::va(0x401000), "main");
        annotations.set_label(Location::offset(0x1f), "string_1f");
        let labels: Vec<(u64, &str)> = annotations.virtual_labels().collect();
        assert_eq!(labels, [(0x401000, "main")]);
    }

    #[test]
    fn save_and_load_round_trip() {
        let dir = std::env::temp_dir().join(format!(
            "binox-annotations-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("binary");
        let mut annotations = Annotations::default();
        annotations.set_label(Location::va(0x401000), "start");
        annotations.set_note(Location::va(0x401010), "parses the header");
        annotations.add_tag(Location::offset(0x1f), "config");
        annotations.save(&file).unwrap();

        let loaded = Annotations::load(&file);
        assert_eq!(loaded, annotations);
        assert!(Annotations::sidecar_path(&file).exists());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn legacy_sidecar_keys_are_virtual_addresses() {
        let json = r#"{"labels":{"4096":"main"},"notes":{"4112":"entry"}}"#;
        let annotations: Annotations = serde_json::from_str(json).unwrap();
        assert_eq!(annotations.label(Location::va(4096)), Some("main"));
        assert_eq!(annotations.note(Location::va(4112)), Some("entry"));
        assert!(annotations.tags(Location::va(4096)).is_empty());
    }

    #[test]
    fn missing_sidecar_loads_empty() {
        let loaded = Annotations::load(Path::new("/tmp/does-not-exist-xyz"));
        assert!(loaded.is_empty());
    }
    #[test]
    fn project_fingerprint_matches_and_detects_modified_binary() {
        let dir = std::env::temp_dir().join(format!(
            "binox-project-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let binary = dir.join("target.bin");
        std::fs::write(&binary, b"original bytes").unwrap();

        let mut annotations = Annotations::default();
        annotations.set_label(Location::va(0x1000), "entry");
        annotations.set_note(Location::va(0x1004), "important");
        annotations.add_tag(Location::offset(4), "config");
        annotations.set_function_start(0x1000, true);
        annotations.set_interpretations(crate::interpretations::SavedInterpretations {
            active: Some(3),
            items: vec![crate::interpretations::SavedInterpretation {
                id: 3,
                label: "Thumb view".into(),
                arch: "Thumb".into(),
                execution_state: "thumb".into(),
                entry: 0x1000,
                range_start: 0x1000,
                range_len: 8,
                arm_push_pop_aliases: true,
            }],
        });
        annotations.set_fingerprint(crate::project::fingerprint_bytes(b"stale"));
        annotations.save(&binary).unwrap();

        // save() refreshed the fingerprint from the actual binary.
        let (loaded, status) = Annotations::load_checked(&binary);
        assert!(matches!(status, ProjectStatus::Matched { .. }), "{status:?}");
        assert_eq!(loaded.label(Location::va(0x1000)), Some("entry"));
        assert_eq!(loaded.note(Location::va(0x1004)), Some("important"));
        assert_eq!(loaded.tags(Location::offset(4)), ["config"]);
        assert!(loaded.is_function_start(0x1000));
        assert_eq!(
            loaded.interpretations(),
            annotations.interpretations()
        );
        assert_eq!(loaded.interpretation_count(), 1);
        assert_eq!(
            loaded.fingerprint(),
            Some(&crate::project::fingerprint_bytes(b"original bytes"))
        );
        let sidecar_json: Value = serde_json::from_str(
            &std::fs::read_to_string(Annotations::sidecar_path(&binary)).unwrap(),
        )
        .unwrap();
        assert_eq!(sidecar_json["fingerprint"]["algorithm"], "sha256");
        assert_eq!(sidecar_json["fingerprint"]["size"], 14);

        // Changing the binary invalidates the project; stale data is withheld.
        std::fs::write(&binary, b"modified bytes").unwrap();
        let (stale, status) = Annotations::load_checked(&binary);
        assert!(status.is_mismatch(), "{status:?}");
        assert!(!status.applied());
        assert!(stale.is_empty());
        assert_eq!(stale.label(Location::va(0x1000)), None);
        assert_eq!(stale.function_starts().count(), 0);
        assert!(Annotations::load(&binary).is_empty());
        assert!(status.warning().unwrap().contains("different binary"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_sidecar_without_fingerprint_is_accepted_as_legacy() {
        let dir = std::env::temp_dir().join(format!(
            "binox-legacy-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let binary = dir.join("legacy.bin");
        std::fs::write(&binary, [1u8, 2, 3]).unwrap();
        std::fs::write(
            Annotations::sidecar_path(&binary),
            r#"{"labels":{"4096":"legacy"}}"#,
        )
        .unwrap();
        let (loaded, status) = Annotations::load_checked(&binary);
        assert_eq!(status, ProjectStatus::Legacy);
        assert!(status.applied());
        assert_eq!(loaded.label(Location::va(4096)), Some("legacy"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn structure_definitions_round_trip_in_sidecar() {
        let mut annotations = Annotations::default();
        let defs = crate::structures::parse_structure_json(
            r#"{"name":"Header","fields":[{"name":"magic","type":"u32"}]}"#,
        )
        .unwrap();
        assert!(annotations.set_structure(&defs[0]));
        assert!(!annotations.set_structure(&defs[0]));
        assert_eq!(annotations.structure_defs().unwrap(), defs);
        assert!(annotations.structure_def("Header").unwrap().is_some());
        assert!(annotations.structure_def("Missing").unwrap().is_none());
        let json = serde_json::to_string(&annotations).unwrap();
        assert!(json.contains("structures"));
        let mut round: Annotations = serde_json::from_str(&json).unwrap();
        assert_eq!(round, annotations);
        assert!(round.remove_structure("Header"));
        assert!(!round.remove_structure("Header"));
        assert!(round.structure_defs().unwrap().is_empty());
    }

    #[test]
    fn user_function_starts_round_trip_with_annotations() {
        let mut annotations = Annotations::default();
        assert!(annotations.set_function_start(0x401000, true));
        assert!(!annotations.set_function_start(0x401000, true));
        assert!(annotations.is_function_start(0x401000));
        assert_eq!(annotations.function_starts().collect::<Vec<_>>(), [0x401000]);
        let json = serde_json::to_string(&annotations).unwrap();
        assert!(json.contains("function_starts"));
        let round: Annotations = serde_json::from_str(&json).unwrap();
        assert_eq!(round, annotations);
        assert!(annotations.set_function_start(0x401000, false));
        assert!(!annotations.is_function_start(0x401000));
    }

}
