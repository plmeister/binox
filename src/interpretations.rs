//! Multiple decode interpretations over the same document region.
//!
//! A single byte range can be decoded in more than one way: as ARM and as
//! Thumb, or from different entry points inside the same region. Each
//! [`Interpretation`] owns its architecture, mode, entry address and decoded
//! instructions. Interpretations never overwrite one another: every one is
//! retained by id, can be navigated, and derives its own control-flow graph
//! from its own instruction stream.

use serde::{Deserialize, Serialize};

use crate::disasm::{self, Arch, DisasmOptions, InstructionExt};
use crate::disasm::listing::ListingRow;
use inst_analysis::Cfg;
use inst_model::{ExecutionState, Instruction};

/// Maximum instructions decoded for one interpretation.
pub const MAX_INTERPRETATION_INSTRUCTIONS: usize = 50_000;

/// One complete decoding of a byte range from a chosen entry point.
#[derive(Clone, Debug)]
pub struct Interpretation {
    pub id: u64,
    /// Human-readable name shown in navigation/UI.
    pub label: String,
    pub arch: Arch,
    /// Initial execution state used to decode this interpretation. For ARM
    /// and Thumb this can differ from `arch` to preserve alternative views of
    /// the same bytes (for example ARM bytes also decoded as Thumb).
    pub execution_state: ExecutionState,
    /// Address where decoding begins (may be inside `range_start..range_end`).
    pub entry: u64,
    /// Start address of the source byte range.
    pub range_start: u64,
    /// Length in bytes of the source range.
    pub range_len: u64,
    pub options: DisasmOptions,
    /// Decoded instructions for this interpretation, in address order.
    pub instructions: Vec<Instruction>,
    /// Decode failure, when the range could not be decoded at all.
    #[allow(dead_code)]
    pub error: Option<String>,
}

impl Interpretation {
    /// Decode `bytes` mapped at `range_start`, starting at `entry`.
    pub fn decode(
        id: u64,
        label: Option<String>,
        arch: Arch,
        range_start: u64,
        bytes: &[u8],
        entry: u64,
        options: DisasmOptions,
    ) -> Self {
        let state = match arch {
            Arch::Arm => ExecutionState::Arm,
            Arch::Thumb => ExecutionState::Thumb,
            _ => ExecutionState::Unknown,
        };
        Self::decode_with_state(
            id,
            label,
            arch,
            range_start,
            bytes,
            entry,
            options,
            state,
        )
    }

    /// Decode `bytes` mapped at `range_start` from `entry` in an explicit
    /// initial execution state.
    pub fn decode_with_state(
        id: u64,
        label: Option<String>,
        arch: Arch,
        range_start: u64,
        bytes: &[u8],
        entry: u64,
        options: DisasmOptions,
        execution_state: ExecutionState,
    ) -> Self {
        let offset = entry.saturating_sub(range_start);
        let slice = usize::try_from(offset)
            .ok()
            .filter(|offset| *offset <= bytes.len())
            .map(|offset| &bytes[offset..])
            .unwrap_or(&[]);
        let state_label = match execution_state {
            ExecutionState::Arm => " / ARM",
            ExecutionState::Thumb => " / Thumb",
            ExecutionState::Unknown => "",
        };
        let label = label.unwrap_or_else(|| {
            format!(
                "{}{} @ {:#x}",
                arch.label(),
                state_label,
                entry
            )
        });
        let (instructions, error) = if slice.is_empty() {
            (Vec::new(), None)
        } else {
            match disasm::disassemble_with_state(
                arch,
                slice,
                entry,
                execution_state,
                MAX_INTERPRETATION_INSTRUCTIONS,
                options,
            ) {
                Ok(instructions) => (instructions, None),
                Err(err) => (Vec::new(), Some(err)),
            }
        };
        Self {
            id,
            label,
            arch,
            execution_state,
            entry,
            range_start,
            range_len: bytes.len() as u64,
            options,
            instructions,
            error,
        }
    }

    /// End address of the byte range this interpretation was created over.
    #[allow(dead_code)]
    pub fn range_end(&self) -> u64 {
        self.range_start.saturating_add(self.range_len)
    }

    /// True when any instruction of this interpretation covers `address`.
    #[allow(dead_code)]
    pub fn covers_address(&self, address: u64) -> bool {
        self.instructions.iter().any(|instruction| {
            let start = instruction.address_u64();
            address >= start && address < start.saturating_add(instruction.size as u64)
        })
    }

    /// The instruction covering `address`, if any.
    #[allow(dead_code)]
    pub fn instruction_at(&self, address: u64) -> Option<&Instruction> {
        self.instructions.iter().find(|instruction| {
            let start = instruction.address_u64();
            address >= start && address < start.saturating_add(instruction.size as u64)
        })
    }

    /// True when any instruction byte range overlaps `[address, address + len)`.
    pub fn overlaps_range(&self, address: u64, len: u64) -> bool {
        let end = address.saturating_add(len.max(1));
        self.instructions.iter().any(|instruction| {
            let start = instruction.address_u64();
            let insn_end = start.saturating_add(instruction.size as u64);
            start < end && address < insn_end
        })
    }

    /// True when this interpretation decodes the same source range as `other`.
    #[allow(dead_code)]
    pub fn same_region(&self, other: &Self) -> bool {
        self.range_start == other.range_start && self.range_len == other.range_len
    }

    /// Control-flow graph derived from this interpretation's own instructions.
    #[allow(dead_code)]
    pub fn cfg(&self) -> Cfg {
        inst_analysis::build_cfg(&self.instructions)
    }

    /// Listing rows for this interpretation, with annotations/symbol labels
    /// resolved for the interpretation's addresses.
    #[allow(dead_code)]
    pub fn listing_rows(
        &self,
        bytes: &[u8],
        annotations: &crate::annotations::Annotations,
        symbols: &[crate::binary::Symbol],
    ) -> Result<Vec<ListingRow>, String> {
        let offset = self.entry.saturating_sub(self.range_start);
        let start = usize::try_from(offset).unwrap_or(bytes.len()).min(bytes.len());
        let listing = crate::disasm::listing::build_with_symbols_and_options(
            self.arch,
            &bytes[start..],
            self.entry,
            MAX_INTERPRETATION_INSTRUCTIONS,
            annotations,
            symbols,
            self.options,
        )?;
        Ok(listing.rows)
    }
}

/// Serializable description of one interpretation, persisted in the project
/// sidecar. Bytes are not stored: on restore the ranges are re-read from the
/// binary after its fingerprint has been verified.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedInterpretation {
    pub id: u64,
    pub label: String,
    /// Architecture CLI/display name (`ARM`, `x86-64`, ...).
    pub arch: String,
    /// `unknown`, `arm` or `thumb`.
    #[serde(default = "default_execution_state")]
    pub execution_state: String,
    pub entry: u64,
    pub range_start: u64,
    pub range_len: u64,
    #[serde(default = "default_true")]
    pub arm_push_pop_aliases: bool,
}

fn default_execution_state() -> String {
    "unknown".to_string()
}

fn default_true() -> bool {
    true
}

/// Saved interpretation collection including the active selection.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedInterpretations {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<SavedInterpretation>,
}

impl SavedInterpretations {
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

fn state_name(state: ExecutionState) -> &'static str {
    match state {
        ExecutionState::Unknown => "unknown",
        ExecutionState::Arm => "arm",
        ExecutionState::Thumb => "thumb",
    }
}

fn parse_state(raw: &str) -> ExecutionState {
    match raw.trim().to_ascii_lowercase().as_str() {
        "arm" | "a32" => ExecutionState::Arm,
        "thumb" | "t32" => ExecutionState::Thumb,
        _ => ExecutionState::Unknown,
    }
}

/// Ordered collection of competing interpretations for one document.
#[derive(Clone, Debug, Default)]
pub struct InterpretationSet {
    next_id: u64,
    interpretations: Vec<Interpretation>,
    active: Option<u64>,
}

impl InterpretationSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.interpretations.len()
    }

    pub fn is_empty(&self) -> bool {
        self.interpretations.is_empty()
    }

    #[allow(dead_code)]
    pub fn iter(&self) -> impl Iterator<Item = &Interpretation> {
        self.interpretations.iter()
    }

    pub fn get(&self, id: u64) -> Option<&Interpretation> {
        self.interpretations
            .iter()
            .find(|interpretation| interpretation.id == id)
    }

    #[allow(dead_code)]
    pub fn active_id(&self) -> Option<u64> {
        self.active
    }

    #[allow(dead_code)]
    pub fn active(&self) -> Option<&Interpretation> {
        self.active.and_then(|id| self.get(id))
    }

    /// Add an interpretation for `bytes` mapped at `range_start`, decoding
    /// from `entry`. Competing interpretations are always preserved; the new
    /// one becomes active.
    #[allow(dead_code)]
    pub fn add(
        &mut self,
        arch: Arch,
        range_start: u64,
        bytes: &[u8],
        entry: u64,
        options: DisasmOptions,
    ) -> u64 {
        self.add_with_label(arch, range_start, bytes, entry, options, None)
    }

    pub fn add_with_label(
        &mut self,
        arch: Arch,
        range_start: u64,
        bytes: &[u8],
        entry: u64,
        options: DisasmOptions,
        label: Option<String>,
    ) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        let interpretation =
            Interpretation::decode(id, label, arch, range_start, bytes, entry, options);
        self.interpretations.push(interpretation);
        self.active = Some(id);
        id
    }

    /// Add an interpretation with an explicit initial execution state.
    /// Alternative ARM/Thumb views of the same bytes remain distinct entries.
    #[allow(dead_code)]
    pub fn add_with_state(
        &mut self,
        arch: Arch,
        range_start: u64,
        bytes: &[u8],
        entry: u64,
        execution_state: ExecutionState,
        options: DisasmOptions,
        label: Option<String>,
    ) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        let interpretation = Interpretation::decode_with_state(
            id,
            label,
            arch,
            range_start,
            bytes,
            entry,
            options,
            execution_state,
        );
        self.interpretations.push(interpretation);
        self.active = Some(id);
        id
    }

    #[allow(dead_code)]
    pub fn set_active(&mut self, id: u64) -> bool {
        if self.get(id).is_some() {
            self.active = Some(id);
            true
        } else {
            false
        }
    }

    /// Move to the next interpretation, wrapping around.
    pub fn select_next(&mut self) -> Option<u64> {
        if self.interpretations.is_empty() {
            return None;
        }
        let current = self
            .active
            .and_then(|id| self.interpretations.iter().position(|i| i.id == id));
        let next = match current {
            Some(index) => (index + 1) % self.interpretations.len(),
            None => 0,
        };
        let id = self.interpretations[next].id;
        self.active = Some(id);
        Some(id)
    }

    /// Move to the previous interpretation, wrapping around.
    pub fn select_previous(&mut self) -> Option<u64> {
        if self.interpretations.is_empty() {
            return None;
        }
        let current = self
            .active
            .and_then(|id| self.interpretations.iter().position(|i| i.id == id));
        let previous = match current {
            Some(index) => (index + self.interpretations.len() - 1) % self.interpretations.len(),
            None => self.interpretations.len() - 1,
        };
        let id = self.interpretations[previous].id;
        self.active = Some(id);
        Some(id)
    }

    /// Interpretations whose decoded instructions overlap `[address, len)`.
    #[allow(dead_code)]
    pub fn overlapping(&self, address: u64, len: u64) -> Vec<&Interpretation> {
        self.interpretations
            .iter()
            .filter(|interpretation| interpretation.overlaps_range(address, len))
            .collect()
    }

    /// True when an interpretation other than `active_id` decodes overlapping
    /// bytes for `[address, len)`.
    pub fn has_alternative_overlap(&self, active_id: Option<u64>, address: u64, len: u64) -> bool {
        self.interpretations.iter().any(|interpretation| {
            Some(interpretation.id) != active_id
                && interpretation.overlaps_range(address, len)
        })
    }

    /// Serializable snapshot for the project sidecar.
    pub fn snapshot(&self) -> SavedInterpretations {
        SavedInterpretations {
            active: self.active,
            items: self
                .interpretations
                .iter()
                .map(|interpretation| SavedInterpretation {
                    id: interpretation.id,
                    label: interpretation.label.clone(),
                    arch: interpretation.arch.label().to_string(),
                    execution_state: state_name(interpretation.execution_state).to_string(),
                    entry: interpretation.entry,
                    range_start: interpretation.range_start,
                    range_len: interpretation.range_len,
                    arm_push_pop_aliases: interpretation.options.arm_push_pop_aliases,
                })
                .collect(),
        }
    }

    /// Restore saved interpretations from `saved`, using `source[i]` as the
    /// bytes for item `i`. Missing/invalid entries are skipped; returns the
    /// number restored.
    pub fn restore(
        &mut self,
        saved: &SavedInterpretations,
        source: &[Option<Vec<u8>>],
    ) -> usize {
        self.clear();
        let mut max_id: Option<u64> = None;
        for (item, bytes) in saved.items.iter().zip(source.iter()) {
            let Some(arch) = Arch::parse(&item.arch) else {
                continue;
            };
            let Some(bytes) = bytes.as_deref() else {
                continue;
            };
            if self.get(item.id).is_some() {
                continue;
            }
            let options = DisasmOptions {
                arm_push_pop_aliases: item.arm_push_pop_aliases,
            };
            let interpretation = Interpretation::decode_with_state(
                item.id,
                Some(item.label.clone()),
                arch,
                item.range_start,
                bytes,
                item.entry,
                options,
                parse_state(&item.execution_state),
            );
            max_id = Some(max_id.map_or(item.id, |current| current.max(item.id)));
            self.interpretations.push(interpretation);
        }
        self.next_id = max_id.map_or(0, |id| id + 1);
        self.active = saved
            .active
            .filter(|id| self.get(*id).is_some())
            .or_else(|| self.interpretations.last().map(|interpretation| interpretation.id));
        self.interpretations.len()
    }

    pub fn clear(&mut self) {
        self.interpretations.clear();
        self.active = None;
        self.next_id = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_interpretations_round_trip_and_restore_decoded_instructions() {
        let bytes = vec![0x01, 0x00, 0xA0, 0xE3, 0x1E, 0xFF, 0x2F, 0xE1];
        let options = DisasmOptions {
            arm_push_pop_aliases: false,
        };
        let mut set = InterpretationSet::new();
        let arm = set.add_with_state(
            Arch::Arm,
            0x1000,
            &bytes,
            0x1000,
            ExecutionState::Arm,
            options,
            Some("ARM view".into()),
        );
        let thumb = set.add_with_state(
            Arch::Thumb,
            0x1000,
            &bytes,
            0x1002,
            ExecutionState::Thumb,
            options,
            Some("Thumb view".into()),
        );
        set.set_active(arm);
        let saved = set.snapshot();
        assert_eq!(saved.items.len(), 2);
        assert_eq!(saved.active, Some(arm));
        let json = serde_json::to_string(&saved).unwrap();
        let parsed: SavedInterpretations = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, saved);

        let source = vec![Some(bytes.clone()), Some(bytes.clone())];
        let mut restored = InterpretationSet::new();
        assert_eq!(restored.restore(&parsed, &source), 2);
        assert_eq!(restored.active_id(), Some(arm));
        assert_eq!(restored.len(), 2);
        assert_eq!(restored.snapshot(), saved);
        assert_eq!(restored.get(arm).unwrap().label, "ARM view");
        assert_eq!(
            restored.get(arm).unwrap().instructions.len(),
            set.get(arm).unwrap().instructions.len()
        );
        assert_eq!(
            restored.get(thumb).unwrap().entry,
            set.get(thumb).unwrap().entry
        );
        assert!(!restored.get(arm).unwrap().options.arm_push_pop_aliases);

        // A missing source range skips that entry without panicking.
        let mut partial = InterpretationSet::new();
        assert_eq!(partial.restore(&parsed, &[Some(bytes), None]), 1);
    }

    #[test]
    fn same_bytes_decode_as_arm_and_thumb_without_overwriting() {
        // ARM: mov r0, #1; bx lr -> 01 00 A0 E3 1E FF 2F E1
        // thumb: movs r0, #1; bx lr -> 01 20 70 47
        // Use a shared byte pattern containing both: pick 4 bytes that decode
        // in both modes (A32 and T32).
        let bytes = [0x01, 0x00, 0xA0, 0xE3, 0x1E, 0xFF, 0x2F, 0xE1];
        let options = DisasmOptions::default();
        let mut set = InterpretationSet::new();
        let arm = set.add(Arch::Arm, 0x1000, &bytes, 0x1000, options);
        let thumb = set.add(Arch::Thumb, 0x1000, &bytes, 0x1000, options);

        assert_eq!(set.len(), 2);
        assert_ne!(arm, thumb);
        assert_eq!(set.active_id(), Some(thumb));
        assert_eq!(set.get(arm).unwrap().arch, Arch::Arm);
        assert_eq!(set.get(thumb).unwrap().arch, Arch::Thumb);

        let arm_interp = set.get(arm).unwrap();
        let thumb_interp = set.get(thumb).unwrap();
        assert!(!arm_interp.instructions.is_empty());
        assert!(!thumb_interp.instructions.is_empty());
        // ARM instructions are 4 bytes; Thumb ones are 2 or 4.
        assert!(arm_interp.instructions.iter().all(|i| i.size == 4));
        assert!(thumb_interp.instructions.iter().any(|i| i.size == 2));
        assert_ne!(
            arm_interp
                .instructions
                .iter()
                .map(InstructionExt::text)
                .collect::<Vec<_>>(),
            thumb_interp
                .instructions
                .iter()
                .map(InstructionExt::text)
                .collect::<Vec<_>>()
        );

        // Both cover the same byte range; selecting one keeps the other.
        assert!(arm_interp.same_region(thumb_interp));
        assert!(set.has_alternative_overlap(Some(arm), 0x1000, 4));
        assert!(set.has_alternative_overlap(Some(thumb), 0x1000, 4));
        assert!(!set.has_alternative_overlap(Some(arm), 0x9000, 4));

        // Navigation cycles through both interpretations.
        assert_eq!(set.select_next(), Some(arm));
        assert_eq!(set.select_next(), Some(thumb));
        assert_eq!(set.select_previous(), Some(arm));
        assert!(set.set_active(thumb));
    }

    #[test]
    fn add_with_state_keeps_alternative_arm_and_thumb_views_of_same_bytes() {
        // ARM: mov r0, #1; bx lr
        let bytes = [0x01, 0x00, 0xA0, 0xE3, 0x1E, 0xFF, 0x2F, 0xE1];
        let options = DisasmOptions::default();
        let mut set = InterpretationSet::new();
        let arm = set.add_with_state(
            Arch::Arm,
            0x1000,
            &bytes,
            0x1000,
            ExecutionState::Arm,
            options,
            Some("ARM view".into()),
        );
        let thumb = set.add_with_state(
            Arch::Arm,
            0x1000,
            &bytes,
            0x1000,
            ExecutionState::Thumb,
            options,
            Some("Thumb view".into()),
        );
        assert_eq!(set.len(), 2);
        assert_eq!(set.get(arm).unwrap().execution_state, ExecutionState::Arm);
        assert_eq!(set.get(thumb).unwrap().execution_state, ExecutionState::Thumb);
        assert!(set.has_alternative_overlap(Some(arm), 0x1000, 4));
        assert!(set.has_alternative_overlap(Some(thumb), 0x1000, 4));
        let arm_insns = &set.get(arm).unwrap().instructions;
        let thumb_insns = &set.get(thumb).unwrap().instructions;
        assert!(arm_insns.iter().all(|i| i.execution_state == ExecutionState::Arm));
        assert!(thumb_insns
            .iter()
            .all(|i| i.execution_state == ExecutionState::Thumb));
        assert!(thumb_insns.iter().any(|i| i.size == 2));
    }

    #[test]
    fn different_entry_points_preserve_distinct_boundaries() {
        // x86-64 bytes chosen so starting at +1 yields different instructions:
        // eb 01 (jmp +1) at 0; 90 (nop); c3 (ret)
        let bytes = [0xEB, 0x01, 0x90, 0xC3];
        let options = DisasmOptions::default();
        let mut set = InterpretationSet::new();
        let from_start = set.add(Arch::X86_64, 0x1000, &bytes, 0x1000, options);
        let from_inside = set.add(Arch::X86_64, 0x1000, &bytes, 0x1002, options);
        let first = set.get(from_start).unwrap();
        let second = set.get(from_inside).unwrap();

        assert_eq!(
            first
                .instructions
                .iter()
                .map(InstructionExt::address_u64)
                .collect::<Vec<_>>(),
            vec![0x1000, 0x1002, 0x1003]
        );
        assert_eq!(
            second
                .instructions
                .iter()
                .map(InstructionExt::address_u64)
                .collect::<Vec<_>>(),
            vec![0x1002, 0x1003]
        );
        assert!(first.covers_address(0x1000));
        assert!(!second.covers_address(0x1000));
        assert!(second.covers_address(0x1002));
        assert!(set.has_alternative_overlap(Some(from_start), 0x1002, 1));
    }

    #[test]
    fn each_interpretation_keeps_its_own_cfg() {
        // ARM: b +8 (to 0x1008); thumb view of same bytes.
        let bytes = [0x02, 0x00, 0x00, 0xEA, 0x00, 0x00, 0xA0, 0xE1, 0x1E, 0xFF, 0x2F, 0xE1];
        let options = DisasmOptions::default();
        let mut set = InterpretationSet::new();
        let arm = set.add(Arch::Arm, 0x1000, &bytes, 0x1000, options);
        let thumb = set.add(Arch::Thumb, 0x1000, &bytes, 0x1000, options);
        let arm_cfg = set.get(arm).unwrap().cfg();
        let thumb_cfg = set.get(thumb).unwrap().cfg();
        assert!(!arm_cfg.blocks.is_empty());
        assert!(!thumb_cfg.blocks.is_empty());
        assert_ne!(
            arm_cfg
                .blocks
                .iter()
                .map(|block| (block.start, block.end))
                .collect::<Vec<_>>(),
            thumb_cfg
                .blocks
                .iter()
                .map(|block| (block.start, block.end))
                .collect::<Vec<_>>()
        );
        // The CFG belongs to the stored interpretation and is deterministic.
        assert_eq!(
            arm_cfg
                .blocks
                .iter()
                .map(|block| (block.start, block.end))
                .collect::<Vec<_>>(),
            set.get(arm)
                .unwrap()
                .cfg()
                .blocks
                .iter()
                .map(|block| (block.start, block.end))
                .collect::<Vec<_>>()
        );
    }
}
