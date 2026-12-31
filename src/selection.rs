//! Unified document location and selection model shared by every view.
//!
//! Selections are expressed in explicit address spaces rather than bare
//! integers, so a virtual address, an image-relative address, a file offset
//! and a managed method offset can never be confused. A single primary
//! location drives navigation, while additional ranges and highlights let
//! views publish search hits, references and cross-view selections without
//! replacing one another.
//!
//! [`SelectionState`] is a pure value model. The reactive publish/subscribe
//! side lives on [`crate::document::Document`], which stores one state and a
//! monotonic revision observed by every panel.

use std::sync::atomic::{AtomicU64, Ordering};

/// Explicit address spaces used by selections and cross-view navigation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AddressSpace {
    /// Virtual address in the loaded image.
    Virtual,
    /// Relative virtual address (image base subtracted).
    #[allow(dead_code)]
    Rva,
    /// Offset from the start of the document file.
    FileOffset,
    /// Offset inside a managed method body (CLR/JVM bytecode).
    MethodOffset,
}

#[allow(dead_code)]
impl AddressSpace {
    pub const ALL: [AddressSpace; 4] = [
        AddressSpace::Virtual,
        AddressSpace::Rva,
        AddressSpace::FileOffset,
        AddressSpace::MethodOffset,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            AddressSpace::Virtual => "VA",
            AddressSpace::Rva => "RVA",
            AddressSpace::FileOffset => "file offset",
            AddressSpace::MethodOffset => "method offset",
        }
    }

    /// Short stable prefix used in textual keys (`va:0x401000`).
    pub const fn prefix(self) -> &'static str {
        match self {
            AddressSpace::Virtual => "va",
            AddressSpace::Rva => "rva",
            AddressSpace::FileOffset => "off",
            AddressSpace::MethodOffset => "method",
        }
    }

    pub fn parse_prefix(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "va" | "v" | "virtual" => Some(AddressSpace::Virtual),
            "rva" | "r" => Some(AddressSpace::Rva),
            "off" | "offset" | "file" | "f" => Some(AddressSpace::FileOffset),
            "method" | "method-offset" | "il" => Some(AddressSpace::MethodOffset),
            _ => None,
        }
    }
}

/// One location in a specific address space.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DocumentLocation {
    pub space: AddressSpace,
    pub value: u64,
}

#[allow(dead_code)]
impl DocumentLocation {
    pub const fn new(space: AddressSpace, value: u64) -> Self {
        Self { space, value }
    }

    pub const fn virtual_address(value: u64) -> Self {
        Self::new(AddressSpace::Virtual, value)
    }

    pub const fn rva(value: u64) -> Self {
        Self::new(AddressSpace::Rva, value)
    }

    pub const fn file_offset(value: u64) -> Self {
        Self::new(AddressSpace::FileOffset, value)
    }

    pub const fn method_offset(value: u64) -> Self {
        Self::new(AddressSpace::MethodOffset, value)
    }

    pub fn key(self) -> String {
        format!("{}:0x{:x}", self.space.prefix(), self.value)
    }

    pub fn parse(text: &str) -> Option<Self> {
        let (prefix, number) = text.trim().split_once(':')?;
        let space = AddressSpace::parse_prefix(prefix)?;
        Some(Self::new(space, parse_number(number)?))
    }
}

#[allow(dead_code)]
fn parse_number(text: &str) -> Option<u64> {
    let text = text.trim();
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        text.parse().ok()
    }
}

/// A contiguous byte range in one address space.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SelectionRange {
    pub space: AddressSpace,
    pub start: u64,
    pub len: u64,
}

impl SelectionRange {
    pub const fn new(space: AddressSpace, start: u64, len: u64) -> Self {
        Self { space, start, len }
    }

    pub const fn point(location: DocumentLocation) -> Self {
        Self::new(location.space, location.value, 0)
    }

    pub fn end(self) -> u64 {
        self.start.saturating_add(self.len)
    }

    #[allow(dead_code)]
    pub fn contains(self, location: DocumentLocation) -> bool {
        location.space == self.space
            && location.value >= self.start
            && location.value < self.end()
    }

    #[allow(dead_code)]
    pub fn overlaps(self, other: Self) -> bool {
        self.space == other.space
            && self.start < other.end()
            && other.start < self.end()
    }
}

/// Why a range is highlighted. Views use this to differentiate the active
/// selection from references, search hits and externally published ranges.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HighlightKind {
    Selection,
    #[allow(dead_code)]
    Reference,
    #[allow(dead_code)]
    Search,
    #[allow(dead_code)]
    External,
}

/// One highlighted range plus the panel that published it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Highlight {
    pub range: SelectionRange,
    pub kind: HighlightKind,
    pub source: u64,
}

impl Highlight {
    pub const fn new(range: SelectionRange, kind: HighlightKind, source: u64) -> Self {
        Self { range, kind, source }
    }
}

/// Shared selection state for one document.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SelectionState {
    pub primary: Option<DocumentLocation>,
    pub ranges: Vec<SelectionRange>,
    pub highlights: Vec<Highlight>,
}

#[allow(dead_code)]
impl SelectionState {
    pub fn clear(&mut self) {
        self.primary = None;
        self.ranges.clear();
        self.highlights.clear();
    }

    /// Set the primary location without discarding existing highlights.
    pub fn set_primary(&mut self, location: DocumentLocation) {
        self.primary = Some(location);
    }

    /// Replace the primary selection with one range (normally length > 0).
    pub fn select_range(&mut self, range: SelectionRange, source: u64) {
        self.primary = Some(DocumentLocation::new(range.space, range.start));
        self.ranges.clear();
        self.ranges.push(range);
        self.highlights.retain(|highlight| highlight.kind != HighlightKind::Selection);
        self.highlights.push(Highlight::new(
            range,
            HighlightKind::Selection,
            source,
        ));
    }

    /// Set a single point selection with no byte range.
    pub fn select_point(&mut self, location: DocumentLocation, source: u64) {
        self.primary = Some(location);
        self.ranges.clear();
        self.highlights.retain(|highlight| highlight.kind != HighlightKind::Selection);
        self.highlights.push(Highlight::new(
            SelectionRange::point(location),
            HighlightKind::Selection,
            source,
        ));
    }

    /// Add a range without removing the primary selection or other ranges.
    pub fn add_range(&mut self, range: SelectionRange) {
        if !self.ranges.contains(&range) {
            self.ranges.push(range);
        }
    }

    /// Add a highlight, replacing an identical range/source pair.
    pub fn add_highlight(&mut self, highlight: Highlight) {
        if !self.highlights.contains(&highlight) {
            self.highlights.push(highlight);
        }
    }

    pub fn remove_highlights_from(&mut self, source: u64) {
        self.highlights.retain(|highlight| highlight.source != source);
    }

    /// Every range and highlighted range in a target address space after
    /// applying a caller-supplied conversion function.
    pub fn ranges_in(
        &self,
        target: AddressSpace,
        convert: impl Fn(SelectionRange, AddressSpace) -> Option<SelectionRange>,
    ) -> Vec<SelectionRange> {
        let mut out = Vec::new();
        for range in self
            .ranges
            .iter()
            .copied()
            .chain(self.highlights.iter().map(|highlight| highlight.range))
        {
            let Some(converted) = convert(range, target) else {
                continue;
            };
            if converted.space == target && !out.contains(&converted) {
                out.push(converted);
            }
        }
        out
    }

    pub fn is_empty(&self) -> bool {
        self.primary.is_none() && self.ranges.is_empty() && self.highlights.is_empty()
    }
}

/// Process-wide panel identifier used to attribute published selections.
impl DocumentLocation {
    /// Convert a common-model address into an explicit selection location.
    pub fn from_model_address(address: inst_model::Address) -> Self {
        match address {
            inst_model::Address::Virtual(value) => Self::virtual_address(value),
            inst_model::Address::FileOffset(value) => Self::file_offset(value),
            inst_model::Address::MethodOffset(value) => Self::method_offset(value as u64),
        }
    }
}

pub fn next_selection_source() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locations_keep_address_spaces_distinct() {
        let va = DocumentLocation::virtual_address(0x401000);
        let off = DocumentLocation::file_offset(0x401000);
        assert_ne!(va, off);
        assert_eq!(va.key(), "va:0x401000");
        assert_eq!(off.key(), "off:0x401000");
        assert_eq!(DocumentLocation::parse("rva:0x1000"), Some(DocumentLocation::rva(0x1000)));
        assert_eq!(
            DocumentLocation::parse("method:0x2a"),
            Some(DocumentLocation::method_offset(0x2a))
        );
        assert_eq!(DocumentLocation::parse("401000"), None);
    }

    #[test]
    fn ranges_support_individual_and_multiple_highlights() {
        let mut state = SelectionState::default();
        state.select_point(DocumentLocation::file_offset(0x10), 1);
        assert_eq!(state.ranges.len(), 0);
        assert_eq!(state.highlights.len(), 1);
        assert_eq!(state.highlights[0].kind, HighlightKind::Selection);

        let range = SelectionRange::new(AddressSpace::FileOffset, 0x20, 0x10);
        state.select_range(range, 1);
        state.add_range(SelectionRange::new(AddressSpace::Virtual, 0x401020, 4));
        state.add_highlight(Highlight::new(
            SelectionRange::new(AddressSpace::FileOffset, 0x24, 2),
            HighlightKind::Reference,
            2,
        ));
        state.add_highlight(Highlight::new(
            SelectionRange::new(AddressSpace::FileOffset, 0x24, 2),
            HighlightKind::Reference,
            2,
        ));
        assert_eq!(state.primary, Some(DocumentLocation::file_offset(0x20)));
        assert_eq!(state.ranges.len(), 2);
        assert_eq!(state.highlights.len(), 2);
        assert!(range.contains(DocumentLocation::file_offset(0x2f)));
        assert!(!range.contains(DocumentLocation::file_offset(0x30)));
        assert!(!range.contains(DocumentLocation::virtual_address(0x20)));
        assert!(!range.overlaps(SelectionRange::new(
            AddressSpace::Virtual,
            0x20,
            1
        )));
    }

    #[test]
    fn conversions_preserve_ranges_in_requested_space() {
        let state = SelectionState {
            primary: Some(DocumentLocation::file_offset(0x10)),
            ranges: vec![SelectionRange::new(AddressSpace::FileOffset, 0x10, 4)],
            highlights: vec![Highlight::new(
                SelectionRange::new(AddressSpace::Virtual, 0x401010, 4),
                HighlightKind::Reference,
                9,
            )],
        };
        let voffs = state.ranges_in(AddressSpace::FileOffset, |range, target| {
            Some(SelectionRange::new(target, range.start, range.len))
        });
        assert_eq!(voffs.len(), 2);
        let vas = state.ranges_in(AddressSpace::Virtual, |range, target| match range.space {
            AddressSpace::Virtual => Some(range),
            AddressSpace::FileOffset => Some(SelectionRange::new(
                target,
                range.start + 0x400000,
                range.len,
            )),
            _ => None,
        });
        assert_eq!(vas.len(), 2);
        assert!(vas.contains(&SelectionRange::new(AddressSpace::Virtual, 0x401010, 4)));
    }

    #[test]
    fn clearing_and_source_removal() {
        let mut state = SelectionState::default();
        state.select_range(
            SelectionRange::new(AddressSpace::FileOffset, 0, 4),
            7,
        );
        state.add_highlight(Highlight::new(
            SelectionRange::new(AddressSpace::FileOffset, 8, 1),
            HighlightKind::External,
            7,
        ));
        state.add_highlight(Highlight::new(
            SelectionRange::new(AddressSpace::FileOffset, 9, 1),
            HighlightKind::External,
            8,
        ));
        state.remove_highlights_from(7);
        assert_eq!(state.highlights.len(), 1);
        assert_eq!(state.highlights[0].source, 8);
        state.clear();
        assert!(state.is_empty());
    }
}
