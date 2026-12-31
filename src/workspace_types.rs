//! Hierarchical workspace architecture: types, definitions, and presets.

/// Logical destination for a panel inside a workspace.
///
/// A site is not a physical screen edge: [`WorkspaceDefinition`] maps each
/// site it supports to a [`SiteSlot`], and the host turns that slot into a
/// dock placement. Different workspace types can therefore arrange the same
/// logical sites differently.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DockSite {
    #[allow(dead_code)]
    Primary,
    Navigator,
    Inspector,
    Analysis,
    Output,
}

/// Physical edge a logical [`DockSite`] is assigned to by a workspace preset.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SiteSlot {
    Top,
    Left,
    Right,
    Bottom,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WorkspaceType {
    BinaryOverview,
    Disassembly,
    Comparison,
}

impl WorkspaceType {
    #[allow(dead_code)]
    pub const fn default_title(self) -> &'static str {
        match self {
            Self::BinaryOverview => "Overview",
            Self::Disassembly => "Disassembly",
            Self::Comparison => "Comparison",
        }
    }
}

#[derive(Clone, Debug)]
pub struct WorkspaceDefinition {
    pub workspace_type: WorkspaceType,
    #[allow(dead_code)]
    pub title: &'static str,
    pub primary_panel: &'static str,
    pub default_navigator: Option<&'static str>,
    pub default_inspector: Option<&'static str>,
    pub default_analysis: Option<&'static str>,
    pub default_output: Option<&'static str>,
    pub navigator_slot: SiteSlot,
    pub inspector_slot: SiteSlot,
    pub analysis_slot: SiteSlot,
    pub output_slot: SiteSlot,
}

impl WorkspaceDefinition {
    pub const fn for_type(workspace_type: WorkspaceType) -> Self {
        match workspace_type {
            WorkspaceType::BinaryOverview => Self {
                workspace_type,
                title: "Overview",
                primary_panel: "FilePanel",
                default_navigator: Some("SymbolsPanel"),
                default_inspector: Some("CursorDataPanel"),
                default_analysis: None,
                default_output: Some("ToolsPanel"),
                navigator_slot: SiteSlot::Right,
                inspector_slot: SiteSlot::Bottom,
                analysis_slot: SiteSlot::Bottom,
                output_slot: SiteSlot::Bottom,
            },
            WorkspaceType::Disassembly => Self {
                workspace_type,
                title: "Disassembly",
                primary_panel: "DisasmPanel",
                default_navigator: Some("SymbolsPanel"),
                default_inspector: None,
                default_analysis: Some("InstructionSearchPanel"),
                default_output: None,
                navigator_slot: SiteSlot::Left,
                inspector_slot: SiteSlot::Right,
                analysis_slot: SiteSlot::Bottom,
                output_slot: SiteSlot::Top,
            },
            WorkspaceType::Comparison => Self {
                workspace_type,
                title: "Comparison",
                primary_panel: "ComparePanel",
                default_navigator: None,
                default_inspector: None,
                default_analysis: Some("DependencyPanel"),
                default_output: None,
                navigator_slot: SiteSlot::Left,
                inspector_slot: SiteSlot::Right,
                analysis_slot: SiteSlot::Bottom,
                output_slot: SiteSlot::Top,
            },
        }
    }

    pub fn supports_site(&self, site: DockSite) -> bool {
        match site {
            DockSite::Primary => true,
            DockSite::Navigator => !matches!(self.workspace_type, WorkspaceType::Comparison),
            DockSite::Inspector => !matches!(self.workspace_type, WorkspaceType::Comparison),
            DockSite::Analysis => !matches!(self.workspace_type, WorkspaceType::BinaryOverview),
            DockSite::Output => true,
        }
    }

    /// Where this workspace type puts a logical site, if it supports it.
    pub fn site_slot(&self, site: DockSite) -> Option<SiteSlot> {
        if !self.supports_site(site) {
            return None;
        }
        match site {
            DockSite::Primary => Some(SiteSlot::Bottom),
            DockSite::Navigator => Some(self.navigator_slot),
            DockSite::Inspector => Some(self.inspector_slot),
            DockSite::Analysis => Some(self.analysis_slot),
            DockSite::Output => Some(self.output_slot),
        }
    }

    /// The default panel name configured for a logical site, if any.
    pub fn default_panel(&self, site: DockSite) -> Option<&'static str> {
        match site {
            DockSite::Primary => Some(self.primary_panel),
            DockSite::Navigator => self.default_navigator,
            DockSite::Inspector => self.default_inspector,
            DockSite::Analysis => self.default_analysis,
            DockSite::Output => self.default_output,
        }
    }
}

#[allow(dead_code)]
pub fn detect_workspace_type(info: Option<&crate::binary::BinaryInfo>) -> WorkspaceType {
    match info.map(|i| i.format) {
        Some(
            crate::binary::BinaryFormat::Elf32
            | crate::binary::BinaryFormat::Elf64
            | crate::binary::BinaryFormat::Pe32
            | crate::binary::BinaryFormat::Pe32Plus
            | crate::binary::BinaryFormat::MachO32
            | crate::binary::BinaryFormat::MachO64
            | crate::binary::BinaryFormat::JavaClass
            | crate::binary::BinaryFormat::Dex
            | crate::binary::BinaryFormat::Apk
            | crate::binary::BinaryFormat::Wasm
            | crate::binary::BinaryFormat::CoffObj
            | crate::binary::BinaryFormat::ArArchive,
        ) => WorkspaceType::Disassembly,
        _ => WorkspaceType::BinaryOverview,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_definitions_support_expected_sites() {
        let overview = WorkspaceDefinition::for_type(WorkspaceType::BinaryOverview);
        assert!(overview.supports_site(DockSite::Primary));
        assert!(overview.supports_site(DockSite::Navigator));
        assert!(overview.supports_site(DockSite::Inspector));
        assert!(!overview.supports_site(DockSite::Analysis));
        assert_eq!(overview.site_slot(DockSite::Navigator), Some(SiteSlot::Right));
        assert_eq!(overview.site_slot(DockSite::Inspector), Some(SiteSlot::Bottom));

        let disasm = WorkspaceDefinition::for_type(WorkspaceType::Disassembly);
        assert!(disasm.supports_site(DockSite::Primary));
        assert!(disasm.supports_site(DockSite::Analysis));
        assert_eq!(disasm.site_slot(DockSite::Navigator), Some(SiteSlot::Left));
        assert_eq!(disasm.site_slot(DockSite::Output), Some(SiteSlot::Top));
        assert_eq!(disasm.default_panel(DockSite::Analysis), Some("InstructionSearchPanel"));

        let compare = WorkspaceDefinition::for_type(WorkspaceType::Comparison);
        assert_eq!(compare.primary_panel, "ComparePanel");
        assert!(!compare.supports_site(DockSite::Navigator));
        assert_eq!(compare.site_slot(DockSite::Analysis), Some(SiteSlot::Bottom));
    }

    #[test]
    fn overview_owns_cursor_inspector_but_disassembly_does_not_default_it() {
        let overview = WorkspaceDefinition::for_type(WorkspaceType::BinaryOverview);
        assert_eq!(overview.primary_panel, "FilePanel");
        assert_eq!(overview.default_panel(DockSite::Inspector), Some("CursorDataPanel"));
        assert_eq!(overview.default_panel(DockSite::Output), Some("ToolsPanel"));

        let disasm = WorkspaceDefinition::for_type(WorkspaceType::Disassembly);
        assert_eq!(disasm.primary_panel, "DisasmPanel");
        assert!(disasm.supports_site(DockSite::Inspector));
        assert_eq!(disasm.default_panel(DockSite::Inspector), None);
    }

    #[test]
    fn layouts_are_not_fixed_to_one_site_mapping() {
        let overview = WorkspaceDefinition::for_type(WorkspaceType::BinaryOverview);
        let disasm = WorkspaceDefinition::for_type(WorkspaceType::Disassembly);
        assert_ne!(
            overview.site_slot(DockSite::Navigator),
            disasm.site_slot(DockSite::Navigator)
        );
        assert_ne!(
            overview.site_slot(DockSite::Output),
            disasm.site_slot(DockSite::Output)
        );
    }
}
