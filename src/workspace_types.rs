//! Hierarchical workspace architecture: types, definitions, and presets.

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DockSite {
    Primary,
    Navigator,
    Inspector,
    Analysis,
    Output,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WorkspaceType {
    BinaryOverview,
    Disassembly,
    Comparison,
}

impl WorkspaceType {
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
    pub title: &'static str,
    pub primary_panel: &'static str,
    pub default_navigator: Option<&'static str>,
    pub default_inspector: Option<&'static str>,
    pub default_analysis: Option<&'static str>,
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
            },
            WorkspaceType::Disassembly => Self {
                workspace_type,
                title: "Disassembly",
                primary_panel: "DisasmPanel",
                default_navigator: Some("SymbolsPanel"),
                default_inspector: Some("CursorDataPanel"),
                default_analysis: Some("InstructionSearchPanel"),
            },
            WorkspaceType::Comparison => Self {
                workspace_type,
                title: "Comparison",
                primary_panel: "ComparePanel",
                default_navigator: None,
                default_inspector: None,
                default_analysis: Some("DependencyPanel"),
            },
        }
    }

    pub fn supports_site(&self, site: DockSite) -> bool {
        match site {
            DockSite::Primary => true,
            DockSite::Navigator => self.default_navigator.is_some(),
            DockSite::Inspector => self.default_inspector.is_some(),
            DockSite::Analysis => self.default_analysis.is_some(),
            DockSite::Output => true,
        }
    }
}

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

        let disasm = WorkspaceDefinition::for_type(WorkspaceType::Disassembly);
        assert!(disasm.supports_site(DockSite::Primary));
        assert!(disasm.supports_site(DockSite::Analysis));

        let compare = WorkspaceDefinition::for_type(WorkspaceType::Comparison);
        assert_eq!(compare.primary_panel, "ComparePanel");
    }
}
