//! The application root: top toolbar, dock area, status bar, actions and
//! document lifecycle.

use std::path::PathBuf;
use std::rc::Rc;
use std::time::Duration;

use gpui_kit::component::dock::{
    BasePanelView, DockArea, DockEvent, DockLayout, DockPlacement, DockSkin, Panel, PanelId,
    panel_handle,
};
use gpui_kit::component::status_bar::StatusBar;
use gpui_kit::component::{
    ActiveTheme as _, IconName, Selectable as _, Sizable as _, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::{Input, InputEvent, InputState},
    menu::{DropdownMenu as _, PopupMenu, PopupMenuItem},
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use std::sync::Arc;

use crate::app_model::{AppModel, PanelSlot};
use crate::buffer::DocumentBuffer;
use crate::disasm::Arch;
use crate::disasm_panel::{DisasmMenuAction, DisasmMenuState, DisasmPanel};
use crate::document::Document;
use crate::file_panel::{FilePanel, HexLayout};
use crate::map_panel::{MapKind, MapPanel};
use crate::panels::{
    ComparePanel, CursorDataPanel, DependencyPanel, FunctionSummaryPanel, InstructionSearchPanel,
    StructuresPanel, SymbolsPanel, ToolsPanel, XrefsPanel,
};
use crate::strings_panel::StringsPanel;
use crate::theme;
use crate::util::{hex_offset, human_size, resolve_path};
use crate::workspace::{
    Binox, CloseTab, Disassemble, DockWorkspace, NewDisasmView, NewDoc, NewHexView, NextTab,
    OpenByteMap, OpenCompare, OpenCursorData, OpenDependencies, OpenEntropy, OpenFunctionSummary,
    OpenInstructionSearch, OpenPath, OpenStrings, OpenStructures, OpenXrefs, PopOutWorkspace,
    PrevTab, RedoEdit, SaveAs, SaveDoc, StartupTab, ToggleBottomDock, ToggleLeftDock,
    ToggleNavigator, UndoEdit,
};
use crate::workspace_types::{DockSite, SiteSlot, WorkspaceDefinition, WorkspaceType};

const DOCK_VERSION: usize = 1;

/// A center view + its own isolated dock environment (side/top/bottom sites).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum EnvironmentKind {
    Hex,
    Disassembly,
    Strings,
    ByteMap,
    Entropy,
    Comparison,
}

impl EnvironmentKind {
    pub(super) fn workspace_type(self) -> WorkspaceType {
        match self {
            Self::Hex | Self::Strings | Self::ByteMap | Self::Entropy => {
                WorkspaceType::BinaryOverview
            }
            Self::Disassembly => WorkspaceType::Disassembly,
            Self::Comparison => WorkspaceType::Comparison,
        }
    }

    pub(super) fn title(self) -> &'static str {
        match self {
            Self::Hex => "Overview",
            Self::Disassembly => "Disassembly",
            Self::Strings => "Strings",
            Self::ByteMap => "Byte Map",
            Self::Entropy => "Entropy",
            Self::Comparison => "Comparison",
        }
    }

    pub(super) fn panel_slot(self) -> Option<PanelSlot> {
        match self {
            Self::Hex => Some(PanelSlot::Hex),
            Self::Disassembly => Some(PanelSlot::Disasm),
            Self::Strings => Some(PanelSlot::Strings),
            Self::ByteMap | Self::Entropy => Some(PanelSlot::Map),
            Self::Comparison => None,
        }
    }

    /// Whether the workspace definition's preset panels are created up front.
    fn uses_default_panels(self) -> bool {
        matches!(self, Self::Hex | Self::Disassembly | Self::Comparison)
    }
}

enum PrimaryPanel {
    Hex(Entity<FilePanel>),
    Disasm(Entity<DisasmPanel>),
    Strings(Entity<StringsPanel>),
    Map(Entity<MapPanel>),
    Compare(Entity<ComparePanel>),
}

impl PrimaryPanel {
    fn panel_id(&self) -> PanelId {
        match self {
            Self::Hex(panel) => PanelId::from(panel.entity_id()),
            Self::Disasm(panel) => PanelId::from(panel.entity_id()),
            Self::Strings(panel) => PanelId::from(panel.entity_id()),
            Self::Map(panel) => PanelId::from(panel.entity_id()),
            Self::Compare(panel) => PanelId::from(panel.entity_id()),
        }
    }

    fn handle(&self) -> Arc<dyn BasePanelView> {
        match self {
            Self::Hex(panel) => panel_handle(panel.clone()),
            Self::Disasm(panel) => panel_handle(panel.clone()),
            Self::Strings(panel) => panel_handle(panel.clone()),
            Self::Map(panel) => panel_handle(panel.clone()),
            Self::Compare(panel) => panel_handle(panel.clone()),
        }
    }
}

/// One workspace tab context: a primary center panel and the dock sites
/// (navigator/inspector/analysis/output) belonging to that tab only.
pub(super) struct DockEnvironment {
    pub(super) kind: EnvironmentKind,
    pub(super) dock_area: Entity<DockArea>,
    pub(super) panel: Entity<environment_panel::EnvironmentPanel>,
    pub(super) primary: PanelId,
    _skin: Rc<DockSkin>,
    navigator: Option<WeakEntity<SymbolsPanel>>,
    cursor_panel: Option<WeakEntity<CursorDataPanel>>,
    structures_panel: Option<WeakEntity<StructuresPanel>>,
    instruction_search_panel: Option<WeakEntity<InstructionSearchPanel>>,
    dependency_panel: Option<WeakEntity<DependencyPanel>>,
    function_panel: Option<WeakEntity<FunctionSummaryPanel>>,
    xrefs_panel: Option<WeakEntity<XrefsPanel>>,
    _subscriptions: Vec<Subscription>,
}

/// One workspace: a shared [`Document`] plus the per-tab dock environments
/// (hex overview, disassembly, strings, maps, comparison) that inspect it. A
/// workspace can move between the main window and its own top-level window
/// without being rebuilt.
pub struct Workspace {
    pub id: u64,
    pub doc: Entity<Document>,
    pub(super) outer_dock_area: Entity<DockArea>,
    _outer_skin: Rc<DockSkin>,
    pub(super) environments: Vec<DockEnvironment>,
    pub(super) active_env: usize,
    next_env_id: u64,
    app: Entity<AppModel>,
    host: WeakEntity<Binox>,
    path_input: Entity<InputState>,
    goto_input: Entity<InputState>,
    find_input: Entity<InputState>,
    /// Layout new hex views inherit.
    layout: HexLayout,
    status: SharedString,
    /// Center views sharing `doc`. Only weak references are kept; each
    /// environment's dock owns the entities.
    hex_tabs: Vec<WeakEntity<FilePanel>>,
    disasm_tabs: Vec<WeakEntity<DisasmPanel>>,
    strings_tabs: Vec<WeakEntity<StringsPanel>>,
    map_tabs: Vec<WeakEntity<MapPanel>>,
    _subscriptions: Vec<Subscription>,
}

mod actions;
mod environment_panel;
mod navigation;
mod rendering;
