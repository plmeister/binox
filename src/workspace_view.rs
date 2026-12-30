//! The application root: top toolbar, dock area, status bar, actions and
//! document lifecycle.

use std::path::PathBuf;
use std::rc::Rc;
use std::time::Duration;

use gpui_kit::component::dock::{
    DockArea, DockEvent, DockLayout, DockPlacement, DockSkin, Panel, PanelId, panel_handle,
};
use gpui_kit::component::status_bar::StatusBar;
use gpui_kit::component::{
    ActiveTheme as _, IconName, Selectable as _, Sizable as _, StyledExt as _,
    button::{Button, ButtonVariants as _}, h_flex,
    input::{Input, InputEvent, InputState},
    menu::{DropdownMenu as _, PopupMenu, PopupMenuItem},
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::app_model::{AppModel, PanelSlot};
use crate::buffer::DocumentBuffer;
use crate::disasm::Arch;
use crate::disasm_panel::{DisasmMenuAction, DisasmMenuState, DisasmPanel};
use crate::document::Document;
use crate::file_panel::{FilePanel, HexLayout};
use crate::map_panel::{MapKind, MapPanel};
use crate::panels::{
    ComparePanel, CursorDataPanel, DependencyPanel, InstructionSearchPanel, StructuresPanel,
    SymbolsPanel, ToolsPanel,
};
use crate::strings_panel::StringsPanel;
use crate::theme;
use crate::util::{hex_offset, human_size, resolve_path};
use crate::workspace_types::WorkspaceType;
use crate::workspace::{
    Binox, CloseTab, Disassemble, DockWorkspace, NewDisasmView, NewDoc, NewHexView, NextTab,
    OpenByteMap, OpenCompare, OpenCursorData, OpenDependencies, OpenEntropy, OpenInstructionSearch,
    OpenPath,
    OpenStructures, OpenStrings, PopOutWorkspace, PrevTab,
    RedoEdit, SaveAs, SaveDoc, StartupTab, ToggleBottomDock, ToggleLeftDock, ToggleNavigator,
    UndoEdit,
};

const DOCK_VERSION: usize = 1;

/// One workspace: a shared [`Document`] plus the docked hex/disassembly/strings/
/// map views and side panels that inspect it. A workspace can move between the
/// main window and its own top-level window without being rebuilt.
pub struct Workspace {
    pub id: u64,
    pub doc: Entity<Document>,
    pub dock_area: Entity<DockArea>,
    pub workspace_type: WorkspaceType,
    _skin: Rc<DockSkin>,
    app: Entity<AppModel>,
    host: WeakEntity<Binox>,
    path_input: Entity<InputState>,
    goto_input: Entity<InputState>,
    find_input: Entity<InputState>,
    /// Layout new hex views inherit.
    layout: HexLayout,
    status: SharedString,
    /// Center views sharing `doc`. Only weak references are kept; the dock owns
    /// the entities.
    hex_tabs: Vec<WeakEntity<FilePanel>>,
    disasm_tabs: Vec<WeakEntity<DisasmPanel>>,
    strings_tabs: Vec<WeakEntity<StringsPanel>>,
    map_tabs: Vec<WeakEntity<MapPanel>>,
    /// Optional panels; recreated on demand after their tab is closed.
    navigator: Option<WeakEntity<SymbolsPanel>>,
    cursor_panel: Option<WeakEntity<CursorDataPanel>>,
    structures_panel: Option<WeakEntity<StructuresPanel>>,
    instruction_search_panel: Option<WeakEntity<InstructionSearchPanel>>,
    dependency_panel: Option<WeakEntity<DependencyPanel>>,
    compare_panel: Option<WeakEntity<ComparePanel>>,
    _subscriptions: Vec<Subscription>,
}

mod actions;
mod navigation;
mod rendering;
