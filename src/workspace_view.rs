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
use crate::workspace::{
    Binox, CloseTab, Disassemble, DockWorkspace, NewDisasmView, NewDoc, NewHexView, NextTab,
    OpenByteMap, OpenCompare, OpenCursorData, OpenDependencies, OpenEntropy, OpenInstructionSearch,
    OpenPath,
    OpenStructures, OpenStrings, PopOutWorkspace, PrevTab,
    RedoEdit, SaveAs, SaveDoc, StartupTab, ToggleBottomDock, ToggleLeftDock, ToggleNavigator,
    UndoEdit,
};

fn disasm_menu_item(
    root: WeakEntity<Workspace>,
    label: impl Into<SharedString>,
    action: DisasmMenuAction,
) -> PopupMenuItem {
    PopupMenuItem::new(label).on_click(move |_, window, cx| {
        if let Some(root) = root.upgrade() {
            root.update(cx, |root, cx| {
                root.apply_disasm_menu_action(action.clone(), window, cx);
            });
        }
    })
}

fn build_disassembly_menu(
    root: WeakEntity<Workspace>,
    menu: PopupMenu,
    window: &mut Window,
    cx: &mut Context<PopupMenu>,
) -> PopupMenu {
    let state = root
        .upgrade()
        .and_then(|entity| entity.read(cx).disasm_menu_state(cx));
    let mut menu = menu
        .item(PopupMenuItem::new("Disassemble active file").action(Box::new(Disassemble)))
        .separator();
    let Some(state) = state else {
        return menu.item(
            PopupMenuItem::new("Open a Disassembly tab to configure sections, architecture and views")
                .disabled(true),
        );
    };

    let sections = state.sections.clone();
    let selected_section = state.selected_section;
    let section_root = root.clone();
    menu = menu.submenu("Sections", window, cx, move |submenu, _, _| {
        let mut submenu = submenu.scrollable(sections.len() > 12);
        for (ix, label) in sections.iter().enumerate() {
            submenu = submenu.item(
                disasm_menu_item(
                    section_root.clone(),
                    label.clone(),
                    DisasmMenuAction::SelectSection(ix),
                )
                .checked(ix == selected_section),
            );
        }
        submenu
    });

    let arch_root = root.clone();
    let selected_arch = state.arch;
    menu = menu.submenu("Architecture", window, cx, move |mut submenu, _, _| {
        for arch in Arch::ALL {
            submenu = submenu.item(
                disasm_menu_item(
                    arch_root.clone(),
                    format!("{} — {}", arch.label(), arch.description()),
                    DisasmMenuAction::SelectArch(arch),
                )
                .checked(arch == selected_arch),
            );
        }
        submenu
    });

    menu = menu.item(
        disasm_menu_item(
            root.clone(),
            "ARM push/pop aliases",
            DisasmMenuAction::SetArmPushPopAliases(!state.arm_push_pop_aliases),
        )
        .checked(state.arm_push_pop_aliases),
    );

    let interpretation_count = state.interpretation_count;
    let active_interpretation = state.active_interpretation.clone();
    let interpretation_root = root.clone();
    menu = menu.submenu("Interpretations", window, cx, move |mut submenu, _, _| {
        if let Some(label) = &active_interpretation {
            submenu = submenu.item(
                PopupMenuItem::new(format!("Active: {label}")).disabled(true),
            );
        } else {
            submenu = submenu.item(
                PopupMenuItem::new("No interpretation active").disabled(true),
            );
        }
        submenu = submenu.item(disasm_menu_item(
            interpretation_root.clone(),
            "Add at selected instruction",
            DisasmMenuAction::AddInterpretation,
        ));
        submenu = submenu.item(
            disasm_menu_item(
                interpretation_root.clone(),
                "Next interpretation",
                DisasmMenuAction::NextInterpretation,
            )
            .disabled(interpretation_count == 0),
        );
        submenu.item(
            disasm_menu_item(
                interpretation_root.clone(),
                "Previous interpretation",
                DisasmMenuAction::PreviousInterpretation,
            )
            .disabled(interpretation_count == 0),
        )
    });

    menu = menu.separator();
    menu = menu.item(
        disasm_menu_item(root.clone(), "Listing", DisasmMenuAction::ShowListing)
            .checked(!state.show_graph),
    );
    menu = menu.item(
        disasm_menu_item(root.clone(), "CFG Graph", DisasmMenuAction::ShowGraph)
            .checked(state.show_graph),
    );
    menu = menu.separator();
    let overlays_disabled = state.show_graph;
    menu = menu.item(
        disasm_menu_item(
            root.clone(),
            "Overlay: Categories",
            DisasmMenuAction::ToggleCategories,
        )
        .checked(state.show_categories)
        .disabled(overlays_disabled),
    );
    menu = menu.item(
        disasm_menu_item(
            root.clone(),
            "Overlay: Stack depth",
            DisasmMenuAction::ToggleStackDepth,
        )
        .checked(state.show_stack_depth)
        .disabled(overlays_disabled),
    );
    menu = menu.item(
        disasm_menu_item(
            root.clone(),
            "Overlay: Functions",
            DisasmMenuAction::ToggleFunctions,
        )
        .checked(state.show_functions)
        .disabled(overlays_disabled),
    );
    menu = menu.item(
        disasm_menu_item(
            root.clone(),
            "Overlay: Source",
            DisasmMenuAction::ToggleSource,
        )
        .checked(state.show_source)
        .disabled(overlays_disabled),
    );
    menu = menu.item(
        disasm_menu_item(
            root.clone(),
            "Overlay: Density",
            DisasmMenuAction::ToggleDensity,
        )
        .checked(state.show_density)
        .disabled(overlays_disabled),
    );

    let graph_root = root.clone();
    let graph_depth = state.graph_depth;
    let graph_callers = state.graph_include_callers;
    let graph_has_functions = state.graph_has_functions;
    let graph_has_expanded = state.graph_has_expanded;
    menu = menu
        .separator()
        .submenu("Graph", window, cx, move |mut submenu, _, _| {
            submenu = submenu.item(
                disasm_menu_item(
                    graph_root.clone(),
                    "Decrease depth",
                    DisasmMenuAction::DecreaseGraphDepth,
                )
                .disabled(!graph_has_functions || graph_depth == 0),
            );
            submenu = submenu.item(
                disasm_menu_item(
                    graph_root.clone(),
                    format!("Depth: {graph_depth}"),
                    DisasmMenuAction::IncreaseGraphDepth,
                )
                .disabled(!graph_has_functions || graph_depth >= 8),
            );
            submenu = submenu.item(
                disasm_menu_item(
                    graph_root.clone(),
                    "Include callers",
                    DisasmMenuAction::ToggleGraphCallers,
                )
                .checked(graph_callers)
                .disabled(!graph_has_functions),
            );
            submenu.item(
                disasm_menu_item(
                    graph_root.clone(),
                    "Collapse all listings",
                    DisasmMenuAction::CollapseGraphListings,
                )
                .disabled(!graph_has_expanded),
            )
        });
    menu = menu.separator();
    if let Some(status) = state.trace_status.clone() {
        menu = menu.item(PopupMenuItem::new(status).disabled(true));
    }
    menu = menu.item(disasm_menu_item(
        root.clone(),
        "Import execution trace…",
        DisasmMenuAction::ImportTrace,
    ));
    menu = menu.item(
        disasm_menu_item(
            root.clone(),
            "Clear execution trace",
            DisasmMenuAction::ClearTrace,
        )
        .disabled(!state.trace_loaded),
    );
    menu = menu.separator();
    menu.item(disasm_menu_item(
        root,
        "Reload sections",
        DisasmMenuAction::Reload,
    ))
}

const DOCK_VERSION: usize = 1;

/// One workspace: a shared [`Document`] plus the docked hex/disassembly/strings/
/// map views and side panels that inspect it. A workspace can move between the
/// main window and its own top-level window without being rebuilt.
pub struct Workspace {
    pub id: u64,
    pub doc: Entity<Document>,
    pub dock_area: Entity<DockArea>,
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

impl Workspace {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: u64,
        app: Entity<AppModel>,
        host: WeakEntity<Binox>,
        buffer: DocumentBuffer,
        path: Option<PathBuf>,
        startup_tab: StartupTab,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let dock_id = format!("binox-dock-{id}");
        let (dock_area, skin) = DockSkin::dock_area(dock_id, Some(DOCK_VERSION), window, cx);
        let doc = cx.new(|_| Document::new(id, buffer, path.clone()));
        let meta = doc.read(cx).meta();
        app.update(cx, |app, cx| {
            app.register_workspace(meta);
            app.set_active(id);
            if let Some(path) = &path {
                app.push_recent(path.clone());
            }
            cx.notify();
        });
        let path_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Path to open or save, e.g. ~/file.bin")
        });
        if let Some(path) = &path {
            path_input.update(cx, |state, cx| {
                state.set_value(path.display().to_string(), window, cx);
            });
        }
        let goto_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Offset, va:/rva: address or symbol (e.g. main)")
        });
        let find_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Find: DE AD BE EF · text:hi · utf16:ok · imm:0x1234")
        });
        let root = cx.entity().downgrade();
        let layout = HexLayout::default();
        let hex_panel = cx.new(|cx| {
            FilePanel::new(id, doc.clone(), layout, app.downgrade(), root.clone(), cx)
        });
        let tools = cx.new(|cx| {
            ToolsPanel::new(
                app.clone(),
                doc.clone(),
                root.clone(),
                goto_input.clone(),
                find_input.clone(),
                cx,
            )
        });
        let cursor_panel = cx.new(|cx| CursorDataPanel::new(app.clone(), root.clone(), cx));

        let initial_status: SharedString = if let Some(path) = &path {
            let notice = doc.read(cx).detection().message();
            if doc.read(cx).detection().is_recognized() {
                format!("Opened {}", path.display()).into()
            } else {
                format!("Opened {} — {notice}", path.display()).into()
            }
        } else {
            "New untitled document".into()
        };
        let mut this = Self {
            id,
            doc,
            dock_area,
            _skin: skin,
            app,
            host,
            path_input,
            goto_input,
            find_input,
            layout,
            status: initial_status,
            hex_tabs: vec![hex_panel.downgrade()],
            disasm_tabs: Vec::new(),
            strings_tabs: Vec::new(),
            map_tabs: Vec::new(),
            navigator: None,
            cursor_panel: Some(cursor_panel.downgrade()),
            structures_panel: None,
            instruction_search_panel: None,
            dependency_panel: None,
            compare_panel: None,
            _subscriptions: Vec::new(),
        };

        let center = DockLayout::tabs().panel(hex_panel.clone());
        let bottom = DockLayout::tabs()
            .panel(tools.clone())
            .panel(cursor_panel.clone());
        this.dock_area.update(cx, |area, cx| {
            area.set_center(center, window, cx);
            area.set_dock(DockPlacement::Bottom, bottom, window, cx);
            area.set_dock_size(DockPlacement::Bottom, px(200.0), window, cx);
            area.set_dock_collapsible(DockPlacement::Bottom, true, window, cx);
        });
        window.focus(&hex_panel.read(cx).focus_handle(cx), cx);

        let dock_sub = cx.subscribe_in(
            &this.dock_area,
            window,
            |_this, _area, _ev: &DockEvent, _window, cx| {
                cx.notify();
            },
        );
        let path_sub = cx.subscribe_in(
            &this.path_input,
            window,
            |this, state, ev: &InputEvent, window, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    let raw = state.read(cx).value().to_string();
                    this.open_path(&raw, window, cx);
                }
            },
        );
        let app_sub = cx.observe(&this.app, |_, _, cx| cx.notify());
        let doc_sub = cx.observe(&this.doc, |this, doc, cx| {
            let meta = doc.read(cx).meta();
            let id = this.id;
            this.app.update(cx, |app, cx| {
                app.update_workspace_document(meta);
                let _ = id;
                cx.notify();
            });
            cx.notify();
        });
        this._subscriptions = vec![dock_sub, path_sub, app_sub, doc_sub];

        // Poll the backing file so external modification/truncation/replacement
        // is reported promptly without ever touching invalid mapped pages.
        let watched_doc = this.doc.downgrade();
        cx.spawn(async move |_, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(500))
                    .await;
                let alive = watched_doc.update(cx, |doc, cx| {
                    if doc.check_backing() {
                        cx.notify();
                    }
                });
                if alive.is_err() {
                    break;
                }
            }
        })
        .detach();

        match startup_tab {
            StartupTab::None => {}
            StartupTab::Disasm => this.open_disasm_tab(window, cx),
            StartupTab::Strings => this.open_strings_tab(window, cx),
            StartupTab::ByteMap => this.open_map_tab(MapKind::ByteMap, window, cx),
            StartupTab::Entropy => this.open_map_tab(MapKind::Entropy, window, cx),
        }
        this
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    /// Switch the active Mach-O universal slice and refresh dependent views.
    pub fn select_macho_slice(&mut self, index: usize, cx: &mut Context<Self>) {
        let result = self.doc.update(cx, |doc, cx| {
            let result = doc.select_macho_slice(index);
            if result.is_ok() {
                cx.notify();
            }
            result
        });
        match result {
            Ok(()) => {
                let label = self
                    .doc
                    .read(cx)
                    .macho_slices()
                    .get(index)
                    .map(|slice| slice.label())
                    .unwrap_or_else(|| format!("slice {index}"));
                let arch = self
                    .doc
                    .read(cx)
                    .macho_slices()
                    .get(index)
                    .and_then(|slice| match slice.arch {
                        "x86_64" => Some(Arch::X86_64),
                        "x86" => Some(Arch::X86_32),
                        "arm64" | "arm64_32" => Some(Arch::Arm64),
                        "arm" => Some(Arch::Arm),
                        _ => None,
                    });
                if let Some(arch) = arch {
                    let tabs: Vec<_> = self
                        .disasm_tabs
                        .iter()
                        .filter_map(|weak| self.weak_in_dock(weak, cx))
                        .collect();
                    for tab in tabs {
                        tab.update(cx, |panel, cx| panel.set_arch(arch, cx));
                    }
                    self.app.update(cx, |app, cx| {
                        if app.disasm_arch != arch {
                            app.disasm_arch = arch;
                            cx.notify();
                        }
                    });
                }
                self.set_status(format!("Mach-O slice: {label}"), cx);
            }
            Err(err) => self.set_status(err, cx),
        }
    }

    pub fn set_status(&mut self, message: impl Into<SharedString>, cx: &mut Context<Self>) {
        let message = message.into();
        self.status = message.clone();
        self.app.update(cx, |app, cx| {
            app.set_status(message);
            cx.notify();
        });
        cx.notify();
    }

    fn entry_active(&self, slot: PanelSlot, cx: &App) -> bool {
        self.app
            .read(cx)
            .workspace(self.id)
            .and_then(|entry| entry.active_slot(slot))
            .is_some()
    }

    fn dock_holds<T: Panel + 'static>(&self, entity: &Entity<T>, cx: &App) -> bool {
        self.dock_area
            .read(cx)
            .panel(PanelId::from(entity.entity_id()))
            .is_some()
    }

    fn weak_in_dock<T: Panel + 'static>(
        &self,
        weak: &WeakEntity<T>,
        cx: &App,
    ) -> Option<Entity<T>> {
        let entity = weak.upgrade()?;
        self.dock_holds(&entity, cx).then_some(entity)
    }

    /// Number of live center tabs (hex/disasm/strings/map) in this workspace.
    pub fn center_tab_count(&self, cx: &App) -> usize {
        let mut count = 0;
        count += self
            .hex_tabs
            .iter()
            .filter(|w| self.weak_in_dock(w, cx).is_some())
            .count();
        count += self
            .disasm_tabs
            .iter()
            .filter(|w| self.weak_in_dock(w, cx).is_some())
            .count();
        count += self
            .strings_tabs
            .iter()
            .filter(|w| self.weak_in_dock(w, cx).is_some())
            .count();
        count += self
            .map_tabs
            .iter()
            .filter(|w| self.weak_in_dock(w, cx).is_some())
            .count();
        count
    }

    pub(crate) fn current_hex_panel(&self, cx: &App) -> Option<Entity<FilePanel>> {
        let active = self
            .app
            .read(cx)
            .workspace(self.id)
            .and_then(|entry| entry.active_hex);
        if let Some(panel_id) = active
            && let Some(panel) = self.hex_tabs.iter().find_map(|weak| {
                let entity = self.weak_in_dock(weak, cx)?;
                (PanelId::from(entity.entity_id()) == panel_id).then_some(entity)
            })
        {
            return Some(panel);
        }
        self.hex_tabs
            .iter()
            .find_map(|weak| self.weak_in_dock(weak, cx))
    }

    pub fn active_hex_snapshot(&self, cx: &App) -> Option<(Vec<u8>, u64)> {
        let panel = self.current_hex_panel(cx)?;
        let cursor = panel.read(cx).cursor;
        let doc = self.doc.read(cx);
        Some((doc.buffer.slice(cursor, 8), cursor))
    }

    fn active_hex_panel(&self, cx: &App) -> Option<Entity<FilePanel>> {
        self.current_hex_panel(cx)
    }

    /// Register dependency snapshot for the active listing's selected
    /// instruction, plus the section coordinates needed to navigate to its
    /// related rows.
    pub(crate) fn dependency_snapshot(
        &self,
        filter: Option<&str>,
        cx: &App,
    ) -> Option<(crate::dependencies::DependencySnapshot, u64, String)> {
        let active = self
            .active_disasm_panel(cx)
            .filter(|panel| !panel.read(cx).is_graph())
            .or_else(|| {
                self.disasm_tabs.iter().find_map(|weak| {
                    let panel = self.weak_in_dock(weak, cx)?;
                    (!panel.read(cx).is_graph()).then_some(panel)
                })
            })?;
        let panel = active.read(cx);
        let (section_offset, section_name) = panel.selected_section_ref()?;
        let snapshot = panel.dependency_snapshot(filter)?;
        Some((snapshot, section_offset, section_name))
    }

    /// The disassembly panel currently selected in the center dock, if any.
    fn active_disasm_panel(&self, cx: &App) -> Option<Entity<DisasmPanel>> {
        let panel_id = self
            .app
            .read(cx)
            .workspace(self.id)
            .and_then(|entry| entry.active_disasm)?;
        self.disasm_tabs.iter().find_map(|weak| {
            let tab = self.weak_in_dock(weak, cx)?;
            (PanelId::from(tab.entity_id()) == panel_id).then_some(tab)
        })
    }

    // ------------------------------------------------------------------
    // Document / workspace helpers
    // ------------------------------------------------------------------

    fn host_update(
        &self,
        cx: &mut Context<Self>,
        f: impl FnOnce(&mut Binox, &mut Context<Binox>),
    ) {
        if let Some(host) = self.host.upgrade() {
            host.update(cx, |host, cx| f(host, cx));
        }
    }

    fn publish_doc_meta(&mut self, cx: &mut Context<Self>) {
        let meta = self.doc.read(cx).meta();
        self.app.update(cx, |app, cx| {
            app.update_workspace_document(meta);
            cx.notify();
        });
        cx.notify();
    }

    /// Open (or focus) a disassembly view for this workspace's document.
    /// `reuse` selects an existing disassembly view; `false` always creates
    /// another one so a workspace can show several listings/graphs at once.
    fn open_disasm_for(
        &mut self,
        reuse: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Entity<DisasmPanel> {
        if reuse
            && let Some(tab) = self.disasm_tabs.iter().find_map(|weak| {
                let tab = self.weak_in_dock(weak, cx)?;
                (!tab.read(cx).is_graph()).then_some(tab)
            })
        {
            let panel_id = PanelId::from(tab.entity_id());
            self.dock_area.update(cx, |area, cx| {
                area.select_panel(panel_id, window, cx);
            });
            return tab;
        }

        let app = self.app.clone();
        let doc = self.doc.clone();
        let root = cx.entity().downgrade();
        let tab = cx.new(|cx| DisasmPanel::new(doc, app, root, window, cx));
        let panel_id = PanelId::from(tab.entity_id());
        let handle = panel_handle(tab.clone());
        self.disasm_tabs.retain(|weak| weak.upgrade().is_some());
        self.disasm_tabs.push(tab.downgrade());
        self.dock_area.update(cx, |area, cx| {
            area.add_panel_view(handle, DockPlacement::Center, None, window, cx);
            area.select_panel(panel_id, window, cx);
        });
        tab
    }

    /// The CFG graph tab in this workspace, if it is currently docked.
    fn graph_panel(&self, cx: &App) -> Option<Entity<DisasmPanel>> {
        self.disasm_tabs.iter().find_map(|weak| {
            let tab = self.weak_in_dock(weak, cx)?;
            tab.read(cx).is_graph().then_some(tab)
        })
    }

    fn listing_panel(&self, cx: &App) -> Option<Entity<DisasmPanel>> {
        self.disasm_tabs.iter().find_map(|weak| {
            let tab = self.weak_in_dock(weak, cx)?;
            (!tab.read(cx).is_graph()).then_some(tab)
        })
    }

    /// Open (or focus) the separate CFG graph tab. When creating it, mirror
    /// the active listing's section and selected address so the graph opens on
    /// the function the user was inspecting.
    fn open_graph_for(&mut self, window: &mut Window, cx: &mut Context<Self>) -> Entity<DisasmPanel> {
        let listing_sync = |cx: &App| -> Option<((u64, String), u64)> {
            let listing = self.listing_panel(cx)?;
            let listing = listing.read(cx);
            Some((listing.selected_section_ref()?, listing.selected_address()?))
        };
        if let Some(tab) = self.graph_panel(cx) {
            let panel_id = PanelId::from(tab.entity_id());
            let should_sync = self
                .active_disasm_panel(cx)
                .is_some_and(|active| !active.read(cx).is_graph());
            if should_sync
                && let Some(((section_offset, section_name), address)) = listing_sync(cx)
            {
                tab.update(cx, |tab, cx| {
                    tab.goto_location(section_offset, &section_name, address, window, cx);
                });
            }
            self.dock_area.update(cx, |area, cx| {
                area.select_panel(panel_id, window, cx);
            });
            return tab;
        }
        let sync = listing_sync(cx);
        let app = self.app.clone();
        let doc = self.doc.clone();
        let root = cx.entity().downgrade();
        let tab = cx.new(|cx| DisasmPanel::new_graph(doc, app, root, window, cx));
        let panel_id = PanelId::from(tab.entity_id());
        let handle = panel_handle(tab.clone());
        self.disasm_tabs.retain(|weak| weak.upgrade().is_some());
        self.disasm_tabs.push(tab.downgrade());
        self.dock_area.update(cx, |area, cx| {
            area.add_panel_view(handle, DockPlacement::Center, None, window, cx);
            area.select_panel(panel_id, window, cx);
        });
        if let Some(((section_offset, section_name), address)) = sync {
            tab.update(cx, |tab, cx| {
                tab.goto_location(section_offset, &section_name, address, window, cx);
            });
        }
        tab
    }

    /// Open or focus the CFG graph tab.
    pub fn open_graph_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let tab = self.open_graph_for(window, cx);
        window.focus(&tab.read(cx).focus_handle(cx), cx);
        self.set_status("CFG graph", cx);
    }

    pub fn new_doc(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.host_update(cx, |host, cx| {
            host.create_workspace(
                DocumentBuffer::empty(),
                None,
                StartupTab::None,
                window,
                cx,
            );
        });
    }

    pub fn open_path(&mut self, raw: &str, window: &mut Window, cx: &mut Context<Self>) {
        let raw = raw.to_string();
        self.host_update(cx, |host, cx| host.open_path(&raw, window, cx));
    }

    pub fn open_file_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.host_update(cx, |host, cx| host.open_file_dialog(window, cx));
    }

    fn set_layout(&mut self, layout: HexLayout, window: &mut Window, cx: &mut Context<Self>) {
        self.layout = layout;
        let panels: Vec<Entity<FilePanel>> = self
            .hex_tabs
            .iter()
            .filter_map(|weak| self.weak_in_dock(weak, cx))
            .collect();
        for panel in panels {
            panel.update(cx, |panel, cx| panel.set_layout(layout, cx));
        }
        if let Some(panel) = self.current_hex_panel(cx) {
            window.focus(&panel.read(cx).focus_handle(cx), cx);
        }
        self.set_status(format!("Layout: {}", layout.description()), cx);
    }

    /// Load files dragged in from the desktop file manager.
    fn on_file_drop(
        &mut self,
        paths: &ExternalPaths,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let paths: Vec<PathBuf> = paths.paths().to_vec();
        if paths.is_empty() {
            return;
        }
        self.host_update(cx, |host, cx| {
            let mut opened = 0usize;
            for path in paths {
                if path.is_dir() {
                    host.set_status(format!("Skipped folder {}", path.display()), cx);
                    continue;
                }
                host.open_resolved_path(path, window, cx);
                opened += 1;
            }
            if opened > 1 {
                host.set_status(format!("Opened {opened} dropped files"), cx);
            }
        });
    }

    pub fn close_active(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let (has_map, has_strings, has_disasm) = {
            let app = self.app.read(cx);
            let Some(entry) = app.workspace(self.id) else {
                return;
            };
            (
                entry.active_map.is_some(),
                entry.active_strings.is_some(),
                entry.active_disasm.is_some(),
            )
        };
        if has_map {
            self.close_active_map(window, cx);
            return;
        }
        if has_strings {
            self.close_active_strings(window, cx);
            return;
        }
        if has_disasm {
            self.close_active_disasm(window, cx);
            return;
        }
        if self.center_tab_count(cx) > 1
            && let Some(panel) = self.current_hex_panel(cx)
        {
            self.dock_area.update(cx, |area, cx| {
                area.remove_panel(panel, window, cx);
            });
            return;
        }
        let id = self.id;
        self.host_update(cx, |host, cx| {
            host.close_workspace_confirm(id, window, cx);
        });
    }

    // ------------------------------------------------------------------
    // Saving
    // ------------------------------------------------------------------

    fn resolved_path_from_bar(&self, cx: &App) -> Result<PathBuf, String> {
        let raw = self.path_input.read(cx).value().to_string();
        resolve_path(&raw)
    }

    fn save_doc_to(
        &mut self,
        path: PathBuf,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let result = self.doc.update(cx, |doc, cx| {
            let res = doc.save_to(path.clone());
            if res.is_ok() {
                cx.notify();
            }
            res
        });
        match result {
            Ok(written) => {
                self.publish_doc_meta(cx);
                self.path_input.update(cx, |state, cx| {
                    state.set_value(path.display().to_string(), window, cx);
                });
                self.app.update(cx, |app, cx| {
                    app.push_recent(path.clone());
                    cx.notify();
                });
                self.set_status(
                    format!(
                        "Saved {} ({} bytes, {})",
                        path.display(),
                        written,
                        human_size(written)
                    ),
                    cx,
                );
                window.set_window_title(&format!("Binox — {}", path.display()));
            }
            Err(err) => {
                self.set_status(format!("Save failed: {err}"), cx);
            }
        }
    }

    pub fn save_active(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(path) = self.doc.read(cx).path.clone() {
            self.save_doc_to(path, window, cx);
            return;
        }
        match self.resolved_path_from_bar(cx) {
            Ok(path) => self.save_doc_to(path, window, cx),
            Err(err) => {
                self.set_status(
                    format!(
                        "{err}. Type a destination path in the path bar, then press Ctrl+S again."
                    ),
                    cx,
                );
            }
        }
    }

    pub fn save_active_as(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        match self.resolved_path_from_bar(cx) {
            Ok(path) => self.save_doc_to(path, window, cx),
            Err(err) => self.set_status(format!("{err}. Enter a destination path first."), cx),
        }
    }

    // ------------------------------------------------------------------
    // Editing actions delegated to the active hex view
    // ------------------------------------------------------------------

    pub fn goto_offset(&mut self, raw: &str, window: &mut Window, cx: &mut Context<Self>) {
        let Some(panel) = self.current_hex_panel(cx) else {
            self.set_status("Open a hex view first", cx);
            return;
        };
        let resolved = panel.read(cx).resolve_goto(cx, raw);
        match resolved {
            Ok(offset) => {
                let result = panel.update(cx, |panel, cx| panel.goto_offset(offset, cx));
                match result {
                    Ok(()) => {
                        let panel_id = PanelId::from(panel.entity_id());
                        self.dock_area.update(cx, |area, cx| {
                            area.select_panel(panel_id, window, cx);
                        });
                        let label = panel
                            .read(cx)
                            .cursor_address_text(cx)
                            .map(|text| format!(" ({text})"))
                            .unwrap_or_default();
                        window.focus(&panel.read(cx).focus_handle(cx), cx);
                        self.set_status(
                            format!("Jumped to {}{label}", hex_offset(offset)),
                            cx,
                        );
                    }
                    Err(err) => self.set_status(err, cx),
                }
            }
            Err(err) => self.set_status(err, cx),
        }
    }

    /// Navigate this workspace's views to a binary address (symbol/import/
    /// function): open or focus a disassembly view at the containing section,
    /// or fall back to the hex view for bytecode/file-offset addresses.
    pub fn navigate_to_address(
        &mut self,
        address: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(info) = self.doc.read(cx).binary_info.clone() else {
            self.set_status(
                format!("No binary metadata for address {}", hex_offset(address)),
                cx,
            );
            return;
        };
        let is_il_offset = info.clr.as_ref().is_some_and(|clr| {
            clr.methods.iter().any(|method| {
                address >= method.il_offset
                    && address < method.il_offset.saturating_add(method.il.len() as u64)
            })
        });
        if is_il_offset {
            self.goto_hex_offset(address, window, cx);
            self.set_status(format!("Bytecode offset {}", hex_offset(address)), cx);
            return;
        }

        let desc = info.describe_address(address);
        let file_offset = desc.offset.or_else(|| {
            info.sections.iter().find_map(|section| {
                (address >= section.offset
                    && address < section.offset.saturating_add(section.size))
                .then_some(address)
            })
        });
        let target_section = file_offset.and_then(|offset| {
            info.sections
                .iter()
                .filter(|section| {
                    offset >= section.offset
                        && offset < section.offset.saturating_add(section.size)
                })
                .min_by_key(|section| !section.executable)
                .map(|section| (section.clone(), offset))
        });
        if let Some((section, offset)) = target_section {
            let in_stored = address >= section.address
                && address < section.address.saturating_add(section.size);
            let listing_address = if in_stored {
                address
            } else if section.address != 0 {
                section.address + (offset - section.offset)
            } else {
                offset
            };
            let id = self.id;
            self.reveal_disasm(
                id,
                section.offset,
                section.name,
                listing_address,
                window,
                cx,
            );
            return;
        }
        if let Some(offset) = file_offset {
            self.goto_hex_offset(offset, window, cx);
            self.set_status(
                format!(
                    "Address {} -> file offset {}",
                    hex_offset(address),
                    hex_offset(offset)
                ),
                cx,
            );
            return;
        }
        self.set_status(
            format!("Address {} is outside mapped sections", hex_offset(address)),
            cx,
        );
    }

    fn goto_hex_offset(
        &mut self,
        offset: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(panel) = self.current_hex_panel(cx) {
            let panel_id = PanelId::from(panel.entity_id());
            self.dock_area.update(cx, |area, cx| {
                area.select_panel(panel_id, window, cx);
            });
            let _ = panel.update(cx, |panel, cx| panel.goto_offset(offset, cx));
            window.focus(&panel.read(cx).focus_handle(cx), cx);
        }
    }

    /// Open a source file from a PDB/DWARF location in its own workspace and
    /// place the hex cursor at the requested 1-based line/column.
    pub fn open_source_location(
        &mut self,
        path: &str,
        line: u32,
        column: u32,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let mut resolved = PathBuf::from(path);
        if !resolved.exists() && !resolved.is_absolute() {
            if let Some(dir) = self
                .doc
                .read(cx)
                .path
                .clone()
                .and_then(|path| path.parent().map(|parent| parent.to_path_buf()))
            {
                let candidate = dir.join(path);
                if candidate.exists() {
                    resolved = candidate;
                }
            }
        }
        if !resolved.exists() {
            self.set_status(format!("Source file not found: {path}"), cx);
            return;
        }
        let bytes = match std::fs::read(&resolved) {
            Ok(bytes) => bytes,
            Err(err) => {
                self.set_status(format!("Could not read {}: {err}", resolved.display()), cx);
                return;
            }
        };
        let offset = crate::source_map::line_col_to_offset(&bytes, line, column);
        let existing = self
            .app
            .read(cx)
            .find_by_path(&resolved)
            .map(|entry| entry.id);
        let id = existing.or_else(|| {
            let Some(host) = self.host.upgrade() else {
                return None;
            };
            host.update(cx, |host, cx| {
                host.open_resolved_path(resolved.clone(), window, cx)
            })
        });
        if let Some(id) = id {
            if let Some(host) = self.host.upgrade() {
                host.update(cx, |host, cx| host.activate_workspace(id, window, cx));
                let target = host.read(cx).workspace_entity(id, cx);
                if let Some(target) = target {
                    target.update(cx, |ws, cx| {
                        ws.goto_hex_offset(offset, window, cx);
                    });
                }
            }
            self.set_status(
                format!(
                    "Source {}:{} (offset {})",
                    crate::binary::dwarf::short_path(path),
                    line,
                    hex_offset(offset)
                ),
                cx,
            );
        }
    }

    pub fn find_next(&mut self, raw: &str, window: &mut Window, cx: &mut Context<Self>) {
        let Some(panel) = self.current_hex_panel(cx) else {
            return;
        };
        let mode = match crate::search::parse_query(raw) {
            Ok(mode) => mode,
            Err(err) => {
                self.set_status(err, cx);
                return;
            }
        };
        let needles = match mode.needles() {
            Ok(needles) => needles,
            Err(err) => {
                self.set_status(err, cx);
                return;
            }
        };
        let found = panel.update(cx, |panel, cx| panel.find_needles(&needles, cx));
        if let Some((at, length)) = found {
            window.focus(&panel.read(cx).focus_handle(cx), cx);
            self.set_status(
                format!(
                    "Found {} match ({} byte{}) at {}",
                    mode.label(),
                    length,
                    if length == 1 { "" } else { "s" },
                    hex_offset(at)
                ),
                cx,
            );
        } else {
            self.set_status("Pattern not found", cx);
        }
    }

    pub fn insert_zero(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(panel) = self.current_hex_panel(cx) else {
            return;
        };
        let result = panel.update(cx, |panel, cx| panel.insert_zero(cx));
        match result {
            Ok(()) => {
                window.focus(&panel.read(cx).focus_handle(cx), cx);
                self.set_status("Inserted 0x00 at cursor", cx);
            }
            Err(err) => self.set_status(err, cx),
        }
    }

    pub fn delete_byte(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(panel) = self.current_hex_panel(cx) else {
            return;
        };
        let result = panel.update(cx, |panel, cx| panel.delete_at_cursor(cx));
        match result {
            Ok(true) => {
                window.focus(&panel.read(cx).focus_handle(cx), cx);
                self.set_status("Deleted byte", cx);
            }
            Ok(false) => self.set_status("Nothing to delete", cx),
            Err(err) => self.set_status(err, cx),
        }
    }

    pub fn undo_active(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(panel) = self.current_hex_panel(cx) else {
            return;
        };
        let changed = panel.update(cx, |panel, cx| panel.undo(cx));
        window.focus(&panel.read(cx).focus_handle(cx), cx);
        if changed {
            self.set_status("Undo", cx);
        }
    }

    pub fn redo_active(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(panel) = self.current_hex_panel(cx) else {
            return;
        };
        let changed = panel.update(cx, |panel, cx| panel.redo(cx));
        window.focus(&panel.read(cx).focus_handle(cx), cx);
        if changed {
            self.set_status("Redo", cx);
        }
    }

    // ------------------------------------------------------------------
    // Disassembly views
    // ------------------------------------------------------------------

    /// Open (or focus) a disassembly view for this workspace.
    pub fn open_disasm_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let tab = self.open_disasm_for(true, window, cx);
        let doc_name = self.doc.read(cx).name.clone();
        window.focus(&tab.read(cx).focus_handle(cx), cx);
        self.set_status(
            format!("Disassembly: {doc_name} — choose a section and architecture"),
            cx,
        );
    }

    /// Open an additional disassembly view in this workspace.
    pub fn new_disasm_view(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let tab = self.open_disasm_for(false, window, cx);
        let doc_name = self.doc.read(cx).name.clone();
        window.focus(&tab.read(cx).focus_handle(cx), cx);
        self.set_status(format!("New disassembly view: {doc_name}"), cx);
    }

    /// Open an additional hex view in this workspace sharing the document.
    pub fn new_hex_view(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let app = self.app.clone();
        let doc = self.doc.clone();
        let root = cx.entity().downgrade();
        let id = self.id;
        let layout = self.layout;
        let panel = cx.new(|cx| {
            FilePanel::new(id, doc, layout, app.downgrade(), root, cx)
        });
        let panel_id = PanelId::from(panel.entity_id());
        let handle = panel_handle(panel.clone());
        self.hex_tabs.retain(|weak| weak.upgrade().is_some());
        self.hex_tabs.push(panel.downgrade());
        self.dock_area.update(cx, |area, cx| {
            area.add_panel_view(handle, DockPlacement::Center, None, window, cx);
            area.select_panel(panel_id, window, cx);
        });
        window.focus(&panel.read(cx).focus_handle(cx), cx);
        let name = self.doc.read(cx).name.clone();
        self.set_status(format!("New hex view: {name}"), cx);
    }

    /// Jump to an instruction reference from another view: open or focus a
    /// disassembly view, switch to the section and select the instruction.
    pub fn reveal_disasm(
        &mut self,
        _doc_id: u64,
        section_offset: u64,
        section_name: String,
        address: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let doc_name = self.doc.read(cx).name.clone();
        let tab = self.open_disasm_for(true, window, cx);
        tab.update(cx, |tab, cx| {
            tab.goto_location(section_offset, &section_name, address, window, cx);
        });
        window.focus(&tab.read(cx).focus_handle(cx), cx);
        self.set_status(
            format!("Disassembly: {doc_name} at {address:#X}"),
            cx,
        );
    }

    fn close_active_disasm(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(panel_id) = self
            .app
            .read(cx)
            .workspace(self.id)
            .and_then(|entry| entry.active_disasm)
        else {
            return;
        };
        let tab = self.disasm_tabs.iter().find_map(|weak| {
            let tab = self.weak_in_dock(weak, cx)?;
            (PanelId::from(tab.entity_id()) == panel_id).then_some(tab)
        });
        if let Some(tab) = tab {
            let name = tab.read(cx).doc_name().to_string();
            self.dock_area.update(cx, |area, cx| {
                area.remove_panel(tab, window, cx);
            });
            let id = self.id;
            self.app.update(cx, |app, cx| {
                app.clear_active_panel(id, PanelSlot::Disasm, panel_id);
                cx.notify();
            });
            self.set_status(format!("Closed disassembly view for {name}"), cx);
        }
    }

    fn on_disassemble(&mut self, _: &Disassemble, window: &mut Window, cx: &mut Context<Self>) {
        self.open_disasm_tab(window, cx);
    }

    // ------------------------------------------------------------------
    // Strings / Map views
    // ------------------------------------------------------------------

    /// Open (or focus) the Strings explorer view for this workspace.
    pub fn open_strings_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let doc_name = self.doc.read(cx).name.clone();
        let existing = self
            .strings_tabs
            .iter()
            .find_map(|weak| self.weak_in_dock(weak, cx));
        if let Some(tab) = existing {
            let panel_id = PanelId::from(tab.entity_id());
            self.dock_area.update(cx, |area, cx| {
                area.select_panel(panel_id, window, cx);
            });
            window.focus(&tab.read(cx).focus_handle(cx), cx);
            self.set_status(format!("Strings: {doc_name}"), cx);
            return;
        }
        let app = self.app.clone();
        let doc = self.doc.clone();
        let root = cx.entity().downgrade();
        let tab = cx.new(|cx| StringsPanel::new(doc, app, root, window, cx));
        let panel_id = PanelId::from(tab.entity_id());
        let handle = panel_handle(tab.clone());
        self.strings_tabs.retain(|weak| weak.upgrade().is_some());
        self.strings_tabs.push(tab.downgrade());
        self.dock_area.update(cx, |area, cx| {
            area.add_panel_view(handle, DockPlacement::Center, None, window, cx);
            area.select_panel(panel_id, window, cx);
        });
        window.focus(&tab.read(cx).focus_handle(cx), cx);
        self.set_status(format!("Strings: {doc_name}"), cx);
    }

    fn close_active_strings(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(panel_id) = self
            .app
            .read(cx)
            .workspace(self.id)
            .and_then(|entry| entry.active_strings)
        else {
            return;
        };
        let tab = self.strings_tabs.iter().find_map(|weak| {
            let tab = self.weak_in_dock(weak, cx)?;
            (PanelId::from(tab.entity_id()) == panel_id).then_some(tab)
        });
        if let Some(tab) = tab {
            let name = tab.read(cx).doc_name().to_string();
            self.dock_area.update(cx, |area, cx| {
                area.remove_panel(tab, window, cx);
            });
            let id = self.id;
            self.app.update(cx, |app, cx| {
                app.clear_active_panel(id, PanelSlot::Strings, panel_id);
                cx.notify();
            });
            self.set_status(format!("Closed strings view for {name}"), cx);
        }
    }

    /// Open (or focus) a Byte Map / Entropy view for this workspace.
    pub fn open_map_tab(
        &mut self,
        kind: MapKind,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let doc_name = self.doc.read(cx).name.clone();
        let existing = self.map_tabs.iter().find_map(|weak| {
            let tab = self.weak_in_dock(weak, cx)?;
            (tab.read(cx).kind() == kind).then_some(tab)
        });
        if let Some(tab) = existing {
            let panel_id = PanelId::from(tab.entity_id());
            self.dock_area.update(cx, |area, cx| {
                area.select_panel(panel_id, window, cx);
            });
            window.focus(&tab.read(cx).focus_handle(cx), cx);
            self.set_status(format!("{}: {doc_name}", kind_heading(kind)), cx);
            return;
        }
        let app = self.app.clone();
        let doc = self.doc.clone();
        let root = cx.entity().downgrade();
        let tab = cx.new(|cx| MapPanel::new(kind, doc, app, root, cx));
        let panel_id = PanelId::from(tab.entity_id());
        let handle = panel_handle(tab.clone());
        self.map_tabs.retain(|weak| weak.upgrade().is_some());
        self.map_tabs.push(tab.downgrade());
        self.dock_area.update(cx, |area, cx| {
            area.add_panel_view(handle, DockPlacement::Center, None, window, cx);
            area.select_panel(panel_id, window, cx);
        });
        window.focus(&tab.read(cx).focus_handle(cx), cx);
        self.set_status(format!("{}: {doc_name}", kind_heading(kind)), cx);
    }

    fn close_active_map(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(panel_id) = self
            .app
            .read(cx)
            .workspace(self.id)
            .and_then(|entry| entry.active_map)
        else {
            return;
        };
        let tab = self.map_tabs.iter().find_map(|weak| {
            let tab = self.weak_in_dock(weak, cx)?;
            (PanelId::from(tab.entity_id()) == panel_id).then_some(tab)
        });
        if let Some(tab) = tab {
            let name = tab.read(cx).doc_name().to_string();
            self.dock_area.update(cx, |area, cx| {
                area.remove_panel(tab, window, cx);
            });
            let id = self.id;
            self.app.update(cx, |app, cx| {
                app.clear_active_panel(id, PanelSlot::Map, panel_id);
                cx.notify();
            });
            self.set_status(format!("Closed map view for {name}"), cx);
        }
    }

    fn on_open_strings(&mut self, _: &OpenStrings, window: &mut Window, cx: &mut Context<Self>) {
        self.open_strings_tab(window, cx);
    }

    fn on_open_byte_map(&mut self, _: &OpenByteMap, window: &mut Window, cx: &mut Context<Self>) {
        self.open_map_tab(MapKind::ByteMap, window, cx);
    }

    fn on_open_entropy(&mut self, _: &OpenEntropy, window: &mut Window, cx: &mut Context<Self>) {
        self.open_map_tab(MapKind::Entropy, window, cx);
    }

    /// Select a byte range in this workspace's hex view (jump from auxiliary
    /// views).
    pub fn reveal_range(
        &mut self,
        _doc_id: u64,
        start: u64,
        length: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(panel) = self.current_hex_panel(cx) {
            let panel_id = PanelId::from(panel.entity_id());
            self.dock_area.update(cx, |area, cx| {
                area.select_panel(panel_id, window, cx);
            });
            panel.update(cx, |panel, cx| panel.select_range(start, length, cx));
            window.focus(&panel.read(cx).focus_handle(cx), cx);
        }
        self.set_status(
            format!("Revealed {} ({} bytes)", hex_offset(start), length),
            cx,
        );
    }

    // ------------------------------------------------------------------
    // Optional dock panels: Navigator and Data at Cursor
    // ------------------------------------------------------------------

    fn toggle_navigator(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(tab) = self
            .navigator
            .as_ref()
            .and_then(|weak| self.weak_in_dock(weak, cx))
        {
            self.dock_area.update(cx, |area, cx| {
                area.remove_panel(tab, window, cx);
            });
            self.navigator = None;
            cx.notify();
            return;
        }
        let root = cx.entity().downgrade();
        let doc = self.doc.clone();
        let tab = cx.new(|cx| SymbolsPanel::new(doc, root, window, cx));
        self.navigator = Some(tab.downgrade());
        let panel_id = PanelId::from(tab.entity_id());
        self.dock_area.update(cx, |area, cx| {
            area.add_panel_view(
                panel_handle(tab.clone()),
                DockPlacement::Right,
                Some(px(280.0)),
                window,
                cx,
            );
            area.set_dock_collapsible(DockPlacement::Right, true, window, cx);
            if !area.is_dock_open(DockPlacement::Right) {
                area.toggle_dock(DockPlacement::Right, window, cx);
            }
            area.select_panel(panel_id, window, cx);
        });
        window.focus(&tab.read(cx).focus_handle(cx), cx);
        cx.notify();
    }

    fn open_cursor_data(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let existing = self
            .cursor_panel
            .as_ref()
            .and_then(|weak| self.weak_in_dock(weak, cx));
        let tab = if let Some(tab) = existing {
            tab
        } else {
            let root = cx.entity().downgrade();
            let app = self.app.clone();
            let tab = cx.new(|cx| CursorDataPanel::new(app, root, cx));
            self.cursor_panel = Some(tab.downgrade());
            self.dock_area.update(cx, |area, cx| {
                area.add_panel_view(
                    panel_handle(tab.clone()),
                    DockPlacement::Bottom,
                    Some(px(200.0)),
                    window,
                    cx,
                );
                area.set_dock_collapsible(DockPlacement::Bottom, true, window, cx);
            });
            tab
        };
        let panel_id = PanelId::from(tab.entity_id());
        self.dock_area.update(cx, |area, cx| {
            if !area.is_dock_open(DockPlacement::Bottom) {
                area.toggle_dock(DockPlacement::Bottom, window, cx);
            }
            area.select_panel(panel_id, window, cx);
        });
        cx.notify();
    }

    pub(crate) fn toggle_navigator_action(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.toggle_navigator(window, cx);
    }

    pub(crate) fn open_cursor_data_action(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_cursor_data(window, cx);
    }

    fn open_structures_panel(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let existing = self
            .structures_panel
            .as_ref()
            .and_then(|weak| self.weak_in_dock(weak, cx));
        let tab = if let Some(tab) = existing {
            tab
        } else {
            let root = cx.entity().downgrade();
            let doc = self.doc.clone();
            let tab = cx.new(|cx| StructuresPanel::new(doc, root, window, cx));
            self.structures_panel = Some(tab.downgrade());
            self.dock_area.update(cx, |area, cx| {
                area.add_panel_view(
                    panel_handle(tab.clone()),
                    DockPlacement::Bottom,
                    Some(px(220.0)),
                    window,
                    cx,
                );
                area.set_dock_collapsible(DockPlacement::Bottom, true, window, cx);
            });
            tab
        };
        let panel_id = PanelId::from(tab.entity_id());
        self.dock_area.update(cx, |area, cx| {
            if !area.is_dock_open(DockPlacement::Bottom) {
                area.toggle_dock(DockPlacement::Bottom, window, cx);
            }
            area.select_panel(panel_id, window, cx);
        });
        self.set_status("Structures panel", cx);
        cx.notify();
    }

    pub(crate) fn open_structures_action(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_structures_panel(window, cx);
    }

    fn open_dependency_panel(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let existing = self
            .dependency_panel
            .as_ref()
            .and_then(|weak| self.weak_in_dock(weak, cx));
        let tab = if let Some(tab) = existing {
            tab
        } else {
            let root = cx.entity().downgrade();
            let doc = self.doc.clone();
            let app = self.app.clone();
            let tab = cx.new(|cx| DependencyPanel::new(doc, app, root, window, cx));
            self.dependency_panel = Some(tab.downgrade());
            self.dock_area.update(cx, |area, cx| {
                area.add_panel_view(
                    panel_handle(tab.clone()),
                    DockPlacement::Bottom,
                    Some(px(230.0)),
                    window,
                    cx,
                );
                area.set_dock_collapsible(DockPlacement::Bottom, true, window, cx);
            });
            tab
        };
        let panel_id = PanelId::from(tab.entity_id());
        self.dock_area.update(cx, |area, cx| {
            if !area.is_dock_open(DockPlacement::Bottom) {
                area.toggle_dock(DockPlacement::Bottom, window, cx);
            }
            area.select_panel(panel_id, window, cx);
        });
        self.set_status("Register dependency panel", cx);
        cx.notify();
    }

    fn open_compare_panel(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let existing = self
            .compare_panel
            .as_ref()
            .and_then(|weak| self.weak_in_dock(weak, cx));
        let tab = if let Some(tab) = existing {
            tab
        } else {
            let root = cx.entity().downgrade();
            let doc = self.doc.clone();
            let host = self.host.clone();
            let tab = cx.new(|cx| ComparePanel::new(doc, root, host, window, cx));
            self.compare_panel = Some(tab.downgrade());
            self.dock_area.update(cx, |area, cx| {
                area.add_panel_view(
                    panel_handle(tab.clone()),
                    DockPlacement::Bottom,
                    Some(px(240.0)),
                    window,
                    cx,
                );
                area.set_dock_collapsible(DockPlacement::Bottom, true, window, cx);
            });
            tab
        };
        let panel_id = PanelId::from(tab.entity_id());
        self.dock_area.update(cx, |area, cx| {
            if !area.is_dock_open(DockPlacement::Bottom) {
                area.toggle_dock(DockPlacement::Bottom, window, cx);
            }
            area.select_panel(panel_id, window, cx);
        });
        window.focus(&tab.read(cx).focus_handle(cx), cx);
        self.set_status("Binary compare panel", cx);
        cx.notify();
    }

    pub(crate) fn open_compare_action(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.open_compare_panel(window, cx);
    }

    pub(crate) fn open_dependency_action(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_dependency_panel(window, cx);
    }

    fn open_instruction_search_panel(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let existing = self
            .instruction_search_panel
            .as_ref()
            .and_then(|weak| self.weak_in_dock(weak, cx));
        let tab = if let Some(tab) = existing {
            tab
        } else {
            let root = cx.entity().downgrade();
            let doc = self.doc.clone();
            let app = self.app.clone();
            let tab = cx.new(|cx| InstructionSearchPanel::new(doc, app, root, window, cx));
            self.instruction_search_panel = Some(tab.downgrade());
            self.dock_area.update(cx, |area, cx| {
                area.add_panel_view(
                    panel_handle(tab.clone()),
                    DockPlacement::Bottom,
                    Some(px(230.0)),
                    window,
                    cx,
                );
                area.set_dock_collapsible(DockPlacement::Bottom, true, window, cx);
            });
            tab
        };
        let panel_id = PanelId::from(tab.entity_id());
        self.dock_area.update(cx, |area, cx| {
            if !area.is_dock_open(DockPlacement::Bottom) {
                area.toggle_dock(DockPlacement::Bottom, window, cx);
            }
            area.select_panel(panel_id, window, cx);
        });
        window.focus(&tab.read(cx).focus_handle(cx), cx);
        self.set_status("Code search panel", cx);
        cx.notify();
    }

    pub(crate) fn open_instruction_search_action(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_instruction_search_panel(window, cx);
    }

    pub(crate) fn toggle_bottom_dock(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.toggle_dock(DockPlacement::Bottom, window, cx);
    }

    fn toggle_dock(
        &mut self,
        placement: DockPlacement,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.dock_area.update(cx, |area, cx| {
            area.toggle_dock(placement, window, cx);
        });
        cx.notify();
    }

    // ------------------------------------------------------------------
    // Actions
    // ------------------------------------------------------------------

    fn on_new_doc(&mut self, _: &NewDoc, window: &mut Window, cx: &mut Context<Self>) {
        self.new_doc(window, cx);
    }

    fn on_open_path(&mut self, _: &OpenPath, window: &mut Window, cx: &mut Context<Self>) {
        self.open_file_dialog(window, cx);
    }

    fn on_save_doc(&mut self, _: &SaveDoc, window: &mut Window, cx: &mut Context<Self>) {
        self.save_active(window, cx);
    }

    fn on_save_as(&mut self, _: &SaveAs, window: &mut Window, cx: &mut Context<Self>) {
        self.save_active_as(window, cx);
    }

    fn on_close_tab(&mut self, _: &CloseTab, window: &mut Window, cx: &mut Context<Self>) {
        self.close_active(window, cx);
    }

    fn on_undo(&mut self, _: &UndoEdit, window: &mut Window, cx: &mut Context<Self>) {
        self.undo_active(window, cx);
    }

    fn on_redo(&mut self, _: &RedoEdit, window: &mut Window, cx: &mut Context<Self>) {
        self.redo_active(window, cx);
    }

    fn on_next_tab(&mut self, _: &NextTab, window: &mut Window, cx: &mut Context<Self>) {
        self.host_update(cx, |host, cx| host.cycle_workspace(1, window, cx));
    }

    fn on_prev_tab(&mut self, _: &PrevTab, window: &mut Window, cx: &mut Context<Self>) {
        self.host_update(cx, |host, cx| host.cycle_workspace(-1, window, cx));
    }

    fn on_toggle_left(&mut self, _: &ToggleLeftDock, window: &mut Window, cx: &mut Context<Self>) {
        self.toggle_navigator(window, cx);
    }

    fn on_toggle_bottom(
        &mut self,
        _: &ToggleBottomDock,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.toggle_dock(DockPlacement::Bottom, window, cx);
    }

    fn on_toggle_navigator(
        &mut self,
        _: &ToggleNavigator,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.toggle_navigator(window, cx);
    }

    fn on_open_cursor_data(
        &mut self,
        _: &OpenCursorData,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_cursor_data(window, cx);
    }

    fn on_open_structures(
        &mut self,
        _: &OpenStructures,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_structures_panel(window, cx);
    }

    fn on_open_instruction_search(
        &mut self,
        _: &OpenInstructionSearch,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_instruction_search_panel(window, cx);
    }

    fn on_open_compare(&mut self, _: &OpenCompare, window: &mut Window, cx: &mut Context<Self>) {
        self.open_compare_panel(window, cx);
    }

    fn on_open_dependencies(
        &mut self,
        _: &OpenDependencies,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_dependency_panel(window, cx);
    }

    fn on_new_hex_view(
        &mut self,
        _: &NewHexView,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.new_hex_view(window, cx);
    }

    fn on_new_disasm_view(
        &mut self,
        _: &NewDisasmView,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.new_disasm_view(window, cx);
    }

    fn on_pop_out_workspace(
        &mut self,
        _: &PopOutWorkspace,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let id = self.id;
        self.host_update(cx, |host, cx| host.pop_out_workspace(id, window, cx));
    }

    fn on_dock_workspace(
        &mut self,
        _: &DockWorkspace,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let id = self.id;
        self.host_update(cx, |host, cx| host.dock_workspace(id, window, cx));
    }

    // ------------------------------------------------------------------
    // Rendering
    // ------------------------------------------------------------------

    fn disasm_menu_state(&self, cx: &App) -> Option<DisasmMenuState> {
        let active = self.active_disasm_panel(cx)?;
        let mut state = active.read(cx).menu_state();
        if !active.read(cx).is_graph()
            && let Some(graph) = self.graph_panel(cx)
        {
            let graph_state = graph.read(cx).menu_state();
            state.graph_depth = graph_state.graph_depth;
            state.graph_include_callers = graph_state.graph_include_callers;
            state.graph_has_functions = graph_state.graph_has_functions;
            state.graph_has_expanded = graph_state.graph_has_expanded;
        }
        Some(state)
    }

    pub(crate) fn apply_disasm_menu_action(
        &mut self,
        action: DisasmMenuAction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match &action {
            DisasmMenuAction::ImportTrace => {
                self.import_trace_dialog(window, cx);
                return;
            }
            DisasmMenuAction::ShowListing => {
                self.open_disasm_tab(window, cx);
                return;
            }
            DisasmMenuAction::ShowGraph => {
                self.open_graph_tab(window, cx);
                return;
            }
            DisasmMenuAction::SetArmPushPopAliases(enabled) => {
                let mut options = self
                    .app
                    .read(cx)
                    .disasm_options;
                options.arm_push_pop_aliases = *enabled;
                self.app.update(cx, |app, cx| {
                    app.disasm_options = options;
                    cx.notify();
                });
                let tabs: Vec<_> = self
                    .disasm_tabs
                    .iter()
                    .filter_map(|weak| self.weak_in_dock(weak, cx))
                    .collect();
                for tab in tabs {
                    tab.update(cx, |panel, cx| panel.set_options(options, cx));
                }
                cx.notify();
                return;
            }
            DisasmMenuAction::DecreaseGraphDepth
            | DisasmMenuAction::IncreaseGraphDepth
            | DisasmMenuAction::ToggleGraphCallers
            | DisasmMenuAction::CollapseGraphListings => {
                let target = match self.active_disasm_panel(cx) {
                    Some(panel) if panel.read(cx).is_graph() => panel,
                    _ => self.open_graph_for(window, cx),
                };
                target.update(cx, |panel, cx| panel.apply_menu_action(action, cx));
                window.focus(&target.read(cx).focus_handle(cx), cx);
                cx.notify();
                return;
            }
            _ => {}
        }
        let Some(panel) = self.active_disasm_panel(cx) else {
            self.set_status("Open a Disassembly view first", cx);
            return;
        };
        panel.update(cx, |panel, cx| panel.apply_menu_action(action, cx));
        window.focus(&panel.read(cx).focus_handle(cx), cx);
        cx.notify();
    }

    /// Prompt for a trace JSON file and apply it to every disassembly tab in
    /// this workspace. Tabs share the same document, so one mapping applies to
    /// all listings and CFG graphs.
    pub(crate) fn import_trace_dialog(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Import trace".into()),
        });
        cx.spawn_in(window, async move |this, window| {
            let result = receiver.await;
            let _ = window.update(|_window, cx| {
                let Some(this) = this.upgrade() else {
                    return;
                };
                this.update(cx, |workspace, cx| match result {
                    Ok(Ok(Some(paths))) if !paths.is_empty() => {
                        let path = paths[0].clone();
                        let tabs: Vec<_> = workspace
                            .disasm_tabs
                            .iter()
                            .filter_map(|weak| workspace.weak_in_dock(weak, cx))
                            .collect();
                        if tabs.is_empty() {
                            workspace.set_status(
                                "Open a Disassembly tab before importing a trace",
                                cx,
                            );
                            return;
                        }
                        let mut first_error = None;
                        let mut applied = 0usize;
                        let mut status = None;
                        for tab in tabs {
                            match tab.update(cx, |panel, cx| {
                                let result = panel.import_trace_file(&path, cx);
                                if result.is_ok() {
                                    status = panel.trace_status();
                                }
                                result
                            }) {
                                Ok(()) => applied += 1,
                                Err(err) => {
                                    first_error.get_or_insert(err);
                                }
                            }
                        }
                        if applied > 0 {
                            workspace.set_status(
                                status.unwrap_or_else(|| {
                                    format!(
                                        "Imported trace {} into {applied} disassembly tab(s)",
                                        path.display()
                                    )
                                }),
                                cx,
                            );
                        } else if let Some(err) = first_error {
                            workspace.set_status(format!("Trace import failed: {err}"), cx);
                        }
                    }
                    Ok(Ok(_)) => {}
                    Ok(Err(err)) => {
                        workspace.set_status(format!("File picker error: {err}"), cx);
                    }
                    Err(_) => {}
                });
            });
        })
        .detach();
    }

    /// Compact application menu strip in the workspace toolbar: File and
    /// Disassembly options that would otherwise fill the disassembly header.
    fn render_app_menus(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let disasm_root = cx.entity().downgrade();
        let slice_root = cx.entity().downgrade();
        let macho_slices = self.doc.read(cx).macho_slices().to_vec();
        let selected_slice = self.doc.read(cx).macho_slice_index();
        let host = self.host.clone();
        let id = self.id;
        h_flex()
            .items_center()
            .gap_0p5()
            .flex_shrink_0()
            .child(
                Button::new("app-menu-file")
                    .xsmall()
                    .ghost()
                    .label("File ▾")
                    .tooltip("Workspace, file, view and panel commands")
                    .dropdown_menu(move |menu, window, cx| {
                        let mut menu = menu
                            .item(PopupMenuItem::new("New Workspace").action(Box::new(NewDoc)))
                            .item(PopupMenuItem::new("Open…").action(Box::new(OpenPath)))
                            .item(PopupMenuItem::new("Save").action(Box::new(SaveDoc)))
                            .item(PopupMenuItem::new("Save As…").action(Box::new(SaveAs)))
                            .item(PopupMenuItem::new("Close Tab / Workspace").action(Box::new(CloseTab)));
                        if macho_slices.len() > 1 {
                            let slices = macho_slices.clone();
                            let root = slice_root.clone();
                            menu = menu.submenu("Mach-O Slice", window, cx, move |mut submenu, _, _| {
                                for slice in &slices {
                                    let index = slice.index;
                                    let root = root.clone();
                                    submenu = submenu.item(
                                        PopupMenuItem::new(format!("{} — {}", index, slice.label()))
                                            .checked(index == selected_slice)
                                            .on_click(move |_, _, cx| {
                                                if let Some(root) = root.upgrade() {
                                                    root.update(cx, |root, cx| {
                                                        root.select_macho_slice(index, cx);
                                                    });
                                                }
                                            }),
                                    );
                                }
                                submenu
                            });
                        }
                        let mut menu = menu
                            .separator()
                            .item(
                                PopupMenuItem::new("New Hex View")
                                    .action(Box::new(NewHexView)),
                            )
                            .item(
                                PopupMenuItem::new("New Disassembly View")
                                    .action(Box::new(NewDisasmView)),
                            )
                            .item(
                                PopupMenuItem::new("Disassemble").action(Box::new(Disassemble)),
                            )
                            .item(PopupMenuItem::new("Strings").action(Box::new(OpenStrings)))
                            .item(PopupMenuItem::new("Byte Map").action(Box::new(OpenByteMap)))
                            .item(PopupMenuItem::new("Entropy").action(Box::new(OpenEntropy)))
                            .separator()
                            .item(
                                PopupMenuItem::new("Navigator Panel")
                                    .action(Box::new(ToggleNavigator)),
                            )
                            .item(
                                PopupMenuItem::new("Data at Cursor Panel")
                                    .action(Box::new(OpenCursorData)),
                            )
                            .item(
                                PopupMenuItem::new("Structures Panel")
                                    .action(Box::new(OpenStructures)),
                            )
                            .item(
                                PopupMenuItem::new("Code Search Panel")
                                    .action(Box::new(OpenInstructionSearch)),
                            )
                            .item(
                                PopupMenuItem::new("Register Dependencies Panel")
                                    .action(Box::new(OpenDependencies)),
                            )
                            .item(
                                PopupMenuItem::new("Binary Compare Panel")
                                    .action(Box::new(OpenCompare)),
                            )
                            .separator();
                        let host_pop = host.clone();
                        menu = menu.item(
                            PopupMenuItem::new("Pop Out Workspace").on_click(move |_, window, cx| {
                                if let Some(host) = host_pop.upgrade() {
                                    host.update(cx, |host, cx| {
                                        host.pop_out_workspace(id, window, cx)
                                    });
                                }
                            }),
                        );
                        let host_dock = host.clone();
                        menu = menu.item(
                            PopupMenuItem::new("Dock Workspace Back").on_click(move |_, window, cx| {
                                if let Some(host) = host_dock.upgrade() {
                                    host.update(cx, |host, cx| {
                                        host.dock_workspace(id, window, cx)
                                    });
                                }
                            }),
                        );
                        let _ = (&host, cx);
                        menu
                    }),
            )
            .child(
                Button::new("app-menu-disasm")
                    .xsmall()
                    .ghost()
                    .label("Disassembly ▾")
                    .tooltip("Sections, architecture, views, overlays and graph options")
                    .dropdown_menu(move |menu, window, cx| {
                        build_disassembly_menu(disasm_root.clone(), menu, window, cx)
                    }),
            )
    }

    fn render_top_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let (dirty, doc_name) = {
            let doc = self.doc.read(cx);
            (doc.buffer.is_dirty(), doc.name.clone())
        };
        let active_layout = self
            .current_hex_panel(cx)
            .map(|panel| panel.read(cx).layout())
            .unwrap_or(self.layout);
        let active_disasm = self.entry_active(PanelSlot::Disasm, cx);
        let active_strings = self.entry_active(PanelSlot::Strings, cx);
        let active_map = self.entry_active(PanelSlot::Map, cx);
        let navigator_open = self
            .navigator
            .as_ref()
            .and_then(|weak| self.weak_in_dock(weak, cx))
            .is_some();

        let mono = cx.theme().mono_font_family.clone();
        h_flex()
            .h(px(48.0))
            .w_full()
            .flex_shrink_0()
            .px_3()
            .gap_2()
            .items_center()
            .bg(rgb(theme::BAR_BG))
            .border_b_1()
            .border_color(rgb(theme::BORDER))
            .child(
                h_flex()
                    .items_center()
                    .gap_2()
                    .flex_shrink_0()
                    .child(
                        div()
                            .w(px(22.0))
                            .h(px(22.0))
                            .rounded_md()
                            .bg(rgb(theme::ACCENT_SOFT))
                            .border_1()
                            .border_color(rgb(theme::ACCENT))
                            .flex()
                            .items_center()
                            .justify_center()
                            .font_family(mono)
                            .font_semibold()
                            .text_size(px(11.0))
                            .text_color(rgb(theme::ACCENT))
                            .child("0x"),
                    )
                    .child(
                        div()
                            .text_size(px(14.0))
                            .font_semibold()
                            .text_color(rgb(theme::TEXT))
                            .child("Binox"),
                    ),
            )
            .child(self.render_app_menus(cx))
            .child(
                div()
                    .w(px(1.0))
                    .h(px(22.0))
                    .bg(rgb(theme::BORDER))
                    .flex_shrink_0(),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .items_center()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(Input::new(&self.path_input).small()),
                    ),
            )
            .child(
                Button::new("btn-open")
                    .small()
                    .outline()
                    .label("Open")
                    .tooltip("Browse for a file to open (Ctrl+O) — Enter in the path bar opens typed paths")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.open_file_dialog(window, cx);
                    })),
            )
            .child(
                Button::new("btn-new")
                    .small()
                    .ghost()
                    .label("New")
                    .tooltip("New workspace with an untitled document (Ctrl+N)")
                    .on_click(cx.listener(|this, _, window, cx| this.new_doc(window, cx))),
            )
            .child(
                Button::new("btn-save")
                    .small()
                    .primary()
                    .label(if dirty { "Save*" } else { "Save" })
                    .tooltip("Save the active document (Ctrl+S)")
                    .on_click(cx.listener(|this, _, window, cx| this.save_active(window, cx))),
            )
            .child(
                Button::new("btn-save-as")
                    .small()
                    .ghost()
                    .label("Save As")
                    .tooltip("Save to the path in the address bar (Ctrl+Shift+S)")
                    .on_click(cx.listener(|this, _, window, cx| this.save_active_as(window, cx))),
            )
            .child(
                Button::new("btn-close")
                    .small()
                    .ghost()
                    .label("Close")
                    .tooltip("Close the active tab or workspace (Ctrl+W)")
                    .on_click(cx.listener(|this, _, window, cx| this.close_active(window, cx))),
            )
            .child(
                h_flex()
                    .items_center()
                    .gap_0p5()
                    .flex_shrink_0()
                    .child(
                        div()
                            .pr_1()
                            .text_size(px(9.5))
                            .font_semibold()
                            .text_color(rgb(theme::FAINT))
                            .child("LAYOUT"),
                    )
                    .children(HexLayout::ALL.into_iter().enumerate().map(|(ix, layout)| {
                        let active = layout == active_layout;
                        Button::new(("layout-btn", ix))
                            .xsmall()
                            .ghost()
                            .label(layout.label())
                            .tooltip(layout.description())
                            .selected(active)
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.set_layout(layout, window, cx);
                            }))
                    })),
            )
            .child(
                Button::new("btn-disasm")
                    .small()
                    .ghost()
                    .label("Disasm")
                    .selected(active_disasm)
                    .tooltip("Open a disassembly view for this workspace (Ctrl+D)")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.open_disasm_tab(window, cx);
                    })),
            )
            .child(
                Button::new("btn-strings")
                    .xsmall()
                    .ghost()
                    .label("Strings")
                    .selected(active_strings)
                    .tooltip("Scan this workspace's file for strings (ASCII / UTF-8 / UTF-16)")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.open_strings_tab(window, cx);
                    })),
            )
            .child(
                Button::new("btn-map")
                    .xsmall()
                    .ghost()
                    .label("Map")
                    .selected(active_map)
                    .tooltip("Open the 2D byte map for this workspace's file")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.open_map_tab(MapKind::ByteMap, window, cx);
                    })),
            )
            .child(
                Button::new("btn-entropy")
                    .xsmall()
                    .ghost()
                    .label("Entropy")
                    .selected(active_map)
                    .tooltip("Open the Shannon entropy map for this workspace's file")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.open_map_tab(MapKind::Entropy, window, cx);
                    })),
            )
            .child(
                Button::new("btn-navigator")
                    .xsmall()
                    .ghost()
                    .label("Navigator")
                    .selected(navigator_open)
                    .tooltip("Open/close the optional Functions/Imports/Symbols navigator panel")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.toggle_navigator(window, cx);
                    })),
            )
            .child(
                Button::new("btn-structures")
                    .xsmall()
                    .ghost()
                    .label("Structs")
                    .tooltip("Open/close the user-defined structures panel")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.open_structures_panel(window, cx);
                    })),
            )
            .child(
                Button::new("btn-code-search")
                    .xsmall()
                    .ghost()
                    .label("Search")
                    .tooltip("Open/close the instruction and value search panel")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.open_instruction_search_panel(window, cx);
                    })),
            )
            .child(
                Button::new("btn-dependencies")
                    .xsmall()
                    .ghost()
                    .label("Deps")
                    .tooltip("Open/close the register dependency panel")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.open_dependency_panel(window, cx);
                    })),
            )
            .child(
                Button::new("btn-compare")
                    .xsmall()
                    .ghost()
                    .label("Compare")
                    .tooltip("Open/close the binary comparison panel")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.open_compare_panel(window, cx);
                    })),
            )
            .child(
                div()
                    .max_w(px(200.0))
                    .min_w_0()
                    .flex()
                    .items_center()
                    .gap_1p5()
                    .when(dirty, |el| {
                        el.child(
                            div()
                                .w(px(7.0))
                                .h(px(7.0))
                                .flex_shrink_0()
                                .rounded_full()
                                .bg(rgb(theme::DIRTY)),
                        )
                    })
                    .child(
                        div()
                            .min_w_0()
                            .text_size(px(11.5))
                            .text_color(rgb(theme::MUTED))
                            .child(doc_name),
                    ),
            )
    }

    fn dock_button(
        &self,
        id: &'static str,
        icon: IconName,
        placement: DockPlacement,
        tooltip: &'static str,
        cx: &mut Context<Self>,
    ) -> Button {
        let open = self.dock_area.read(cx).is_dock_open(placement);
        Button::new(id)
            .ghost()
            .xsmall()
            .icon(icon)
            .tooltip(tooltip)
            .selected(open)
            .on_click(cx.listener(move |this, _, window, cx| {
                this.toggle_dock(placement, window, cx);
            }))
    }
}

impl Render for Workspace {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let status = self.status.clone();
        let navigator_open = self
            .navigator
            .as_ref()
            .and_then(|weak| self.weak_in_dock(weak, cx))
            .is_some();
        #[allow(clippy::type_complexity)]
        let active_info: Option<(
            SharedString,
            bool,
            u64,
            u64,
            usize,
            u64,
            usize,
            Option<String>,
            Option<(String, bool)>,
        )> = {
            let doc = self.doc.read(cx);
            let app = self.app.read(cx);
            let entry = app.workspace(self.id);
            let cursor = entry.map(|e| e.cursor).unwrap_or(0);
            let address_text = self
                .current_hex_panel(cx)
                .and_then(|panel| panel.read(cx).cursor_address_text(cx));
            let notice = if let Some(backing) = doc.backing_notice() {
                Some((backing, true))
            } else {
                match doc.detection() {
                    crate::binary::DetectionStatus::Recognized(_) => None,
                    status => Some((status.message(), false)),
                }
            };
            Some((
                doc.name.clone(),
                doc.buffer.is_dirty(),
                doc.buffer.len(),
                cursor,
                doc.buffer.undo_depth(),
                doc.buffer.owned_bytes(),
                doc.buffer.piece_count(),
                address_text,
                notice,
            ))
        };

        let bottom_toggle = self.dock_button(
            "status-toggle-bottom",
            IconName::PanelBottom,
            DockPlacement::Bottom,
            "Toggle Tools / Data at Cursor panel (Ctrl+J)",
            cx,
        );
        let navigator_toggle = Button::new("status-toggle-right")
            .ghost()
            .xsmall()
            .label("Navigator")
            .tooltip("Optional Functions/Imports/Symbols panel (Ctrl+B)")
            .selected(navigator_open)
            .on_click(cx.listener(|this, _, window, cx| {
                this.toggle_navigator(window, cx);
            }));

        let mut bar = StatusBar::new()
            .left(
                h_flex()
                    .items_center()
                    .gap_0p5()
                    .child(navigator_toggle)
                    .child(bottom_toggle),
            )
            .left(
                div()
                    .w(px(1.0))
                    .h(px(14.0))
                    .bg(rgb(theme::BORDER))
                    .mx_1(),
            )
            .left(
                div()
                    .text_size(px(11.5))
                    .text_color(rgb(theme::ASCII_PRINT))
                    .child(status),
            );

        if let Some((
            name,
            dirty,
            len,
            cursor,
            undo_depth,
            owned,
            pieces,
            address_text,
            notice,
        )) = active_info
        {
            let mut right = h_flex()
                .items_center()
                .gap_2()
                .text_size(px(11.5))
                .text_color(rgb(theme::MUTED))
                .child(format!(
                    "{} · cursor {} · {} bytes ({})",
                    name,
                    if len == 0 {
                        "—".to_string()
                    } else {
                        hex_offset(cursor)
                    },
                    len,
                    human_size(len)
                ));
            if let Some((message, stale)) = notice {
                right = right.child(
                    div()
                        .text_size(px(10.5))
                        .text_color(rgb(if stale { theme::DIRTY } else { theme::ACCENT }))
                        .child(message),
                );
            }
            if let Some(address_text) = address_text {
                right = right.child(
                    div()
                        .text_size(px(10.5))
                        .text_color(rgb(theme::ACCENT))
                        .child(address_text),
                );
            }
            right = right
                .child(
                    div()
                        .text_color(rgb(if dirty { theme::DIRTY } else { theme::SUCCESS }))
                        .child(if dirty { "unsaved" } else { "saved" }),
                )
                .child(
                    div()
                        .text_size(px(10.5))
                        .text_color(rgb(theme::FAINT))
                        .child(format!(
                            "undo {} · overlay {} · {} pieces",
                            undo_depth,
                            human_size(owned),
                            pieces
                        )),
                );
            bar = bar.right(right);
        }

        v_flex()
            .id(("workspace-root", self.id))
            .relative()
            .size_full()
            .bg(rgb(theme::APP_BG))
            .text_color(rgb(theme::TEXT))
            .on_action(cx.listener(Self::on_new_doc))
            .on_action(cx.listener(Self::on_open_path))
            .on_action(cx.listener(Self::on_save_doc))
            .on_action(cx.listener(Self::on_save_as))
            .on_action(cx.listener(Self::on_close_tab))
            .on_action(cx.listener(Self::on_undo))
            .on_action(cx.listener(Self::on_redo))
            .on_action(cx.listener(Self::on_next_tab))
            .on_action(cx.listener(Self::on_prev_tab))
            .on_action(cx.listener(Self::on_disassemble))
            .on_action(cx.listener(Self::on_open_strings))
            .on_action(cx.listener(Self::on_open_byte_map))
            .on_action(cx.listener(Self::on_open_entropy))
            .on_action(cx.listener(Self::on_toggle_left))
            .on_action(cx.listener(Self::on_toggle_bottom))
            .on_action(cx.listener(Self::on_toggle_navigator))
            .on_action(cx.listener(Self::on_open_cursor_data))
            .on_action(cx.listener(Self::on_open_structures))
            .on_action(cx.listener(Self::on_open_instruction_search))
            .on_action(cx.listener(Self::on_open_dependencies))
            .on_action(cx.listener(Self::on_open_compare))
            .on_action(cx.listener(Self::on_new_hex_view))
            .on_action(cx.listener(Self::on_new_disasm_view))
            .on_action(cx.listener(Self::on_pop_out_workspace))
            .on_action(cx.listener(Self::on_dock_workspace))
            .on_drop::<ExternalPaths>(cx.listener(Self::on_file_drop))
            .child(self.render_top_bar(cx))
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_hidden()
                    .child(self.dock_area.clone()),
            )
            .child(
                div()
                    .flex_shrink_0()
                    .w_full()
                    .bg(rgb(theme::BAR_BG))
                    .border_t_1()
                    .border_color(rgb(theme::BORDER))
                    .child(bar),
            )
    }
}

fn kind_heading(kind: MapKind) -> &'static str {
    match kind {
        MapKind::ByteMap => "Byte map",
        MapKind::Entropy => "Entropy map",
    }
}
