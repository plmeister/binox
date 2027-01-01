use super::rendering::kind_heading;
use super::*;

fn dock_placement(slot: SiteSlot) -> DockPlacement {
    match slot {
        // The docking backend exposes left/right/bottom edges. A logical "top"
        // site is laid out on the nearest supported edge (right) rather than
        // becoming a special case in the panel-routing code.
        SiteSlot::Top => DockPlacement::Right,
        SiteSlot::Left => DockPlacement::Left,
        SiteSlot::Right => DockPlacement::Right,
        SiteSlot::Bottom => DockPlacement::Bottom,
    }
}

fn default_site_size(placement: DockPlacement) -> Pixels {
    match placement {
        DockPlacement::Left | DockPlacement::Right => px(270.0),
        DockPlacement::Bottom => px(210.0),
        DockPlacement::Center => px(200.0),
    }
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
        let outer_dock_id = format!("binox-dock-{id}");
        let (outer_dock_area, outer_skin) =
            DockSkin::dock_area(outer_dock_id, Some(DOCK_VERSION), window, cx);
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
            InputState::new(window, cx).placeholder("Path to open or save, e.g. ~/file.bin")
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
        let layout = HexLayout::default();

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
            outer_dock_area,
            _outer_skin: outer_skin,
            environments: Vec::new(),
            active_env: 0,
            next_env_id: 1,
            app,
            host,
            path_input,
            goto_input,
            find_input,
            layout,
            status: initial_status,
            hex_tabs: Vec::new(),
            disasm_tabs: Vec::new(),
            strings_tabs: Vec::new(),
            map_tabs: Vec::new(),
            _subscriptions: Vec::new(),
        };

        let initial = this.create_environment(EnvironmentKind::Hex, window, cx);
        this.activate_environment(initial, window, cx);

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
        let outer_dock_sub = cx.subscribe_in(
            &this.outer_dock_area,
            window,
            |_this, _area, _ev: &DockEvent, _window, cx| {
                cx.notify();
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
        this._subscriptions = vec![outer_dock_sub, path_sub, app_sub, doc_sub];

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

    pub(super) fn active_dock_area(&self) -> Entity<DockArea> {
        self.environments[self.active_env].dock_area.clone()
    }

    pub(super) fn active_site_placement(&self, site: DockSite) -> Option<DockPlacement> {
        let kind = self.environments.get(self.active_env)?.kind;
        let definition = WorkspaceDefinition::for_type(kind.workspace_type());
        definition.site_slot(site).map(dock_placement)
    }

    pub(super) fn environment_count(&self) -> usize {
        self.environments.len()
    }

    fn sync_active_environment(
        &mut self,
        index: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if index >= self.environments.len() {
            return;
        }
        self.active_env = index;
        let kind = self.environments[index].kind;
        let primary = self.environments[index].primary;
        let dock_area = self.environments[index].dock_area.clone();
        let workspace_id = self.id;
        let slot = kind.panel_slot();
        self.app.update(cx, |app, cx| {
            match slot {
                Some(slot) => app.set_active_panel(workspace_id, slot, primary),
                None => app.clear_active_panels(workspace_id),
            }
            cx.notify();
        });
        if let Some(view) = dock_area.read(cx).panel(primary) {
            let focus = view.focus_handle(cx);
            window.focus(&focus, cx);
        }
        cx.notify();
    }

    pub(super) fn activate_environment(
        &mut self,
        index: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if index >= self.environments.len() {
            return;
        }
        let panel = self.environments[index].panel.clone();
        let panel_id = PanelId::from(panel.entity_id());
        self.outer_dock_area.update(cx, |area, cx| {
            area.select_panel(panel_id, window, cx);
        });
        self.sync_active_environment(index, window, cx);
    }

    pub(super) fn on_environment_panel_activated(
        &mut self,
        panel_id: PanelId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(index) = self
            .environments
            .iter()
            .position(|env| PanelId::from(env.panel.entity_id()) == panel_id)
        else {
            return;
        };
        if index == self.active_env {
            return;
        }
        self.sync_active_environment(index, window, cx);
    }

    pub(super) fn handle_environment_panel_removed(
        &mut self,
        panel_id: PanelId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(index) = self
            .environments
            .iter()
            .position(|env| PanelId::from(env.panel.entity_id()) == panel_id)
        else {
            return;
        };
        if self.environments.len() <= 1 {
            let id = self.id;
            self.host_update(cx, |host, cx| {
                host.close_workspace_confirm(id, window, cx);
            });
            return;
        }
        let env = self.environments.remove(index);
        let id = self.id;
        if let Some(slot) = env.kind.panel_slot() {
            let primary = env.primary;
            self.app.update(cx, |app, cx| {
                app.clear_active_panel(id, slot, primary);
                cx.notify();
            });
        } else {
            self.app.update(cx, |app, cx| {
                app.clear_active_panels(id);
                cx.notify();
            });
        }
        self.active_env = index.min(self.environments.len() - 1);
        self.sync_active_environment(self.active_env, window, cx);
        self.set_status(format!("Closed {} view", env.kind.title()), cx);
    }

    fn install_environment(
        &mut self,
        kind: EnvironmentKind,
        primary: PrimaryPanel,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> usize {
        let env_id = self.next_env_id;
        self.next_env_id += 1;
        let dock_id = format!("binox-dock-{}-{}", self.id, env_id);
        let (dock_area, skin) = DockSkin::dock_area(dock_id, Some(DOCK_VERSION), window, cx);
        let definition = WorkspaceDefinition::for_type(kind.workspace_type());
        let primary_id = primary.panel_id();
        let primary_handle = primary.handle();

        let app = self.app.clone();
        let doc = self.doc.clone();
        let root = cx.entity().downgrade();
        let goto_input = self.goto_input.clone();
        let find_input = self.find_input.clone();

        let mut navigator = None;
        let mut cursor_panel = None;
        let structures_panel: Option<WeakEntity<StructuresPanel>> = None;
        let mut instruction_search_panel = None;
        let mut dependency_panel = None;
        let mut function_panel = None;
        let mut xrefs_panel = None;
        let mut defaults: Vec<(DockSite, Arc<dyn BasePanelView>)> = Vec::new();

        if kind.uses_default_panels() {
            for site in [
                DockSite::Navigator,
                DockSite::Output,
                DockSite::Inspector,
                DockSite::Analysis,
            ] {
                let Some(name) = definition.default_panel(site) else {
                    continue;
                };
                match name {
                    "SymbolsPanel" => {
                        let panel =
                            cx.new(|cx| SymbolsPanel::new(doc.clone(), root.clone(), window, cx));
                        navigator = Some(panel.downgrade());
                        defaults.push((site, panel_handle(panel)));
                    }
                    "CursorDataPanel" => {
                        let panel =
                            cx.new(|cx| CursorDataPanel::new(app.clone(), root.clone(), cx));
                        cursor_panel = Some(panel.downgrade());
                        defaults.push((site, panel_handle(panel)));
                    }
                    "InstructionSearchPanel" => {
                        let panel = cx.new(|cx| {
                            InstructionSearchPanel::new(
                                doc.clone(),
                                app.clone(),
                                root.clone(),
                                window,
                                cx,
                            )
                        });
                        instruction_search_panel = Some(panel.downgrade());
                        defaults.push((site, panel_handle(panel)));
                    }
                    "DependencyPanel" => {
                        let panel = cx.new(|cx| {
                            DependencyPanel::new(doc.clone(), app.clone(), root.clone(), window, cx)
                        });
                        dependency_panel = Some(panel.downgrade());
                        defaults.push((site, panel_handle(panel)));
                    }
                    "FunctionSummaryPanel" => {
                        let panel = cx.new(|cx| {
                            FunctionSummaryPanel::new(doc.clone(), root.clone(), window, cx)
                        });
                        function_panel = Some(panel.downgrade());
                        defaults.push((site, panel_handle(panel)));
                    }
                    "XrefsPanel" => {
                        let panel = cx.new(|cx| {
                            XrefsPanel::new(doc.clone(), app.clone(), root.clone(), window, cx)
                        });
                        xrefs_panel = Some(panel.downgrade());
                        defaults.push((site, panel_handle(panel)));
                    }
                    "ToolsPanel" => {
                        let panel = cx.new(|cx| {
                            ToolsPanel::new(
                                app.clone(),
                                doc.clone(),
                                root.clone(),
                                goto_input.clone(),
                                find_input.clone(),
                                cx,
                            )
                        });
                        defaults.push((site, panel_handle(panel)));
                    }
                    _ => {}
                }
            }
        }

        let def_for_dock = definition.clone();
        dock_area.update(cx, |area, cx| {
            area.set_center(
                DockLayout::tabs().panel_view(primary_handle, cx),
                window,
                cx,
            );
            for (site, handle) in defaults {
                let Some(slot) = def_for_dock.site_slot(site) else {
                    continue;
                };
                let placement = dock_placement(slot);
                area.add_panel_view(
                    handle,
                    placement,
                    Some(default_site_size(placement)),
                    window,
                    cx,
                );
                area.set_dock_collapsible(placement, true, window, cx);
                if !area.is_dock_open(placement) {
                    area.toggle_dock(placement, window, cx);
                }
            }
        });

        let dock_sub = cx.subscribe_in(
            &dock_area,
            window,
            |_this, _area, _ev: &DockEvent, _window, cx| {
                cx.notify();
            },
        );
        let panel = cx.new(|cx| {
            environment_panel::EnvironmentPanel::new(kind, dock_area.clone(), root.clone(), cx)
        });
        let outer = self.outer_dock_area.clone();
        let outer_panel_id = PanelId::from(panel.entity_id());
        let outer_handle = panel_handle(panel.clone());
        outer.update(cx, |area, cx| {
            area.add_panel_view(outer_handle, DockPlacement::Center, None, window, cx);
            area.select_panel(outer_panel_id, window, cx);
        });

        let env = DockEnvironment {
            kind,
            dock_area,
            panel,
            primary: primary_id,
            _skin: skin,
            navigator,
            cursor_panel,
            structures_panel,
            instruction_search_panel,
            dependency_panel,
            function_panel,
            xrefs_panel,
            _subscriptions: vec![dock_sub],
        };
        self.environments.push(env);
        self.environments.len() - 1
    }

    fn create_environment(
        &mut self,
        kind: EnvironmentKind,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> usize {
        let app = self.app.clone();
        let doc = self.doc.clone();
        let host = self.host.clone();
        let root = cx.entity().downgrade();
        let primary = match kind {
            EnvironmentKind::Hex => {
                let id = self.id;
                let layout = self.layout;
                let panel = cx.new(|cx| FilePanel::new(id, doc, layout, app.downgrade(), root, cx));
                self.hex_tabs.retain(|weak| weak.upgrade().is_some());
                self.hex_tabs.push(panel.downgrade());
                PrimaryPanel::Hex(panel)
            }
            EnvironmentKind::Disassembly => {
                let panel = cx.new(|cx| DisasmPanel::new(doc, app, root, window, cx));
                self.disasm_tabs.retain(|weak| weak.upgrade().is_some());
                self.disasm_tabs.push(panel.downgrade());
                PrimaryPanel::Disasm(panel)
            }
            EnvironmentKind::Strings => {
                let panel = cx.new(|cx| StringsPanel::new(doc, app, root, window, cx));
                self.strings_tabs.retain(|weak| weak.upgrade().is_some());
                self.strings_tabs.push(panel.downgrade());
                PrimaryPanel::Strings(panel)
            }
            EnvironmentKind::ByteMap | EnvironmentKind::Entropy => {
                let map_kind = if kind == EnvironmentKind::Entropy {
                    MapKind::Entropy
                } else {
                    MapKind::ByteMap
                };
                let panel = cx.new(|cx| MapPanel::new(map_kind, doc, app, root, cx));
                self.map_tabs.retain(|weak| weak.upgrade().is_some());
                self.map_tabs.push(panel.downgrade());
                PrimaryPanel::Map(panel)
            }
            EnvironmentKind::Comparison => {
                let panel = cx.new(|cx| ComparePanel::new(doc, root, host, window, cx));
                PrimaryPanel::Compare(panel)
            }
        };
        self.install_environment(kind, primary, window, cx)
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

    pub(super) fn entry_active(&self, slot: PanelSlot, cx: &App) -> bool {
        self.app
            .read(cx)
            .workspace(self.id)
            .and_then(|entry| entry.active_slot(slot))
            .is_some()
    }

    pub(super) fn dock_holds<T: Panel + 'static>(&self, entity: &Entity<T>, cx: &App) -> bool {
        let id = PanelId::from(entity.entity_id());
        self.environments
            .iter()
            .any(|env| env.dock_area.read(cx).panel(id).is_some())
    }

    pub(super) fn weak_in_dock<T: Panel + 'static>(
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
        let env = self.environments.get(self.active_env)?;
        if env.kind != EnvironmentKind::Hex {
            return None;
        }
        let primary = env.primary;
        self.hex_tabs.iter().find_map(|weak| {
            let entity = self.weak_in_dock(weak, cx)?;
            (PanelId::from(entity.entity_id()) == primary).then_some(entity)
        })
    }

    pub fn active_hex_snapshot(&self, cx: &App) -> Option<(Vec<u8>, u64)> {
        let panel = self.current_hex_panel(cx)?;
        let cursor = panel.read(cx).cursor;
        let doc = self.doc.read(cx);
        Some((doc.buffer.slice(cursor, 8), cursor))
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

    /// Function summary for the active (or any live) listing's selected function.
    pub(crate) fn function_summary(
        &self,
        filter: Option<&str>,
        cx: &App,
    ) -> Option<crate::disasm_panel::FunctionSummary> {
        let active = self
            .active_disasm_panel(cx)
            .filter(|panel| !panel.read(cx).is_graph())
            .or_else(|| {
                self.disasm_tabs.iter().find_map(|weak| {
                    let panel = self.weak_in_dock(weak, cx)?;
                    (!panel.read(cx).is_graph()).then_some(panel)
                })
            })?;
        active.read(cx).function_summary(filter)
    }

    /// Section coordinates and address of the active listing's selected row.
    pub(crate) fn selected_instruction(&self, cx: &App) -> Option<(u64, String, u64)> {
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
        let address = panel.selected_address()?;
        Some((section_offset, section_name, address))
    }

    /// The disassembly panel currently selected in the active workspace tab.
    pub(super) fn active_disasm_panel(&self, cx: &App) -> Option<Entity<DisasmPanel>> {
        let env = self.environments.get(self.active_env)?;
        if env.kind != EnvironmentKind::Disassembly {
            return None;
        }
        let primary = env.primary;
        self.disasm_tabs.iter().find_map(|weak| {
            let tab = self.weak_in_dock(weak, cx)?;
            (PanelId::from(tab.entity_id()) == primary).then_some(tab)
        })
    }

    pub(super) fn host_update(
        &self,
        cx: &mut Context<Self>,
        f: impl FnOnce(&mut Binox, &mut Context<Binox>),
    ) {
        if let Some(host) = self.host.upgrade() {
            host.update(cx, |host, cx| f(host, cx));
        }
    }

    pub(super) fn publish_doc_meta(&mut self, cx: &mut Context<Self>) {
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
    pub(super) fn open_disasm_for(
        &mut self,
        reuse: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Entity<DisasmPanel> {
        if reuse
            && let Some((env_ix, tab)) =
                self.environments.iter().enumerate().find_map(|(ix, env)| {
                    if env.kind != EnvironmentKind::Disassembly {
                        return None;
                    }
                    let panel = self.disasm_tabs.iter().find_map(|weak| {
                        let tab = self.weak_in_dock(weak, cx)?;
                        (PanelId::from(tab.entity_id()) == env.primary && !tab.read(cx).is_graph())
                            .then_some(tab)
                    })?;
                    Some((ix, panel))
                })
        {
            self.activate_environment(env_ix, window, cx);
            return tab;
        }

        let app = self.app.clone();
        let doc = self.doc.clone();
        let root = cx.entity().downgrade();
        let tab = cx.new(|cx| DisasmPanel::new(doc, app, root, window, cx));
        self.disasm_tabs.retain(|weak| weak.upgrade().is_some());
        self.disasm_tabs.push(tab.downgrade());
        let env_ix = self.install_environment(
            EnvironmentKind::Disassembly,
            PrimaryPanel::Disasm(tab.clone()),
            window,
            cx,
        );
        self.activate_environment(env_ix, window, cx);
        tab
    }

    /// The CFG graph tab in this workspace, if it is currently docked.
    pub(super) fn graph_panel(&self, cx: &App) -> Option<Entity<DisasmPanel>> {
        self.disasm_tabs.iter().find_map(|weak| {
            let tab = self.weak_in_dock(weak, cx)?;
            tab.read(cx).is_graph().then_some(tab)
        })
    }

    pub(super) fn listing_panel(&self, cx: &App) -> Option<Entity<DisasmPanel>> {
        self.disasm_tabs.iter().find_map(|weak| {
            let tab = self.weak_in_dock(weak, cx)?;
            (!tab.read(cx).is_graph()).then_some(tab)
        })
    }

    /// Open (or focus) the separate CFG graph tab. When creating it, mirror
    /// the active listing's section and selected address so the graph opens on
    /// the function the user was inspecting.
    pub(super) fn open_graph_for(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Entity<DisasmPanel> {
        let listing_sync = |cx: &App| -> Option<((u64, String), u64)> {
            let listing = self.listing_panel(cx)?;
            let listing = listing.read(cx);
            Some((listing.selected_section_ref()?, listing.selected_address()?))
        };
        if let Some((env_ix, tab)) = self.environments.iter().enumerate().find_map(|(ix, env)| {
            if env.kind != EnvironmentKind::Disassembly {
                return None;
            }
            let panel = self.graph_panel(cx)?;
            (PanelId::from(panel.entity_id()) == env.primary).then_some((ix, panel))
        }) {
            let should_sync = self
                .active_disasm_panel(cx)
                .is_some_and(|active| !active.read(cx).is_graph());
            if should_sync && let Some(((section_offset, section_name), address)) = listing_sync(cx)
            {
                tab.update(cx, |tab, cx| {
                    tab.goto_location(section_offset, &section_name, address, window, cx);
                });
            }
            self.activate_environment(env_ix, window, cx);
            return tab;
        }
        let sync = listing_sync(cx);
        let app = self.app.clone();
        let doc = self.doc.clone();
        let root = cx.entity().downgrade();
        let tab = cx.new(|cx| DisasmPanel::new_graph(doc, app, root, window, cx));
        self.disasm_tabs.retain(|weak| weak.upgrade().is_some());
        self.disasm_tabs.push(tab.downgrade());
        let env_ix = self.install_environment(
            EnvironmentKind::Disassembly,
            PrimaryPanel::Disasm(tab.clone()),
            window,
            cx,
        );
        self.activate_environment(env_ix, window, cx);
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
            host.create_workspace(DocumentBuffer::empty(), None, StartupTab::None, window, cx);
        });
    }

    pub fn open_path(&mut self, raw: &str, window: &mut Window, cx: &mut Context<Self>) {
        let raw = raw.to_string();
        self.host_update(cx, |host, cx| host.open_path(&raw, window, cx));
    }

    pub fn open_file_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.host_update(cx, |host, cx| host.open_file_dialog(window, cx));
    }

    pub(super) fn set_layout(
        &mut self,
        layout: HexLayout,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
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
    pub(super) fn on_file_drop(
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
        if self.environments.len() > 1 {
            let index = self.active_env.min(self.environments.len() - 1);
            let panel = self.environments[index].panel.clone();
            let panel_id = PanelId::from(panel.entity_id());
            self.outer_dock_area.update(cx, |area, cx| {
                area.remove_panel(panel, window, cx);
            });
            self.handle_environment_panel_removed(panel_id, window, cx);
            return;
        }
        let id = self.id;
        self.host_update(cx, |host, cx| {
            host.close_workspace_confirm(id, window, cx);
        });
    }

    pub(super) fn resolved_path_from_bar(&self, cx: &App) -> Result<PathBuf, String> {
        let raw = self.path_input.read(cx).value().to_string();
        resolve_path(&raw)
    }

    pub(super) fn save_doc_to(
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

    /// Open an additional hex view in its own dock environment.
    pub fn new_hex_view(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let env_ix = self.create_environment(EnvironmentKind::Hex, window, cx);
        self.activate_environment(env_ix, window, cx);
        let name = self.doc.read(cx).name.clone();
        self.set_status(format!("New hex view: {name}"), cx);
    }

    pub(super) fn on_disassemble(
        &mut self,
        _: &Disassemble,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_disasm_tab(window, cx);
    }

    /// Open (or focus) the Strings explorer view for this workspace.
    pub fn open_strings_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let doc_name = self.doc.read(cx).name.clone();
        if let Some((env_ix, tab)) = self.environments.iter().enumerate().find_map(|(ix, env)| {
            if env.kind != EnvironmentKind::Strings {
                return None;
            }
            let tab = self.strings_tabs.iter().find_map(|weak| {
                let tab = self.weak_in_dock(weak, cx)?;
                (PanelId::from(tab.entity_id()) == env.primary).then_some(tab)
            })?;
            Some((ix, tab))
        }) {
            self.activate_environment(env_ix, window, cx);
            window.focus(&tab.read(cx).focus_handle(cx), cx);
            self.set_status(format!("Strings: {doc_name}"), cx);
            return;
        }
        let env_ix = self.create_environment(EnvironmentKind::Strings, window, cx);
        self.activate_environment(env_ix, window, cx);
        self.set_status(format!("Strings: {doc_name}"), cx);
    }

    /// Open (or focus) a Byte Map / Entropy view for this workspace.
    pub fn open_map_tab(&mut self, kind: MapKind, window: &mut Window, cx: &mut Context<Self>) {
        let doc_name = self.doc.read(cx).name.clone();
        let env_kind = match kind {
            MapKind::ByteMap => EnvironmentKind::ByteMap,
            MapKind::Entropy => EnvironmentKind::Entropy,
        };
        if let Some((env_ix, tab)) = self.environments.iter().enumerate().find_map(|(ix, env)| {
            if env.kind != env_kind {
                return None;
            }
            let tab = self.map_tabs.iter().find_map(|weak| {
                let tab = self.weak_in_dock(weak, cx)?;
                (PanelId::from(tab.entity_id()) == env.primary).then_some(tab)
            })?;
            Some((ix, tab))
        }) {
            self.activate_environment(env_ix, window, cx);
            window.focus(&tab.read(cx).focus_handle(cx), cx);
            self.set_status(format!("{}: {doc_name}", kind_heading(kind)), cx);
            return;
        }
        let env_ix = self.create_environment(env_kind, window, cx);
        self.activate_environment(env_ix, window, cx);
        self.set_status(format!("{}: {doc_name}", kind_heading(kind)), cx);
    }

    pub(super) fn on_open_strings(
        &mut self,
        _: &OpenStrings,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_strings_tab(window, cx);
    }

    pub(super) fn on_open_byte_map(
        &mut self,
        _: &OpenByteMap,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_map_tab(MapKind::ByteMap, window, cx);
    }

    pub(super) fn on_open_entropy(
        &mut self,
        _: &OpenEntropy,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_map_tab(MapKind::Entropy, window, cx);
    }

    fn add_panel_to_active_site<T: Panel + 'static>(
        &mut self,
        site: DockSite,
        tab: Entity<T>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        let Some(placement) = self.active_site_placement(site) else {
            return false;
        };
        let dock_area = self.active_dock_area();
        let panel_id = PanelId::from(tab.entity_id());
        dock_area.update(cx, |area, cx| {
            area.add_panel_view(
                panel_handle(tab.clone()),
                placement,
                Some(default_site_size(placement)),
                window,
                cx,
            );
            area.set_dock_collapsible(placement, true, window, cx);
            if !area.is_dock_open(placement) {
                area.toggle_dock(placement, window, cx);
            }
            area.select_panel(panel_id, window, cx);
        });
        true
    }

    pub(super) fn toggle_navigator(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let env_ix = self.active_env;
        if let Some(tab) = self.environments[env_ix]
            .navigator
            .as_ref()
            .and_then(|weak| self.weak_in_dock(weak, cx))
        {
            let dock_area = self.environments[env_ix].dock_area.clone();
            dock_area.update(cx, |area, cx| {
                area.remove_panel(tab, window, cx);
            });
            self.environments[env_ix].navigator = None;
            cx.notify();
            return;
        }
        if self.active_site_placement(DockSite::Navigator).is_none() {
            self.set_status("Navigator site is not available in this workspace tab", cx);
            return;
        }
        let root = cx.entity().downgrade();
        let doc = self.doc.clone();
        let tab = cx.new(|cx| SymbolsPanel::new(doc, root, window, cx));
        self.environments[env_ix].navigator = Some(tab.downgrade());
        if self.add_panel_to_active_site(DockSite::Navigator, tab.clone(), window, cx) {
            window.focus(&tab.read(cx).focus_handle(cx), cx);
        }
        cx.notify();
    }

    pub(super) fn open_cursor_data(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let env_ix = self.active_env;
        let existing = self.environments[env_ix]
            .cursor_panel
            .as_ref()
            .and_then(|weak| self.weak_in_dock(weak, cx));
        let tab = if let Some(tab) = existing {
            tab
        } else {
            if self.active_site_placement(DockSite::Inspector).is_none() {
                self.set_status("Inspector site is not available in this workspace tab", cx);
                return;
            }
            let root = cx.entity().downgrade();
            let app = self.app.clone();
            let tab = cx.new(|cx| CursorDataPanel::new(app, root, cx));
            self.environments[env_ix].cursor_panel = Some(tab.downgrade());
            tab
        };
        if !self.add_panel_to_active_site(DockSite::Inspector, tab, window, cx) {
            self.set_status("Inspector site is not available in this workspace tab", cx);
        }
        cx.notify();
    }

    pub(crate) fn toggle_navigator_action(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.toggle_navigator(window, cx);
    }

    pub(crate) fn open_cursor_data_action(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.open_cursor_data(window, cx);
    }

    pub(super) fn open_structures_panel(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let env_ix = self.active_env;
        let existing = self.environments[env_ix]
            .structures_panel
            .as_ref()
            .and_then(|weak| self.weak_in_dock(weak, cx));
        let tab = if let Some(tab) = existing {
            tab
        } else {
            if self.active_site_placement(DockSite::Inspector).is_none() {
                self.set_status("Inspector site is not available in this workspace tab", cx);
                return;
            }
            let root = cx.entity().downgrade();
            let doc = self.doc.clone();
            let tab = cx.new(|cx| StructuresPanel::new(doc, root, window, cx));
            self.environments[env_ix].structures_panel = Some(tab.downgrade());
            tab
        };
        if self.add_panel_to_active_site(DockSite::Inspector, tab, window, cx) {
            self.set_status("Structures panel", cx);
        } else {
            self.set_status("Inspector site is not available in this workspace tab", cx);
        }
        cx.notify();
    }

    pub(crate) fn open_structures_action(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.open_structures_panel(window, cx);
    }

    pub(super) fn open_dependency_panel(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let env_ix = self.active_env;
        let existing = self.environments[env_ix]
            .dependency_panel
            .as_ref()
            .and_then(|weak| self.weak_in_dock(weak, cx));
        let tab = if let Some(tab) = existing {
            tab
        } else {
            if self.active_site_placement(DockSite::Analysis).is_none() {
                self.set_status("Analysis site is not available in this workspace tab", cx);
                return;
            }
            let root = cx.entity().downgrade();
            let doc = self.doc.clone();
            let app = self.app.clone();
            let tab = cx.new(|cx| DependencyPanel::new(doc, app, root, window, cx));
            self.environments[env_ix].dependency_panel = Some(tab.downgrade());
            tab
        };
        if self.add_panel_to_active_site(DockSite::Analysis, tab, window, cx) {
            self.set_status("Register dependency panel", cx);
        } else {
            self.set_status("Analysis site is not available in this workspace tab", cx);
        }
        cx.notify();
    }

    pub(super) fn open_compare_panel(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let existing = self.environments.iter().position(|env| {
            env.kind == EnvironmentKind::Comparison
                && env.dock_area.read(cx).panel(env.primary).is_some()
        });
        let env_ix = if let Some(ix) = existing {
            ix
        } else {
            self.create_environment(EnvironmentKind::Comparison, window, cx)
        };
        self.activate_environment(env_ix, window, cx);
        self.set_status("Binary compare panel", cx);
        cx.notify();
    }

    pub(crate) fn open_compare_action(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.open_compare_panel(window, cx);
    }

    pub(crate) fn open_dependency_action(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.open_dependency_panel(window, cx);
    }

    pub(super) fn open_function_summary_panel(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let env_ix = self.active_env;
        let existing = self.environments[env_ix]
            .function_panel
            .as_ref()
            .and_then(|weak| self.weak_in_dock(weak, cx));
        let tab = if let Some(tab) = existing {
            tab
        } else {
            if self.active_site_placement(DockSite::Analysis).is_none() {
                self.set_status("Analysis site is not available in this workspace tab", cx);
                return;
            }
            let root = cx.entity().downgrade();
            let doc = self.doc.clone();
            let tab = cx.new(|cx| FunctionSummaryPanel::new(doc, root, window, cx));
            self.environments[env_ix].function_panel = Some(tab.downgrade());
            tab
        };
        if self.add_panel_to_active_site(DockSite::Analysis, tab, window, cx) {
            self.set_status("Function summary panel", cx);
        } else {
            self.set_status("Analysis site is not available in this workspace tab", cx);
        }
        cx.notify();
    }

    pub(crate) fn open_function_summary_action(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_function_summary_panel(window, cx);
    }

    pub(super) fn open_xrefs_panel(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let env_ix = self.active_env;
        let existing = self.environments[env_ix]
            .xrefs_panel
            .as_ref()
            .and_then(|weak| self.weak_in_dock(weak, cx));
        let tab = if let Some(tab) = existing {
            tab
        } else {
            if self.active_site_placement(DockSite::Analysis).is_none() {
                self.set_status("Analysis site is not available in this workspace tab", cx);
                return;
            }
            let root = cx.entity().downgrade();
            let doc = self.doc.clone();
            let app = self.app.clone();
            let tab = cx.new(|cx| XrefsPanel::new(doc, app, root, window, cx));
            self.environments[env_ix].xrefs_panel = Some(tab.downgrade());
            tab
        };
        if self.add_panel_to_active_site(DockSite::Analysis, tab.clone(), window, cx) {
            window.focus(&tab.read(cx).focus_handle(cx), cx);
            self.set_status("Cross-reference panel", cx);
        } else {
            self.set_status("Analysis site is not available in this workspace tab", cx);
        }
        cx.notify();
    }

    pub(crate) fn open_xrefs_action(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.open_xrefs_panel(window, cx);
    }

    pub(super) fn open_instruction_search_panel(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let env_ix = self.active_env;
        let existing = self.environments[env_ix]
            .instruction_search_panel
            .as_ref()
            .and_then(|weak| self.weak_in_dock(weak, cx));
        let tab = if let Some(tab) = existing {
            tab
        } else {
            if self.active_site_placement(DockSite::Analysis).is_none() {
                self.set_status("Analysis site is not available in this workspace tab", cx);
                return;
            }
            let root = cx.entity().downgrade();
            let doc = self.doc.clone();
            let app = self.app.clone();
            let tab = cx.new(|cx| InstructionSearchPanel::new(doc, app, root, window, cx));
            self.environments[env_ix].instruction_search_panel = Some(tab.downgrade());
            tab
        };
        if self.add_panel_to_active_site(DockSite::Analysis, tab.clone(), window, cx) {
            window.focus(&tab.read(cx).focus_handle(cx), cx);
            self.set_status("Code search panel", cx);
        } else {
            self.set_status("Analysis site is not available in this workspace tab", cx);
        }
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

    pub(super) fn toggle_dock(
        &mut self,
        placement: DockPlacement,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.active_dock_area().update(cx, |area, cx| {
            area.toggle_dock(placement, window, cx);
        });
        cx.notify();
    }

    pub(super) fn on_new_doc(&mut self, _: &NewDoc, window: &mut Window, cx: &mut Context<Self>) {
        self.new_doc(window, cx);
    }

    pub(super) fn on_open_path(
        &mut self,
        _: &OpenPath,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_file_dialog(window, cx);
    }

    pub(super) fn on_save_doc(&mut self, _: &SaveDoc, window: &mut Window, cx: &mut Context<Self>) {
        self.save_active(window, cx);
    }

    pub(super) fn on_save_as(&mut self, _: &SaveAs, window: &mut Window, cx: &mut Context<Self>) {
        self.save_active_as(window, cx);
    }

    pub(super) fn on_close_tab(
        &mut self,
        _: &CloseTab,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.close_active(window, cx);
    }

    pub(super) fn on_undo(&mut self, _: &UndoEdit, window: &mut Window, cx: &mut Context<Self>) {
        self.undo_active(window, cx);
    }

    pub(super) fn on_redo(&mut self, _: &RedoEdit, window: &mut Window, cx: &mut Context<Self>) {
        self.redo_active(window, cx);
    }

    pub(super) fn on_next_tab(&mut self, _: &NextTab, window: &mut Window, cx: &mut Context<Self>) {
        self.host_update(cx, |host, cx| host.cycle_workspace(1, window, cx));
    }

    pub(super) fn on_prev_tab(&mut self, _: &PrevTab, window: &mut Window, cx: &mut Context<Self>) {
        self.host_update(cx, |host, cx| host.cycle_workspace(-1, window, cx));
    }

    pub(super) fn on_toggle_left(
        &mut self,
        _: &ToggleLeftDock,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.toggle_navigator(window, cx);
    }

    pub(super) fn on_toggle_bottom(
        &mut self,
        _: &ToggleBottomDock,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.toggle_dock(DockPlacement::Bottom, window, cx);
    }

    pub(super) fn on_toggle_navigator(
        &mut self,
        _: &ToggleNavigator,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.toggle_navigator(window, cx);
    }

    pub(super) fn on_open_cursor_data(
        &mut self,
        _: &OpenCursorData,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_cursor_data(window, cx);
    }

    pub(super) fn on_open_structures(
        &mut self,
        _: &OpenStructures,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_structures_panel(window, cx);
    }

    pub(super) fn on_open_function_summary(
        &mut self,
        _: &OpenFunctionSummary,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_function_summary_panel(window, cx);
    }

    pub(super) fn on_open_xrefs(
        &mut self,
        _: &OpenXrefs,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_xrefs_panel(window, cx);
    }

    pub(super) fn on_open_instruction_search(
        &mut self,
        _: &OpenInstructionSearch,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_instruction_search_panel(window, cx);
    }

    pub(super) fn on_open_compare(
        &mut self,
        _: &OpenCompare,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_compare_panel(window, cx);
    }

    pub(super) fn on_open_dependencies(
        &mut self,
        _: &OpenDependencies,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_dependency_panel(window, cx);
    }

    pub(super) fn on_new_hex_view(
        &mut self,
        _: &NewHexView,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.new_hex_view(window, cx);
    }

    pub(super) fn on_new_disasm_view(
        &mut self,
        _: &NewDisasmView,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.new_disasm_view(window, cx);
    }

    pub(super) fn on_pop_out_workspace(
        &mut self,
        _: &PopOutWorkspace,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let id = self.id;
        self.host_update(cx, |host, cx| host.pop_out_workspace(id, window, cx));
    }

    pub(super) fn on_dock_workspace(
        &mut self,
        _: &DockWorkspace,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let id = self.id;
        self.host_update(cx, |host, cx| host.dock_workspace(id, window, cx));
    }

    pub(super) fn disasm_menu_state(&self, cx: &App) -> Option<DisasmMenuState> {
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
                let mut options = self.app.read(cx).disasm_options;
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
    pub(crate) fn import_trace_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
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
                            workspace
                                .set_status("Open a Disassembly tab before importing a trace", cx);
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
}
