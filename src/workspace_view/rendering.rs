use super::*;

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

impl Workspace {
    /// Compact application menu strip in the workspace toolbar: File and
    /// Disassembly options that would otherwise fill the disassembly header.
    pub(super) fn render_app_menus(&self, cx: &mut Context<Self>) -> impl IntoElement {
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

    pub(super) fn render_environment_tabs(&self, cx: &mut Context<Self>) -> impl IntoElement {
        h_flex()
            .h(px(30.0))
            .w_full()
            .flex_shrink_0()
            .items_center()
            .gap_1()
            .px_3()
            .bg(rgb(theme::BAR_BG))
            .border_b_1()
            .border_color(rgb(theme::BORDER))
            .children(self.environments.iter().enumerate().map(|(ix, env)| {
                let active = ix == self.active_env;
                let kind = env.kind;
                Button::new(("workspace-tab", ix))
                    .xsmall()
                    .ghost()
                    .label(kind.title())
                    .selected(active)
                    .tooltip(format!("{} workspace — own dock layout", kind.title()))
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.activate_environment(ix, window, cx);
                    }))
            }))
    }

    pub(super) fn render_top_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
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
            .environments
            .get(self.active_env)
            .and_then(|env| env.navigator.as_ref())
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

    pub(super) fn dock_button(
        &self,
        id: &'static str,
        icon: IconName,
        placement: DockPlacement,
        tooltip: &'static str,
        cx: &mut Context<Self>,
    ) -> Button {
        let open = self.active_dock_area().read(cx).is_dock_open(placement);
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
            .environments
            .get(self.active_env)
            .and_then(|env| env.navigator.as_ref())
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
            .child(self.render_environment_tabs(cx))
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_hidden()
                    .child(self.active_dock_area()),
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

pub(super) fn kind_heading(kind: MapKind) -> &'static str {
    match kind {
        MapKind::ByteMap => "Byte map",
        MapKind::Entropy => "Entropy map",
    }
}
