//! Navigator panel (right dock): Functions, Imports and Symbols for the active
//! document, with click-to-navigate into the disassembly tab.

use super::*;
use crate::binary::{BinaryInfo, SymbolKind};
use crate::document::Document;
use crate::util::hex_offset;
use crate::workspace_view::Workspace;
use gpui_kit::component::Selectable as _;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NavTab {
    Functions,
    Imports,
    Symbols,
}

impl NavTab {
    const ALL: [NavTab; 3] = [NavTab::Functions, NavTab::Imports, NavTab::Symbols];

    fn label(self) -> &'static str {
        match self {
            NavTab::Functions => "Functions",
            NavTab::Imports => "Imports",
            NavTab::Symbols => "Symbols",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NavEntry {
    pub name: String,
    pub detail: String,
    /// Binary address/file offset used for navigation, when known.
    pub address: Option<u64>,
}

fn push_unique(entries: &mut Vec<NavEntry>, entry: NavEntry) {
    if entry.name.is_empty() {
        return;
    }
    if entries
        .iter()
        .any(|existing| existing.name == entry.name && existing.address == entry.address)
    {
        return;
    }
    entries.push(entry);
}

/// Build the navigator rows for `info` and the selected tab.
pub fn collect_nav_entries(info: &BinaryInfo, tab: NavTab) -> Vec<NavEntry> {
    let mut entries = Vec::new();
    match tab {
        NavTab::Functions => {
            if let Some(entry) = info.entry {
                push_unique(
                    &mut entries,
                    NavEntry {
                        name: "<entry>".into(),
                        detail: hex_offset(entry),
                        address: Some(entry),
                    },
                );
            }
            for symbol in &info.symbols {
                if symbol.kind != SymbolKind::Function {
                    continue;
                }
                let detail = if symbol.size > 0 {
                    format!("{} · {} bytes", hex_offset(symbol.address), symbol.size)
                } else {
                    hex_offset(symbol.address)
                };
                push_unique(
                    &mut entries,
                    NavEntry {
                        name: symbol.display_name().into_owned(),
                        detail,
                        address: Some(symbol.address),
                    },
                );
            }
            if let Some(dwarf) = &info.dwarf {
                for function in &dwarf.functions {
                    let mut detail = format!(
                        "dwarf · {}..{}",
                        hex_offset(function.low_pc),
                        hex_offset(function.high_pc)
                    );
                    if let Some(file) = &function.decl_file {
                        let short = crate::binary::dwarf::short_path(file);
                        if let Some(line) = function.decl_line {
                            detail.push_str(&format!(" · {short}:{line}"));
                        } else {
                            detail.push_str(&format!(" · {short}"));
                        }
                    }
                    push_unique(
                        &mut entries,
                        NavEntry {
                            name: function
                                .linkage_name
                                .clone()
                                .unwrap_or_else(|| function.name.clone()),
                            detail,
                            address: Some(function.low_pc),
                        },
                    );
                }
            }
            if let Some(wasm) = &info.wasm {
                for function in &wasm.functions {
                    let name = function
                        .name
                        .clone()
                        .unwrap_or_else(|| format!("wasm_func_{}", function.index));
                    let detail = match (function.code_offset, function.code_size) {
                        (Some(offset), Some(size)) => {
                            format!("wasm · {} · {size} bytes", hex_offset(offset))
                        }
                        (Some(offset), None) => format!("wasm · {}", hex_offset(offset)),
                        _ => format!("wasm · imported #{}", function.index),
                    };
                    push_unique(
                        &mut entries,
                        NavEntry {
                            address: function.code_offset,
                            name,
                            detail,
                        },
                    );
                }
            }
            if let Some(clr) = &info.clr {
                for method in &clr.methods {
                    push_unique(
                        &mut entries,
                        NavEntry {
                            name: method.name.clone(),
                            detail: format!(
                                "IL · {} · {:#010x}",
                                hex_offset(method.il_offset),
                                method.token
                            ),
                            address: Some(method.il_offset),
                        },
                    );
                }
            }
            if let Some(java) = &info.java {
                for method in &java.methods {
                    push_unique(
                        &mut entries,
                        NavEntry {
                            name: method.name.clone(),
                            detail: format!(
                                "JVM · {} · {} bytes",
                                hex_offset(method.code_offset),
                                method.code.len()
                            ),
                            address: Some(method.code_offset),
                        },
                    );
                }
            }
            if let Some(dex) = &info.dex {
                for method in &dex.methods {
                    push_unique(
                        &mut entries,
                        NavEntry {
                            name: method.name.clone(),
                            detail: format!(
                                "DEX · {} · {} bytes",
                                hex_offset(method.code_offset),
                                method.code.len()
                            ),
                            address: method.has_code().then_some(method.code_offset),
                        },
                    );
                }
            }
            if let Some(apk) = &info.apk {
                for member in &apk.dexes {
                    for method in &member.dex.methods {
                        let detail = if member.stored {
                            format!(
                                "DEX {} · {} · {} bytes",
                                member.name,
                                hex_offset(method.code_offset),
                                method.code.len()
                            )
                        } else {
                            format!("DEX {} · {} bytes", member.name, method.code.len())
                        };
                        push_unique(
                            &mut entries,
                            NavEntry {
                                name: method.name.clone(),
                                detail,
                                address: (member.stored && method.has_code())
                                    .then_some(method.code_offset),
                            },
                        );
                    }
                }
            }
            for import in &info.imports {
                if import.kind != SymbolKind::Function {
                    continue;
                }
                if let Some(address) = import.stub {
                    push_unique(
                        &mut entries,
                        NavEntry {
                            name: import.display_name().into_owned(),
                            detail: format!("import stub · {}", hex_offset(address)),
                            address: Some(address),
                        },
                    );
                }
            }
        }
        NavTab::Imports => {
            for import in &info.imports {
                let address = import.stub.or(import.slot);
                let mut parts = Vec::new();
                if let Some(library) = &import.library {
                    parts.push(library.clone());
                }
                if let Some(slot) = import.slot {
                    parts.push(format!("slot {}", hex_offset(slot)));
                }
                if let Some(stub) = import.stub {
                    parts.push(format!("stub {}", hex_offset(stub)));
                }
                push_unique(
                    &mut entries,
                    NavEntry {
                        name: import.display_name().into_owned(),
                        detail: parts.join(" · "),
                        address,
                    },
                );
            }
        }
        NavTab::Symbols => {
            for symbol in &info.symbols {
                let kind = match symbol.kind {
                    SymbolKind::Function => "func",
                    SymbolKind::Object => "data",
                    SymbolKind::Other => "sym",
                };
                let detail = if symbol.size > 0 {
                    format!(
                        "{kind} · {} · {} bytes",
                        hex_offset(symbol.address),
                        symbol.size
                    )
                } else {
                    format!("{kind} · {}", hex_offset(symbol.address))
                };
                push_unique(
                    &mut entries,
                    NavEntry {
                        name: symbol.display_name().into_owned(),
                        detail,
                        address: Some(symbol.address),
                    },
                );
            }
        }
    }
    entries.sort_by(|a, b| a.address.cmp(&b.address).then_with(|| a.name.cmp(&b.name)));
    entries
}

pub struct SymbolsPanel {
    focus_handle: FocusHandle,
    doc: Entity<Document>,
    root: WeakEntity<Workspace>,
    tab: NavTab,
    filter: String,
    filter_input: Entity<InputState>,
    _subscriptions: Vec<Subscription>,
}

impl SymbolsPanel {
    pub fn new(
        doc: Entity<Document>,
        root: WeakEntity<Workspace>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let filter_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Filter functions, imports or symbols")
        });
        let filter_sub = cx.subscribe(&filter_input, |this, state, ev: &InputEvent, cx| {
            if matches!(ev, InputEvent::Change) {
                this.filter = state.read(cx).value().to_string();
                cx.notify();
            }
        });
        let doc_sub = cx.observe(&doc, |_, _, cx| cx.notify());
        Self {
            focus_handle: cx.focus_handle(),
            doc,
            root,
            tab: NavTab::Functions,
            filter: String::new(),
            filter_input,
            _subscriptions: vec![doc_sub, filter_sub],
        }
    }

    fn navigate(&mut self, address: u64, window: &mut Window, cx: &mut Context<Self>) {
        let root = self.root.clone();
        run_in_root(&root, window, cx, |root, window, cx| {
            root.navigate_to_address(address, window, cx);
        });
    }
}

impl EventEmitter<PanelEvent> for SymbolsPanel {}

impl Focusable for SymbolsPanel {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl BasePanel for SymbolsPanel {
    fn panel_name(&self) -> &'static str {
        "SymbolsPanel"
    }

    fn closable(&self, _: &App) -> bool {
        true
    }

    fn zoomable(&self, _: &App) -> bool {
        false
    }
}

impl Panel for SymbolsPanel {
    fn tab_name(&self, _: &App) -> Option<SharedString> {
        Some("Navigator".into())
    }

    fn title(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        "Navigator"
    }

    fn inner_padding(&self, _: &App) -> bool {
        false
    }
}

impl Render for SymbolsPanel {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let info = self.doc.read(cx).binary_info.clone();
        let entries = info
            .as_ref()
            .map(|info| collect_nav_entries(info, self.tab))
            .unwrap_or_default();
        let total = entries.len();
        let filter = self.filter.trim().to_ascii_lowercase();
        let entries: Vec<NavEntry> = entries
            .into_iter()
            .filter(|entry| {
                filter.is_empty()
                    || entry.name.to_ascii_lowercase().contains(&filter)
                    || entry.detail.to_ascii_lowercase().contains(&filter)
            })
            .take(600)
            .collect();

        let mut tabs = h_flex().gap_1().items_center();
        for (ix, tab) in NavTab::ALL.into_iter().enumerate() {
            tabs = tabs.child(
                Button::new(("nav-tab", ix))
                    .xsmall()
                    .ghost()
                    .label(tab.label())
                    .selected(self.tab == tab)
                    .on_click(cx.listener(move |this, _, _window, cx| {
                        this.tab = tab;
                        cx.notify();
                    })),
            );
        }

        let mut list = v_flex().flex_1().min_h_0().gap_0p5().overflow_y_scrollbar();
        if entries.is_empty() {
            list = list.child(
                div()
                    .px_1()
                    .py_2()
                    .text_size(px(10.0))
                    .text_color(rgb(theme::FAINT))
                    .child(if info.is_none() {
                        "Open a binary to browse functions, imports and symbols"
                    } else {
                        "No matching entries"
                    }),
            );
        }
        for (ix, entry) in entries.into_iter().enumerate() {
            let address = entry.address;
            let mut row = div()
                .id(("nav-entry", ix))
                .flex()
                .flex_col()
                .gap_0p5()
                .px_1p5()
                .py_1()
                .rounded_sm()
                .when(address.is_some(), |el| el.cursor_pointer())
                .hover(|style| style.bg(rgb(theme::CARD_BG)));
            if let Some(address) = address {
                row = row.on_click(cx.listener(move |this, _, window, cx| {
                    this.navigate(address, window, cx);
                }));
            }
            list = list.child(
                row.child(
                    div()
                        .w_full()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_size(px(11.0))
                        .text_color(rgb(if address.is_some() {
                            theme::ACCENT
                        } else {
                            theme::MUTED
                        }))
                        .child(entry.name),
                )
                .child(
                    div()
                        .w_full()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_size(px(9.5))
                        .text_color(rgb(theme::FAINT))
                        .child(entry.detail),
                ),
            );
        }

        panel_shell()
            .p_2p5()
            .gap_2()
            .child(panel_heading(
                "NAVIGATOR",
                "Click a function/import/symbol to jump to its disassembly",
            ))
            .child(tabs)
            .child(Input::new(&self.filter_input).small())
            .child(
                div()
                    .text_size(px(9.5))
                    .text_color(rgb(theme::FAINT))
                    .child(format!("{total} entries")),
            )
            .child(list)
    }
}

#[cfg(test)]
mod tests {
    use super::{NavTab, collect_nav_entries};
    use crate::binary::dwarf::{DwarfFunction, DwarfInfo};
    use crate::binary::wasm::{WasmFunction, WasmInfo};
    use crate::binary::{BinaryFormat, BinaryInfo, Import, Section, Symbol, SymbolKind};

    fn info() -> BinaryInfo {
        BinaryInfo {
            format: BinaryFormat::Elf64,
            sections: vec![Section {
                name: ".text".into(),
                offset: 0x100,
                size: 0x100,
                address: 0x401000,
                executable: true,
                nobits: false,
            }],
            image_base: 0,
            entry: Some(0x401000),
            little_endian: true,
            symbols: vec![
                Symbol {
                    name: "main".into(),
                    address: 0x401000,
                    size: 0x20,
                    kind: SymbolKind::Function,
                },
                Symbol {
                    name: "counter".into(),
                    address: 0x404000,
                    size: 4,
                    kind: SymbolKind::Object,
                },
            ],
            imports: vec![Import {
                name: "puts".into(),
                library: Some("libc.so.6".into()),
                slot: Some(0x404100),
                stub: Some(0x401100),
                kind: SymbolKind::Function,
            }],
            clr: None,
            java: None,
            dex: None,
            apk: None,
            pdb: None,
            wasm: None,
            dwarf: Some(DwarfInfo {
                source: None,
                files: Vec::new(),
                lines: Vec::new(),
                functions: vec![DwarfFunction {
                    name: "helper".into(),
                    linkage_name: None,
                    low_pc: 0x401040,
                    high_pc: 0x401080,
                    decl_file: None,
                    decl_line: None,
                }],
                inlines: Vec::new(),
            }),
            go_pclntab: None,
        }
    }

    #[test]
    fn functions_tab_includes_entry_symbols_dwarf_and_import_stubs() {
        let entries = collect_nav_entries(&info(), NavTab::Functions);
        let names: Vec<&str> = entries.iter().map(|entry| entry.name.as_str()).collect();
        assert!(names.contains(&"<entry>"));
        assert!(names.contains(&"main"));
        assert!(names.contains(&"helper"));
        assert!(names.contains(&"puts"));
        assert!(!names.contains(&"counter"));
    }

    #[test]
    fn imports_and_symbols_tabs_list_their_entries() {
        let imports = collect_nav_entries(&info(), NavTab::Imports);
        assert_eq!(imports.len(), 1);
        assert_eq!(imports[0].name, "puts");
        assert_eq!(imports[0].address, Some(0x401100));
        assert!(imports[0].detail.contains("libc.so.6"));

        let symbols = collect_nav_entries(&info(), NavTab::Symbols);
        let names: Vec<&str> = symbols.iter().map(|entry| entry.name.as_str()).collect();
        assert_eq!(names, ["main", "counter"]);
    }

    #[test]
    fn functions_tab_lists_dex_and_apk_methods() {
        use crate::binary::apk::{ApkDex, ApkInfo};
        use crate::binary::dex::{DexInfo, DexMethod};

        let method = |name: &str, offset: u64| DexMethod {
            name: name.into(),
            class_name: "Lcom/example/Hello;".into(),
            short_name: name.rsplit("->").next().unwrap_or(name).to_string(),
            descriptor: "()V".into(),
            access_flags: 0,
            code_offset: offset,
            code: vec![0x0e, 0x00],
            registers_size: 1,
            ins_size: 0,
            outs_size: 0,
            parameters: Vec::new(),
            return_type: "V".into(),
        };

        let mut info = info();
        info.symbols.clear();
        info.entry = None;
        info.imports.clear();
        info.dwarf = None;
        info.dex = Some(DexInfo {
            version: "035".into(),
            methods: vec![method("Lcom/example/Hello;->run()V", 0x180)],
            ..DexInfo::default()
        });
        let functions = collect_nav_entries(&info, NavTab::Functions);
        assert_eq!(functions.len(), 1);
        assert_eq!(functions[0].name, "Lcom/example/Hello;->run()V");
        assert_eq!(functions[0].address, Some(0x180));
        assert!(functions[0].detail.contains("DEX"));

        let mut apk_info = info;
        apk_info.dex = None;
        apk_info.symbols.clear();
        apk_info.apk = Some(ApkInfo {
            manifest: None,
            entries: Vec::new(),
            dexes: vec![
                ApkDex {
                    name: "classes.dex".into(),
                    stored: true,
                    data_offset: Some(0x100),
                    dex: DexInfo {
                        version: "039".into(),
                        methods: vec![method("Lcom/example/Hello;->stored()V", 0x1c0)],
                        ..DexInfo::default()
                    },
                },
                ApkDex {
                    name: "classes2.dex".into(),
                    stored: false,
                    data_offset: None,
                    dex: DexInfo {
                        version: "039".into(),
                        methods: vec![method("Lcom/example/Hello;->packed()V", 0x240)],
                        ..DexInfo::default()
                    },
                },
            ],
        });
        let functions = collect_nav_entries(&apk_info, NavTab::Functions);
        assert_eq!(functions.len(), 2);
        let stored = functions
            .iter()
            .find(|entry| entry.name.ends_with("stored()V"))
            .expect("stored method");
        assert_eq!(stored.address, Some(0x1c0));
        assert!(stored.detail.contains("classes.dex"));
        let packed = functions
            .iter()
            .find(|entry| entry.name.ends_with("packed()V"))
            .expect("packed method");
        assert_eq!(packed.address, None);
        assert!(packed.detail.contains("classes2.dex"));
    }

    #[test]
    fn functions_tab_lists_wasm_bodies() {
        let mut info = info();
        info.symbols.clear();
        info.entry = None;
        info.imports.clear();
        info.dwarf = None;
        info.wasm = Some(WasmInfo {
            module_name: Some("demo".into()),
            types: Vec::new(),
            functions: vec![WasmFunction {
                index: 0,
                name: Some("add".into()),
                type_index: None,
                imported: false,
                code_offset: Some(0x40),
                code_size: Some(9),
                locals: Vec::new(),
            }],
            exports: Vec::new(),
            imported_function_count: 0,
        });
        let entries = collect_nav_entries(&info, NavTab::Functions);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "add");
        assert_eq!(entries[0].address, Some(0x40));
    }
}
