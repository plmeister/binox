//! Tools panel (bottom dock): goto, find/hex edit helpers.

use super::*;
use crate::document::Document;
use crate::workspace_view::Workspace;

// ===========================================================================
// Tools panel (bottom dock)
// ===========================================================================

pub struct ToolsPanel {
    focus_handle: FocusHandle,
    _app: Entity<AppModel>,
    doc: Entity<Document>,
    root: WeakEntity<Workspace>,
    goto_input: Entity<InputState>,
    find_input: Entity<InputState>,
    _subscriptions: Vec<Subscription>,
}

impl ToolsPanel {
    pub fn new(
        app: Entity<AppModel>,
        doc: Entity<Document>,
        root: WeakEntity<Workspace>,
        goto_input: Entity<InputState>,
        find_input: Entity<InputState>,
        cx: &mut Context<Self>,
    ) -> Self {
        let goto_sub = cx.subscribe(&goto_input, |_this, state, ev: &InputEvent, cx| {
            if matches!(ev, InputEvent::PressEnter { .. }) {
                let raw = state.read(cx).value().to_string();
                defer_active_window(cx, move |this, window, cx| {
                    this.do_goto(&raw, window, cx);
                });
            }
        });
        let find_sub = cx.subscribe(&find_input, |_this, state, ev: &InputEvent, cx| {
            if matches!(ev, InputEvent::PressEnter { .. }) {
                let raw = state.read(cx).value().to_string();
                defer_active_window(cx, move |this, window, cx| {
                    this.do_find(&raw, window, cx);
                });
            }
        });
        let app_sub = cx.observe(&app, |_, _, cx| cx.notify());
        let doc_sub = cx.observe(&doc, |_, _, cx| cx.notify());

        Self {
            focus_handle: cx.focus_handle(),
            _app: app,
            doc,
            root,
            goto_input,
            find_input,
            _subscriptions: vec![goto_sub, find_sub, app_sub, doc_sub],
        }
    }

    fn do_goto(&mut self, raw: &str, window: &mut Window, cx: &mut Context<Self>) {
        let root = self.root.clone();
        let raw = raw.to_string();
        run_in_root(&root, window, cx, |root, window, cx| {
            root.goto_offset(&raw, window, cx);
        });
    }

    fn do_find(&mut self, raw: &str, window: &mut Window, cx: &mut Context<Self>) {
        let root = self.root.clone();
        let raw = raw.to_string();
        run_in_root(&root, window, cx, |root, window, cx| {
            root.find_next(&raw, window, cx);
        });
    }
}

impl EventEmitter<PanelEvent> for ToolsPanel {}

impl Focusable for ToolsPanel {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl BasePanel for ToolsPanel {
    fn panel_name(&self) -> &'static str {
        "ToolsPanel"
    }

    fn closable(&self, _: &App) -> bool {
        false
    }

    fn zoomable(&self, _: &App) -> bool {
        false
    }
}

impl Panel for ToolsPanel {
    fn tab_name(&self, _: &App) -> Option<SharedString> {
        Some("Tools".into())
    }

    fn title(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        "Tools"
    }

    fn inner_padding(&self, _: &App) -> bool {
        false
    }
}

impl Render for ToolsPanel {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let (has_doc, can_undo, can_redo) = {
            let doc = self.doc.read(cx);
            (true, doc.buffer.can_undo(), doc.buffer.can_redo())
        };
        let label = |text: &'static str| {
            div()
                .text_size(px(11.0))
                .text_color(rgb(theme::MUTED))
                .child(text)
        };
        // Symbols/imports from the workspace document, clickable for navigation.
        let symbol_entries: Vec<(SharedString, u64)> = {
            let doc = self.doc.read(cx);
            doc.binary_info
                .as_ref()
                .and_then(|info| {
                    let mut entries: Vec<(String, u64)> = Vec::new();
                    for symbol in &info.symbols {
                        if let Some(offset) = info
                            .describe_address(symbol.address)
                            .offset
                        {
                            entries.push((symbol.display_name().into_owned(), offset));
                        }
                    }
                    for import in &info.imports {
                        let address = import.stub.or(import.slot);
                        if let Some(address) = address
                            && let Some(offset) =
                                info.describe_address(address).offset
                        {
                            entries.push((import.display_name().into_owned(), offset));
                        }
                    }
                    entries.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
                    entries.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);
                    Some(
                        entries
                            .into_iter()
                            .take(96)
                            .map(|(name, offset)| (SharedString::from(name), offset))
                            .collect(),
                    )
                })
                .unwrap_or_default()
        };
        let mut symbols_row = h_flex().gap_1().items_center().flex_wrap();
        if symbol_entries.is_empty() {
            symbols_row = symbols_row.child(
                div()
                    .text_size(px(10.0))
                    .text_color(rgb(theme::FAINT))
                    .child("No symbols or imports in the active binary"),
            );
        } else {
            for (ix, (name, offset)) in symbol_entries.into_iter().enumerate() {
                let root = self.root.clone();
                let raw = format!("file:{offset:#x}");
                symbols_row = symbols_row.child(
                    Button::new(("tool-symbol", ix))
                        .xsmall()
                        .ghost()
                        .label(format!("{name} @ {offset:#x}"))
                        .tooltip("Jump the active hex tab to this symbol/import")
                        .on_click(cx.listener(move |_, _, window, cx| {
                            let root = root.clone();
                            let raw = raw.clone();
                            run_in_root(&root, window, cx, |root, window, cx| {
                                root.goto_offset(&raw, window, cx);
                            });
                        })),
                );
            }
        }

        panel_shell()
            .p_3()
            .gap_2()
            .child(panel_heading(
                "TOOLS",
                "Hex editing helpers for the active tab",
            ))
            .child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .flex_wrap()
                    .child(label("Go to offset/address/symbol"))
                    .child(div().w(px(190.0)).child(Input::new(&self.goto_input).small()))
                    .child(
                        Button::new("goto-run")
                            .small()
                            .outline()
                            .label("Go")
                            .disabled(!has_doc)
                            .on_click(cx.listener(|this, _, window, cx| {
                                let raw = this.goto_input.read(cx).value().to_string();
                                this.do_goto(&raw, window, cx);
                            })),
                    )
                    .child(
                        div()
                            .w(px(1.0))
                            .h(px(20.0))
                            .bg(rgb(theme::BORDER))
                            .mx_1(),
                    )
                    .child(label("Find hex/text/utf16"))
                    .child(div().w(px(280.0)).child(Input::new(&self.find_input).small()))
                    .child(
                        Button::new("find-run")
                            .small()
                            .outline()
                            .label("Find next")
                            .disabled(!has_doc)
                            .on_click(cx.listener(|this, _, window, cx| {
                                let raw = this.find_input.read(cx).value().to_string();
                                this.do_find(&raw, window, cx);
                            })),
                    ),
            )
            .child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .flex_wrap()
                    .child(
                        Button::new("tool-insert")
                            .small()
                            .ghost()
                            .label("Insert 0x00")
                            .disabled(!has_doc)
                            .on_click(cx.listener(|this, _, window, cx| {
                                let root = this.root.clone();
                                run_in_root(&root, window, cx, |root, window, cx| {
                                    root.insert_zero(window, cx);
                                });
                            })),
                    )
                    .child(
                        Button::new("tool-delete")
                            .small()
                            .ghost()
                            .label("Delete byte")
                            .disabled(!has_doc)
                            .on_click(cx.listener(|this, _, window, cx| {
                                let root = this.root.clone();
                                run_in_root(&root, window, cx, |root, window, cx| {
                                    root.delete_byte(window, cx);
                                });
                            })),
                    )
                    .child(
                        Button::new("tool-undo")
                            .small()
                            .ghost()
                            .label("Undo")
                            .disabled(!can_undo)
                            .on_click(cx.listener(|this, _, window, cx| {
                                let root = this.root.clone();
                                run_in_root(&root, window, cx, |root, window, cx| {
                                    root.undo_active(window, cx);
                                });
                            })),
                    )
                    .child(
                        Button::new("tool-redo")
                            .small()
                            .ghost()
                            .label("Redo")
                            .disabled(!can_redo)
                            .on_click(cx.listener(|this, _, window, cx| {
                                let root = this.root.clone();
                                run_in_root(&root, window, cx, |root, window, cx| {
                                    root.redo_active(window, cx);
                                });
                            })),
                    )
                    .child(
                        div()
                            .w(px(1.0))
                            .h(px(20.0))
                            .bg(rgb(theme::BORDER))
                            .mx_1(),
                    )
                    .child(
                        Button::new("tool-save")
                            .small()
                            .primary()
                            .label("Save")
                            .disabled(!has_doc)
                            .on_click(cx.listener(|this, _, window, cx| {
                                let root = this.root.clone();
                                run_in_root(&root, window, cx, |root, window, cx| {
                                    root.save_active(window, cx);
                                });
                            })),
                    )
                    .child(
                        div()
                            .text_size(px(10.5))
                            .text_color(rgb(theme::FAINT))
                            .child("Del deletes · Ins inserts 0x00 · Tab switches HEX/ASCII · Shift+arrows selects"),
                    ),
            )
            .child(
                h_flex()
                    .gap_1p5()
                    .items_center()
                    .flex_wrap()
                    .child(label("Symbols / imports (click to jump):"))
                    .child(symbols_row),
            )
    }
}
