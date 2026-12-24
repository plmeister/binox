//! Tools panel (bottom dock): goto, find/hex edit helpers.

use super::*;

// ===========================================================================
// Tools panel (bottom dock)
// ===========================================================================

pub struct ToolsPanel {
    focus_handle: FocusHandle,
    app: Entity<AppModel>,
    root: WeakEntity<Binox>,
    goto_input: Entity<InputState>,
    find_input: Entity<InputState>,
    _subscriptions: Vec<Subscription>,
}

impl ToolsPanel {
    pub fn new(
        app: Entity<AppModel>,
        root: WeakEntity<Binox>,
        goto_input: Entity<InputState>,
        find_input: Entity<InputState>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let goto_sub = cx.subscribe_in(&goto_input, window, |this, state, ev: &InputEvent, window, cx| {
            if matches!(ev, InputEvent::PressEnter { .. }) {
                let raw = state.read(cx).value().to_string();
                this.do_goto(&raw, window, cx);
            }
        });
        let find_sub = cx.subscribe_in(&find_input, window, |this, state, ev: &InputEvent, window, cx| {
            if matches!(ev, InputEvent::PressEnter { .. }) {
                let raw = state.read(cx).value().to_string();
                this.do_find(&raw, window, cx);
            }
        });
        let app_sub = cx.observe(&app, |_, _, cx| cx.notify());

        Self {
            focus_handle: cx.focus_handle(),
            app,
            root,
            goto_input,
            find_input,
            _subscriptions: vec![goto_sub, find_sub, app_sub],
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
            let app = self.app.read(cx);
            match app.active_doc() {
                Some(doc) => {
                    let buffer = doc.panel.read(cx).buffer();
                    (true, buffer.can_undo(), buffer.can_redo())
                }
                None => (false, false, false),
            }
        };
        let label = |text: &'static str| {
            div()
                .text_size(px(11.0))
                .text_color(rgb(theme::MUTED))
                .child(text)
        };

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
    }
}
