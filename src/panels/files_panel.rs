//! Files panel (left dock): open documents and recents.

use super::*;

// ===========================================================================
// Files panel (left dock)
// ===========================================================================

pub struct FilesPanel {
    focus_handle: FocusHandle,
    app: Entity<AppModel>,
    root: WeakEntity<Binox>,
    _subscription: Subscription,
}

impl FilesPanel {
    pub fn new(app: Entity<AppModel>, root: WeakEntity<Binox>, cx: &mut Context<Self>) -> Self {
        let subscription = cx.observe(&app, |_, _, cx| cx.notify());
        Self {
            focus_handle: cx.focus_handle(),
            app,
            root,
            _subscription: subscription,
        }
    }

    fn select(&mut self, id: u64, window: &mut Window, cx: &mut Context<Self>) {
        let root = self.root.clone();
        run_in_root(&root, window, cx, |root, window, cx| {
            root.select_doc(id, window, cx);
        });
    }
}

impl EventEmitter<PanelEvent> for FilesPanel {}

impl Focusable for FilesPanel {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl BasePanel for FilesPanel {
    fn panel_name(&self) -> &'static str {
        "FilesPanel"
    }

    fn closable(&self, _: &App) -> bool {
        false
    }

    fn zoomable(&self, _: &App) -> bool {
        false
    }
}

impl Panel for FilesPanel {
    fn tab_name(&self, _: &App) -> Option<SharedString> {
        Some("Files".into())
    }

    fn title(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        "Files"
    }

    fn inner_padding(&self, _: &App) -> bool {
        false
    }
}

impl Render for FilesPanel {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let (active_id, docs) = {
            let app = self.app.read(cx);
            let docs: Vec<(u64, SharedString, bool, u64, Option<std::path::PathBuf>)> = app
                .docs
                .iter()
                .map(|doc| {
                    (
                        doc.id,
                        doc.name.clone(),
                        doc.dirty,
                        doc.len,
                        doc.path.clone(),
                    )
                })
                .collect();
            (app.active, docs)
        };

        let mut list = v_flex().flex_1().min_h_0().gap_0p5().overflow_y_scrollbar();
        for (id, name, dirty, len, path) in docs {
            let is_active = active_id == Some(id);
            list = list.child(
                div()
                    .id(("doc-row", id))
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_2()
                    .py_1p5()
                    .rounded_md()
                    .cursor_pointer()
                    .when(is_active, |el| el.bg(rgb(theme::ACCENT_SOFT)))
                    .hover(|style| style.bg(rgb(theme::CARD_BG)))
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.select(id, window, cx);
                    }))
                    .child(
                        div()
                            .w(px(7.0))
                            .h(px(7.0))
                            .flex_shrink_0()
                            .rounded_full()
                            .bg(rgb(if dirty { theme::DIRTY } else { theme::FAINT })),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .when(is_active, |el| el.font_semibold())
                                    .text_color(rgb(if is_active {
                                        theme::TEXT
                                    } else {
                                        theme::ASCII_PRINT
                                    }))
                                    .child(name),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(rgb(theme::FAINT))
                                    .child(match path {
                                        Some(path) => path.display().to_string(),
                                        None => "in memory".to_string(),
                                    }),
                            ),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .text_size(px(10.5))
                            .text_color(rgb(theme::MUTED))
                            .child(human_size(len)),
                    ),
            );
        }

        panel_shell()
            .p_3()
            .gap_2()
            .child(panel_heading(
                "OPEN FILES",
                "Click a tab name to switch. Drag tabs or panel titles to rearrange.",
            ))
            .child(list)
            .child(
                div()
                    .text_size(px(10.5))
                    .text_color(rgb(theme::FAINT))
                    .child("Ctrl+N new · Ctrl+S save · Ctrl+W close"),
            )
    }
}

