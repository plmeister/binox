//! Data-at-cursor panel: decoded values at the active hex view's cursor.
//!
//! Formerly rendered as a fixed footer inside every hex view. It is now a
//! regular dock panel that can be moved, docked or closed like any other.

use super::*;

use gpui_kit::component::dock::{BasePanel, Panel, PanelEvent};
use gpui_kit::component::button::Button;

use crate::app_model::AppModel;
use crate::decode::decode_table;
use crate::file_panel::EndianTab;
use crate::theme;
use crate::util::hex_offset;
use crate::workspace_view::Workspace;

pub struct CursorDataPanel {
    focus_handle: FocusHandle,
    app: Entity<AppModel>,
    workspace: WeakEntity<Workspace>,
    endian: EndianTab,
    _subscription: Subscription,
}

impl CursorDataPanel {
    pub fn new(
        app: Entity<AppModel>,
        workspace: WeakEntity<Workspace>,
        cx: &mut Context<Self>,
    ) -> Self {
        let subscription = cx.observe(&app, |_, _, cx| cx.notify());
        Self {
            focus_handle: cx.focus_handle(),
            app,
            workspace,
            endian: EndianTab::Little,
            _subscription: subscription,
        }
    }
}

impl EventEmitter<PanelEvent> for CursorDataPanel {}

impl Focusable for CursorDataPanel {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl BasePanel for CursorDataPanel {
    fn panel_name(&self) -> &'static str {
        "CursorDataPanel"
    }

    fn closable(&self, _: &App) -> bool {
        true
    }

    fn zoomable(&self, _: &App) -> bool {
        false
    }
}

impl Panel for CursorDataPanel {
    fn tab_name(&self, _: &App) -> Option<SharedString> {
        Some("Data at cursor".into())
    }

    fn title(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        "Data at cursor"
    }

    fn inner_padding(&self, _: &App) -> bool {
        false
    }
}

impl Render for CursorDataPanel {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        // Keep the observer subscription used so the panel refreshes whenever
        // the active hex view publishes a cursor move.
        let _ = &self.app;
        let snapshot = self
            .workspace
            .upgrade()
            .and_then(|ws| ws.read(cx).active_hex_snapshot(cx));
        let (bytes, offset, address_text) = match snapshot {
            Some((bytes, cursor)) => {
                let formatted = hex_offset(cursor);
                (bytes, cursor, Some(formatted))
            }
            None => (Vec::new(), 0, None),
        };
        let rows = decode_table(&bytes);
        let tab = self.endian;
        let filtered_rows: Vec<_> = rows
            .into_iter()
            .filter(|r| {
                if r.format == "u8" || r.format == "i8" {
                    true
                } else if tab == EndianTab::Little {
                    r.format.contains("LE")
                } else {
                    r.format.contains("BE")
                }
            })
            .collect();

        let tabs = h_flex()
            .gap_1()
            .items_center()
            .child(
                div()
                    .text_size(px(10.0))
                    .font_semibold()
                    .text_color(rgb(theme::FAINT))
                    .child(match &address_text {
                        Some(offset) => format!("DATA AT CURSOR · {offset}"),
                        None => "DATA AT CURSOR".to_string(),
                    }),
            )
            .child(
                (if tab == EndianTab::Little {
                    Button::new("endian-le").xsmall().primary()
                } else {
                    Button::new("endian-le").xsmall().ghost()
                })
                .label("LE")
                .on_click(cx.listener(|this, _, _, cx| {
                    this.endian = EndianTab::Little;
                    cx.notify();
                })),
            )
            .child(
                (if tab == EndianTab::Big {
                    Button::new("endian-be").xsmall().primary()
                } else {
                    Button::new("endian-be").xsmall().ghost()
                })
                .label("BE")
                .on_click(cx.listener(|this, _, _, cx| {
                    this.endian = EndianTab::Big;
                    cx.notify();
                })),
            );

        let body: AnyElement = if address_text.is_none() {
            div()
                .text_size(px(10.0))
                .text_color(rgb(theme::FAINT))
                .child("Open a hex view in this workspace to inspect values at the cursor.")
                .into_any_element()
        } else if filtered_rows.is_empty() {
            div()
                .text_size(px(10.0))
                .text_color(rgb(theme::FAINT))
                .child("No bytes at the cursor.")
                .into_any_element()
        } else {
            let mut table_div = v_flex().gap_1().w_full();
            for row in filtered_rows {
                table_div = table_div.child(
                    h_flex()
                        .gap_3()
                        .items_center()
                        .text_size(px(10.0))
                        .child(
                            div()
                                .w(px(55.0))
                                .text_color(rgb(theme::ACCENT))
                                .child(row.format),
                        )
                        .child(
                            div()
                                .w(px(110.0))
                                .text_color(rgb(theme::TEXT))
                                .child(row.decimal),
                        )
                        .child(
                            div()
                                .w(px(130.0))
                                .text_color(rgb(theme::SUCCESS))
                                .child(row.hex),
                        )
                        .child(
                            div()
                                .flex_1()
                                .text_color(rgb(theme::MUTED))
                                .child(row.oct),
                        ),
                );
            }
            div()
                .id("cursor-data-scroll")
                .flex_1()
                .min_h_0()
                .w_full()
                .overflow_y_scroll()
                .child(table_div)
                .into_any_element()
        };

        panel_shell()
            .p_2()
            .gap_2()
            .child(tabs)
            .child(body)
            .child(
                div()
                    .text_size(px(9.5))
                    .text_color(rgb(theme::FAINT))
                    .child(format!("cursor {}", hex_offset(offset))),
            )
    }
}
