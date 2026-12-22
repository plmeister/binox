//! Rendering for the Byte Map / Entropy Map tab.

use super::*;
use gpui_kit::base::{Scrollbar, ScrollbarMode};

impl Render for MapPanel {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let effective = self.effective_mode();
        let format_label = self
            .format
            .map(|format| format.label())
            .unwrap_or("raw bytes");

        // Mode selector (Byte Map) or window selector (Entropy).
        let mut controls = h_flex().gap_1().items_center().flex_wrap();
        if self.kind == MapKind::ByteMap {
            controls = controls.child(
                div()
                    .pr_1()
                    .text_size(px(9.5))
                    .font_semibold()
                    .text_color(rgb(theme::FAINT))
                    .child("MODE"),
            );
            for mode in MapMode::ALL {
                let selected = mode == self.mode;
                controls = controls.child(
                    Button::new(("map-mode", mode as usize))
                        .xsmall()
                        .ghost()
                        .label(mode.label())
                        .tooltip(mode.description())
                        .selected(selected)
                        .on_click(cx.listener(move |this, _, _window, cx| this.set_mode(mode, cx))),
                );
            }
        }
        if self.kind == MapKind::Entropy {
            controls = controls.child(
                div()
                    .pr_1()
                    .text_size(px(9.5))
                    .font_semibold()
                    .text_color(rgb(theme::FAINT))
                    .child("WINDOW"),
            );
            for window in ENTROPY_WINDOWS {
                let selected = window == self.window;
                controls = controls.child(
                    Button::new(("map-window", window))
                        .xsmall()
                        .ghost()
                        .label(format!("{window} B"))
                        .tooltip(format!("Shannon entropy over {window}-byte windows"))
                        .selected(selected)
                        .on_click(
                            cx.listener(move |this, _, _window, cx| this.set_window(window, cx)),
                        ),
                );
            }
        }

        let legend = match effective {
            MapMode::Value => h_flex()
                .gap_2()
                .items_center()
                .child(swatch([0, 0, 0], "0x00 black"))
                .child(swatch([255, 255, 255], "0xFF white"))
                .into_any_element(),
            MapMode::Bits => h_flex()
                .gap_2()
                .items_center()
                .child(swatch([0, 0, 0], "0 bits"))
                .child(swatch([128, 128, 128], "4 bits"))
                .child(swatch([255, 255, 255], "8 bits"))
                .into_any_element(),
            MapMode::Nibbles => h_flex()
                .gap_2()
                .items_center()
                .child(swatch(nibble_demo(0xF0), "nibble F0"))
                .child(swatch(nibble_demo(0x3C), "nibble 3C"))
                .child(
                    div()
                        .text_size(px(9.0))
                        .text_color(rgb(theme::FAINT))
                        .child("high nibble = hue, low nibble = intensity"),
                )
                .into_any_element(),
            MapMode::Entropy => entropy_legend(),
            MapMode::Regions => region_legend(),
        };

        let status = div()
            .text_size(px(10.0))
            .text_color(rgb(if self.error.is_some() {
                theme::DIRTY
            } else {
                theme::MUTED
            }))
            .child(match &self.error {
                Some(err) => format!("{} · {err}", self.status),
                None => self.status.to_string(),
            });

        let has_image = self.error.is_none() && self.image.is_some() && self.heatmap.is_some();
        let body = if let Some(err) = &self.error {
            div()
                .flex_1()
                .min_h_0()
                .p_3()
                .text_size(px(11.0))
                .text_color(rgb(theme::DIRTY))
                .child(err.clone())
                .into_any_element()
        } else if let (Some(image), Some(map)) = (&self.image, &self.heatmap) {
            let (w, h) = (map.width as f32, map.height as f32);
            let scale = ((IMAGE_WIDTH as f32 / w).min(512.0 / h)).clamp(1.0, 8.0);
            // Cap the rendered height so a tall map can scroll instead of
            // pushing the header off-screen.
            let max_h = 620.0f32;
            let scale = scale.min(max_h / h).max(0.25);
            let display_w = (w * scale).max(1.0);
            let display_h = (h * scale).max(1.0);
            div()
                .id("map-scroll")
                .w_full()
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .track_scroll(&self.scroll)
                .p_3()
                .child(
                    div()
                        .id("map-image-wrap")
                        .rounded_md()
                        .overflow_hidden()
                        .border_1()
                        .border_color(rgb(theme::BORDER))
                        .w(px(display_w))
                        .h(px(display_h))
                        .child(
                            img(ImageSource::Render(image.clone()))
                                .w(px(display_w))
                                .h(px(display_h)),
                        ),
                )
                .into_any_element()
        } else {
            div()
                .flex_1()
                .min_h_0()
                .p_3()
                .text_size(px(11.0))
                .text_color(rgb(theme::MUTED))
                .child("Nothing to display.")
                .into_any_element()
        };

        v_flex()
            .size_full()
            .bg(rgb(theme::PANEL_BG))
            .gap_2()
            .p_3()
            .child(controls)
            .child(
                h_flex()
                    .w_full()
                    .gap_3()
                    .items_center()
                    .justify_between()
                    .flex_wrap()
                    .child(status)
                    .child(legend),
            )
            .child(
                div()
                    .relative()
                    .flex()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_hidden()
                    .child(body)
                    .when(has_image, |el| {
                        el.child(
                            Scrollbar::vertical(&self.scroll)
                                .id("map-scrollbar")
                                .mode(ScrollbarMode::Always)
                                .viewport_from_layout(),
                        )
                    }),
            )
    }
}

fn nibble_demo(byte: u8) -> [u8; 3] {
    let hi = heatmap::nibble_palette(byte >> 4);
    let intensity = ((byte & 0x0F) as f32 + 1.0) / 16.0;
    [
        (hi[0] * intensity * 255.0).round() as u8,
        (hi[1] * intensity * 255.0).round() as u8,
        (hi[2] * intensity * 255.0).round() as u8,
    ]
}
