//! Center-dock Byte Map / Entropy Map tab.
//!
//! Renders the document as a 2D heatmap image. The Byte Map tab supports byte
//! value, nibble, bit density and region modes; the Entropy tab is the
//! separate entropy view — the same renderer fixed to windowed Shannon
//! entropy with selectable window sizes. Computation is shared with
//! `heatmap.rs`; this file only handles GPUI state, controls and image
//! creation.

use std::sync::Arc;

use gpui_kit::component::dock::{BasePanel, Panel, PanelEvent, PanelId};
use gpui_kit::component::{
    Selectable as _, Sizable as _, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex, v_flex,
};
use gpui_kit::StatefulInteractiveElement as _;
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::app_model::{AppModel, PanelSlot};
use crate::binary::{self, BinaryFormat};
use crate::document::Document;
use crate::heatmap::{self, Heatmap, MapMode, RegionClass, IMAGE_WIDTH};
use crate::theme;
use crate::util::human_size;
use crate::workspace_view::Workspace;

/// Bytes read from the start of the document for a heatmap.
const MAP_MAX_BYTES: u64 = 8 * 1024 * 1024;
/// Entropy window sizes offered in the UI.
const ENTROPY_WINDOWS: [usize; 7] = [16, 32, 64, 128, 256, 512, 1024];

/// Which kind of map tab this is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapKind {
    ByteMap,
    Entropy,
}

impl MapKind {
    fn heading(self) -> &'static str {
        match self {
            MapKind::ByteMap => "BYTE MAP",
            MapKind::Entropy => "ENTROPY MAP",
        }
    }

    fn badge(self) -> &'static str {
        match self {
            MapKind::ByteMap => "MAP",
            MapKind::Entropy => "ENT",
        }
    }

    fn tab_prefix(self) -> &'static str {
        match self {
            MapKind::ByteMap => "map",
            MapKind::Entropy => "entropy",
        }
    }
}

pub struct MapPanel {
    focus_handle: FocusHandle,
    doc_id: u64,
    doc_name: SharedString,
    doc: Entity<Document>,
    app: Entity<AppModel>,
    root: WeakEntity<Workspace>,
    kind: MapKind,
    mode: MapMode,
    window: usize,
    heatmap: Option<Heatmap>,
    image: Option<Arc<RenderImage>>,
    format: Option<BinaryFormat>,
    scroll: ScrollHandle,
    status: SharedString,
    error: Option<String>,
    _doc_subscription: Subscription,
}

impl MapPanel {
    pub fn new(
        kind: MapKind,
        doc: Entity<Document>,
        app: Entity<AppModel>,
        root: WeakEntity<Workspace>,
        cx: &mut Context<Self>,
    ) -> Self {
        let doc_id = doc.read(cx).id;
        let doc_name = doc.read(cx).name.clone();
        let doc_sub = cx.observe(&doc, |this, doc, cx| {
            this.doc_name = doc.read(cx).name.clone();
            cx.notify();
        });
        let mode = match kind {
            MapKind::ByteMap => MapMode::Value,
            MapKind::Entropy => MapMode::Entropy,
        };
        let mut this = Self {
            focus_handle: cx.focus_handle(),
            doc_id,
            doc_name,
            doc,
            app,
            root,
            kind,
            mode,
            window: 64,
            heatmap: None,
            image: None,
            format: None,
            scroll: ScrollHandle::new(),
            status: "Scanning…".into(),
            error: None,
            _doc_subscription: doc_sub,
        };
        this.rebuild(cx);
        this
    }

    pub fn doc_id(&self) -> u64 {
        self.doc_id
    }

    pub fn kind(&self) -> MapKind {
        self.kind
    }

    pub fn doc_name(&self) -> &SharedString {
        &self.doc_name
    }

    /// Recompute the heatmap from the current document contents.
    fn rebuild(&mut self, cx: &mut Context<Self>) {
        let _ = self.rebuild_inner(cx);
        cx.notify();
    }

    fn rebuild_inner(&mut self, cx: &mut Context<Self>) -> Result<(), ()> {
        let doc = self.doc.read(cx);
        let buffer = &doc.buffer;
        let len = buffer.len();
        if len == 0 {
            self.heatmap = None;
            self.image = None;
            self.error = Some("The file is empty; nothing to map".into());
            self.status = "0 bytes".into();
            return Err(());
        }
        let take = len.min(MAP_MAX_BYTES);
        let bytes = buffer.slice(0, take as usize);
        let info = binary::parse_file(len, &|offset, read_len| buffer.slice(offset, read_len))
            .ok()
            .flatten();
        let (format, sections) = match info {
            Some(info) => (Some(info.format), info.sections),
            None => (None, Vec::new()),
        };
        let regions = (self.mode == MapMode::Regions)
            .then(|| heatmap::region_map(&bytes, 0, &sections));
        let map = heatmap::build_heatmap(
            &bytes,
            0,
            len,
            self.mode,
            self.window,
            regions.as_deref(),
        );
        let image = render_image(&map).map(Arc::new);
        let mut status = format!(
            "{}×{} px · {} per px · {} of {}",
            map.width,
            map.height,
            human_size(map.bytes_per_pixel.max(1)),
            human_size(map.covered),
            human_size(map.total)
        );
        if take < len {
            status.push_str(&format!(
                " · first {} only",
                human_size(MAP_MAX_BYTES)
            ));
        }
        if let Some(stats) = map.stats {
            status.push_str(&format!(
                " · entropy mean {:.2} min {:.2} max {:.2} bits/byte",
                stats.mean, stats.min, stats.max
            ));
        }
        let _ = sections;
        self.format = format;
        self.heatmap = Some(map);
        self.image = image;
        self.error = None;
        self.status = status.into();
        Ok(())
    }

    fn reload(&mut self, cx: &mut Context<Self>) {
        if self.rebuild_inner(cx).is_ok() {
            self.status = format!("{} · reloaded", self.status).into();
        }
        cx.notify();
    }

    fn set_mode(&mut self, mode: MapMode, cx: &mut Context<Self>) {
        if self.mode == mode {
            return;
        }
        self.mode = mode;
        self.rebuild(cx);
    }

    fn set_window(&mut self, window: usize, cx: &mut Context<Self>) {
        if self.window == window || !ENTROPY_WINDOWS.contains(&window) {
            return;
        }
        self.window = window;
        self.rebuild(cx);
    }

    fn effective_mode(&self) -> MapMode {
        match self.kind {
            MapKind::Entropy => MapMode::Entropy,
            MapKind::ByteMap => self.mode,
        }
    }
}

/// Convert the GPUI-free heatmap into a GPUI image. GPUI expects BGRA bytes in
/// its frames, so the red and blue channels are swapped here.
fn render_image(map: &Heatmap) -> Option<RenderImage> {
    if map.width == 0 || map.height == 0 || map.rgba.is_empty() {
        return None;
    }
    let mut bgra = map.rgba.clone();
    for pixel in bgra.chunks_exact_mut(4) {
        pixel.swap(0, 2);
    }
    let image = image::RgbaImage::from_raw(map.width as u32, map.height as u32, bgra)?;
    Some(RenderImage::new(vec![image::Frame::new(image)]))
}

fn swatch(color: [u8; 3], label: &'static str) -> AnyElement {
    h_flex()
        .gap_1()
        .items_center()
        .child(
            div()
                .w(px(8.0))
                .h(px(8.0))
                .rounded_sm()
                .bg(rgb(u32::from_be_bytes([0, color[0], color[1], color[2]]))),
        )
        .child(
            div()
                .text_size(px(9.0))
                .text_color(rgb(theme::FAINT))
                .child(label),
        )
        .into_any_element()
}

fn entropy_legend() -> AnyElement {
    let mut row = h_flex().gap_1().items_center();
    for step in 0..=8 {
        let color = heatmap::heat_color(step as f32 / 8.0);
        let label = if step == 0 || step == 8 {
            format!("{step}")
        } else {
            String::new()
        };
        row = row.child(
            h_flex()
                .gap_1()
                .items_center()
                .child(
                    div()
                        .w(px(18.0))
                        .h(px(8.0))
                        .bg(rgb(u32::from_be_bytes([
                            0, color[0], color[1], color[2],
                        ]))),
                )
                .when(!label.is_empty(), |el| {
                    el.child(
                        div()
                            .text_size(px(9.0))
                            .text_color(rgb(theme::FAINT))
                            .child(label),
                    )
                }),
        );
    }
    row.child(
        div()
            .pl_1()
            .text_size(px(9.0))
            .text_color(rgb(theme::FAINT))
            .child("bits/byte"),
    )
    .into_any_element()
}

fn region_legend() -> AnyElement {
    h_flex()
        .gap_2()
        .items_center()
        .child(swatch(RegionClass::Code.color(), "code"))
        .child(swatch(RegionClass::Data.color(), "data"))
        .child(swatch(RegionClass::Strings.color(), "strings"))
        .child(swatch(RegionClass::Unknown.color(), "unknown"))
        .into_any_element()
}

impl EventEmitter<PanelEvent> for MapPanel {}

impl Focusable for MapPanel {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl BasePanel for MapPanel {
    fn panel_name(&self) -> &'static str {
        "MapPanel"
    }

    fn closable(&self, _: &App) -> bool {
        true
    }

    fn zoomable(&self, _: &App) -> bool {
        true
    }

    fn set_active(&mut self, active: bool, _window: &mut Window, cx: &mut Context<Self>) {
        if active {
            let panel_id = PanelId::from(cx.entity().entity_id());
            let doc_id = self.doc_id;
            self.app.update(cx, |app, cx| {
                app.set_active_panel(doc_id, PanelSlot::Map, panel_id);
                cx.notify();
            });
        }
    }

    fn on_removed(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let panel_id = PanelId::from(cx.entity().entity_id());
        let doc_id = self.doc_id;
        self.app.update(cx, |app, cx| {
            app.clear_active_panel(doc_id, PanelSlot::Map, panel_id);
            cx.notify();
        });
    }
}

impl Panel for MapPanel {
    fn tab_name(&self, _: &App) -> Option<SharedString> {
        Some(format!("{}: {}", self.kind.tab_prefix(), self.doc_name).into())
    }

    fn title(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        h_flex()
            .gap_1p5()
            .items_center()
            .child(
                div()
                    .text_size(px(10.0))
                    .font_semibold()
                    .text_color(rgb(theme::ACCENT))
                    .child(self.kind.badge()),
            )
            .child(self.doc_name.clone())
    }

    fn inner_padding(&self, _: &App) -> bool {
        false
    }
}

mod render;

#[cfg(test)]
mod tests {
    use super::render_image;
    use crate::heatmap::{self, MapMode};

    #[test]
    fn render_image_swaps_to_bgra() {
        let map = heatmap::build_heatmap(&[0x11, 0x22, 0x33], 0, 3, MapMode::Value, 32, None);
        let image = render_image(&map).expect("image");
        let bytes = image.as_bytes(0).expect("frame data");
        // Value r=g=b so swap is a no-op; verify dimensions and alpha.
        assert_eq!(bytes.len(), 3 * 4);
        assert_eq!(bytes[0..4], [0x11, 0x11, 0x11, 255]);
    }

    #[test]
    fn render_image_handles_partial_last_row() {
        let data = vec![0x55u8; 327_678];
        let map = heatmap::build_heatmap(&data, 0, data.len() as u64, MapMode::Value, 32, None);
        assert_eq!(map.width, 512);
        assert_eq!(map.height, 320);
        assert_eq!(map.rgba.len(), map.width * map.height * 4);
        assert!(render_image(&map).is_some());
    }

    #[test]
    fn render_image_rejects_empty() {
        let map = heatmap::build_heatmap(&[], 0, 0, MapMode::Value, 32, None);
        assert!(render_image(&map).is_none());
    }
}
