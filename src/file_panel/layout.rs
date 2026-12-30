use super::*;

impl HexLayout {
    pub const ALL: [HexLayout; 3] = [HexLayout::Bytes8, HexLayout::Bytes16, HexLayout::Bytes32];

    pub fn bytes_per_row(self) -> u64 {
        match self {
            HexLayout::Bytes8 => 8,
            HexLayout::Bytes16 => 16,
            HexLayout::Bytes32 => 32,
        }
    }

    /// A visual gap is drawn before every multiple of this many columns.
    pub fn group_size(self) -> u64 {
        match self {
            HexLayout::Bytes8 => 4,
            HexLayout::Bytes16 => 8,
            HexLayout::Bytes32 => 8,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            HexLayout::Bytes8 => "8",
            HexLayout::Bytes16 => "16",
            HexLayout::Bytes32 => "32",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            HexLayout::Bytes8 => "8 bytes per row, 4-byte groups",
            HexLayout::Bytes16 => "16 bytes per row, 8-byte groups",
            HexLayout::Bytes32 => "32 bytes per row, 8-byte groups",
        }
    }

    pub(super) fn offset_width(self) -> f32 {
        match self {
            HexLayout::Bytes8 => 84.0,
            HexLayout::Bytes16 => 92.0,
            HexLayout::Bytes32 => 74.0,
        }
    }

    pub(super) fn hex_cell_width(self) -> f32 {
        match self {
            HexLayout::Bytes8 | HexLayout::Bytes16 => 25.0,
            HexLayout::Bytes32 => 14.0,
        }
    }

    pub(super) fn group_gap(self) -> f32 {
        match self {
            HexLayout::Bytes8 => 8.0,
            HexLayout::Bytes16 => 10.0,
            HexLayout::Bytes32 => 5.0,
        }
    }

    pub(super) fn ascii_cell_width(self) -> f32 {
        match self {
            HexLayout::Bytes8 | HexLayout::Bytes16 => 13.0,
            HexLayout::Bytes32 => 6.0,
        }
    }

    pub(super) fn ascii_pad(self) -> f32 {
        match self {
            HexLayout::Bytes8 | HexLayout::Bytes16 => 14.0,
            HexLayout::Bytes32 => 10.0,
        }
    }

    pub(super) fn font_size(self) -> f32 {
        match self {
            HexLayout::Bytes8 | HexLayout::Bytes16 => 13.0,
            HexLayout::Bytes32 => 10.0,
        }
    }

    pub(super) fn header_font_size(self) -> f32 {
        match self {
            HexLayout::Bytes8 | HexLayout::Bytes16 => 11.0,
            HexLayout::Bytes32 => 9.0,
        }
    }
}

/// Scrollbar adapter between pixel offsets and the virtualized row index.
#[derive(Clone)]
pub(super) struct HexScrollHandle {
    state: Rc<RefCell<HexScrollState>>,
}

#[derive(Default)]
struct HexScrollState {
    offset_y: f32,
    pending_y: Option<f32>,
    viewport_height: f32,
    content_height: f32,
}

impl HexScrollHandle {
    pub(super) fn new() -> Self {
        Self {
            state: Rc::new(RefCell::new(HexScrollState::default())),
        }
    }

    /// Row index requested by a scrollbar drag since the last render.
    pub(super) fn take_pending_row(&self, row_height: f32, max_scroll_row: u64) -> Option<u64> {
        let mut state = self.state.borrow_mut();
        let pending = state.pending_y.take()?;
        state.offset_y = pending;
        let max_offset = (state.content_height - state.viewport_height).max(0.0);
        let row = if max_offset > 0.0 && -pending >= max_offset - 0.5 {
            max_scroll_row
        } else {
            (((-pending) / row_height).round().max(0.0) as u64).min(max_scroll_row)
        };
        Some(row)
    }

    pub(super) fn sync(&self, offset_y: f32, viewport_height: f32, content_height: f32) {
        let mut state = self.state.borrow_mut();
        state.offset_y = offset_y;
        state.viewport_height = viewport_height;
        state.content_height = content_height;
        state.pending_y = None;
    }
}

impl ScrollbarHandle for HexScrollHandle {
    fn viewport_bounds(&self) -> Bounds<Pixels> {
        let height = self.state.borrow().viewport_height;
        Bounds::new(point(px(0.), px(0.)), size(px(10.0), px(height)))
    }

    fn offset(&self) -> Point<Pixels> {
        point(px(0.), px(self.state.borrow().offset_y))
    }

    fn set_offset(&self, offset: Point<Pixels>) {
        let y = f32::from(offset.y);
        let mut state = self.state.borrow_mut();
        if (state.offset_y - y).abs() > 0.01 || state.pending_y.is_some() {
            state.offset_y = y;
            state.pending_y = Some(y);
        }
    }

    fn content_size(&self) -> Size<Pixels> {
        size(px(10.0), px(self.state.borrow().content_height))
    }
}
