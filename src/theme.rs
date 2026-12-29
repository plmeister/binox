//! Binox's dark palette. The chrome uses gpui-component's dark theme; the
//! hex grid uses this fixed palette so byte cells stay legible and consistent.

pub const APP_BG: u32 = 0x0B0E14;
pub const BAR_BG: u32 = 0x121722;
pub const BORDER: u32 = 0x242C3C;
pub const TEXT: u32 = 0xD8DEE9;
pub const MUTED: u32 = 0x7B88A1;
pub const FAINT: u32 = 0x4A556B;
pub const ACCENT: u32 = 0x7AA2F7;
pub const ACCENT_SOFT: u32 = 0x1E2A44;

pub const HEX_BG: u32 = 0x0D1119;
pub const HEX_HEADER_BG: u32 = 0x141A26;
pub const HEX_BORDER: u32 = 0x1C2333;
pub const OFFSET_TEXT: u32 = 0x6D83B0;
pub const HEADER_TEXT: u32 = 0x5F6E8A;
pub const HEX_TEXT: u32 = 0xD5DCEA;
pub const ASCII_PRINT: u32 = 0xB8C6E0;
pub const ASCII_DOT: u32 = 0x47536B;
pub const CURSOR_BG: u32 = 0x3D6FE0;
pub const CURSOR_TEXT: u32 = 0xFFFFFF;
pub const SELECTION_BG: u32 = 0x263B63;
/// Rows related to the selected instruction (its branch target, or rows that
/// branch to the selected address).
pub const REFERENCE_BG: u32 = 0x332A52;
/// Rows related through register dependencies (reaching definitions or uses).
pub const DEPENDENCY_BG: u32 = 0x1E3A3A;
/// Definitions overwritten by the selected instruction's register write.
pub const OVERWRITTEN_BG: u32 = 0x4A2626;
pub const SELECTION_CURSOR_BG: u32 = 0x4D7DF0;
pub const DIRTY: u32 = 0xF5B85A;
pub const SUCCESS: u32 = 0x73DACA;

pub const PANEL_BG: u32 = 0x10141D;
pub const CARD_BG: u32 = 0x151B27;
/// Listing/CFG background for code covered by an execution trace.
pub const TRACE_EXECUTED_BG: u32 = 0x122A26;
/// Listing/CFG background for decoded code not covered by a trace.
pub const TRACE_UNEXECUTED_BG: u32 = 0x10141D;
