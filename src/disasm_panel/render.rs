//! Rendering for the disassembly tab: header controls, references list and
//! the virtualized instruction listing.

use super::editor;
use super::*;
use crate::disasm::Instruction;
use gpui_kit::base::{Scrollbar, ScrollbarMode};

fn instruction_bytes<'a>(instruction: &Instruction, source: &'a [u8]) -> &'a [u8] {
    instruction.raw_bytes(source).unwrap_or(&[])
}

fn short(value: &str, max: usize) -> String {
    let mut out: String = value.chars().take(max).collect();
    if value.chars().count() > max {
        out.push('…');
    }
    out
}

fn swatch(color: u32, label: &'static str) -> AnyElement {
    h_flex()
        .gap_1()
        .items_center()
        .child(div().w(px(8.0)).h(px(8.0)).rounded_sm().bg(rgb(color)))
        .child(
            div()
                .text_size(px(9.0))
                .text_color(rgb(theme::FAINT))
                .child(label),
        )
        .into_any_element()
}

impl Render for DisasmPanel {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.show_graph {
            return self.render_graph(cx);
        }
        let mono = cx.theme().mono_font_family.clone();
        let density_strip = if self.show_density && !self.density_bins.is_empty() {
            let max_density = self
                .density_bins
                .iter()
                .map(|bin| bin.density)
                .fold(0.0f64, f64::max);
            let bars = self.density_bins.iter().map(|bin| {
                let ratio = if max_density > 0.0 {
                    (bin.density / max_density) as f32
                } else {
                    0.0
                };
                let blend = |a: u32, b: u32, t: f32| -> u32 {
                    let mix = |shift: u32| {
                        let ca = ((a >> shift) & 0xFF) as f32;
                        let cb = ((b >> shift) & 0xFF) as f32;
                        ((ca + (cb - ca) * t) as u32) & 0xFF
                    };
                    (mix(16) << 16) | (mix(8) << 8) | mix(0)
                };
                let color = blend(theme::BAR_BG, theme::ACCENT, ratio);
                div().flex_1().h(px(10.0)).bg(rgb(color))
            });
            Some(
                h_flex()
                    .w_full()
                    .h(px(10.0))
                    .gap_px()
                    .overflow_hidden()
                    .child(div().w(px(90.0)).flex_shrink_0())
                    .children(bars)
                    .into_any_element(),
            )
        } else {
            None
        };

        let editor = editor::annotation_editor(self, cx);
        let refs_row = editor::references_row(self, cx);
        let truncation_banner = (self.bytes_truncated || self.instructions_truncated).then(|| {
            let mut parts = Vec::new();
            if self.bytes_truncated {
                parts.push(format!(
                    "decoded first {} of {} bytes",
                    human_size(MAX_SECTION_BYTES),
                    human_size(self.section_size)
                ));
            }
            if self.instructions_truncated {
                parts.push(format!("stopped at {MAX_INSTRUCTIONS} instructions"));
            }
            div()
                .w_full()
                .px_2()
                .py_1()
                .rounded_sm()
                .bg(rgb(theme::CARD_BG))
                .border_1()
                .border_color(rgb(theme::DIRTY))
                .text_size(px(9.5))
                .text_color(rgb(theme::DIRTY))
                .child(format!(
                    "Listing truncated: {} — analysis below covers only the decoded prefix",
                    parts.join(" · ")
                ))
        });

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
        let dependency_highlights = self.dependency_highlights();
        let dep_related = dependency_highlights.related;
        let dep_overwritten = dependency_highlights.overwritten;
        let legend = h_flex()
            .gap_2()
            .items_center()
            .child(swatch(theme::SELECTION_BG, "selected"))
            .child(swatch(theme::REFERENCE_BG, "related to selection"))
            .child(swatch(theme::DEPENDENCY_BG, "register dependency"))
            .child(swatch(theme::OVERWRITTEN_BG, "overwritten"))
            .child(swatch(theme::DIRTY, "branch"))
            .when(self.trace.is_some(), |el| {
                el.child(swatch(theme::TRACE_EXECUTED_BG, "executed"))
                    .child(swatch(theme::TRACE_UNEXECUTED_BG, "unexecuted"))
            })
            .child(
                div()
                    .text_size(px(9.0))
                    .text_color(rgb(theme::FAINT))
                    .child("◀n = incoming refs"),
            );

        // Listing.
        let row_count = self.rows.len();
        let rows = self.rows.clone();
        let weak = cx.entity().downgrade();
        let selected_row = self.selected_row;
        let (selected_address, selected_target) = match self.rows.get(self.selected_row) {
            Some(row) => (Some(row.instruction.address_u64()), row.target),
            None => (None, None),
        };
        let mono_for_rows = mono.clone();
        let refs = self.refs.clone();
        let row_strings = self.row_strings.clone();
        let source_bytes = self.bytes.clone();
        let overlays = self.overlays.clone();
        let trace_coverage = self.trace_coverage.clone();
        let shared_highlights = self.shared_highlights.clone();
        let overlap_rows = self.overlap_rows.clone();
        let show_categories = self.show_categories;
        let show_stack_depth = self.show_stack_depth;
        let show_functions = self.show_functions;
        let show_source = self.show_source;
        let body = if self.show_graph {
            self.render_graph(cx)
        } else if let Some(err) = &self.error {
            div()
                .p_3()
                .text_size(px(11.0))
                .text_color(rgb(theme::DIRTY))
                .child(err.clone())
                .into_any_element()
        } else if row_count == 0 {
            div()
                .p_3()
                .text_size(px(11.0))
                .text_color(rgb(theme::MUTED))
                .child("No instructions decoded for this section.")
                .into_any_element()
        } else {
            let weak_entity = weak.clone();
            uniform_list("disasm-listing", row_count, move |range, _window, _cx| {
                let mut out = Vec::with_capacity(range.len());
                for ix in range {
                    let row = &rows[ix];
                    let address = row.instruction.address_u64();
                    let selected = ix == selected_row;
                    let overlapped = overlap_rows.get(ix).copied().unwrap_or(false);
                    let instruction_end = address.saturating_add(row.instruction.size as u64);
                    let shared_selected = shared_highlights.iter().any(|&(start, end)| {
                        let start = start;
                        let end = end.max(start.saturating_add(1));
                        address < end && start < instruction_end.max(address.saturating_add(1))
                    });
                    let is_branch = row.is_branch;
                    let in_dependency = dep_related.contains(&ix);
                    let is_overwritten = dep_overwritten.contains(&ix);
                    // Rows tied to the selection: the address the selected
                    // instruction branches to, and rows that branch to the
                    // selected address.
                    let references_selection = selected_address.is_some_and(|address| {
                        row.target == Some(address) && address != row.instruction.address_u64()
                    });
                    let referenced_by_selection =
                        selected_target.is_some_and(|target| target == address);
                    let is_reference =
                        !selected && (references_selection || referenced_by_selection);
                    let hex_bytes: Vec<String> = instruction_bytes(&row.instruction, &source_bytes)
                        .iter()
                        .map(|byte| format!("{byte:02X}"))
                        .collect();
                    let text = row.instruction.text();
                    let note = row.note.clone().unwrap_or_default();
                    let label = row.label.clone().unwrap_or_default();
                    // A label on a branch target is also shown at every site
                    // that references it, so both ends read the same name.
                    let display_label = if label.is_empty() {
                        row.target_label
                            .as_ref()
                            .map(|name| format!("→ {name}"))
                            .unwrap_or_default()
                    } else {
                        label.clone()
                    };
                    let ref_count = refs.get(&address).map(|list| list.len()).unwrap_or(0);
                    let referenced_string = row_strings
                        .get(ix)
                        .and_then(|entry| entry.as_ref())
                        .map(|string_ref| string_ref.value.clone());
                    let overlay = overlays.get(ix).cloned().unwrap_or_default();
                    let trace_count = trace_coverage
                        .as_ref()
                        .as_ref()
                        .map(|coverage| coverage.instruction_count(address).unwrap_or(0));
                    let trace_badge = trace_count.map(|count| {
                        div()
                            .flex_shrink_0()
                            .w(px(42.0))
                            .text_size(px(9.0))
                            .text_color(rgb(if count > 0 {
                                theme::SUCCESS
                            } else {
                                theme::MUTED
                            }))
                            .child(if count > 0 {
                                format!("{count}x")
                            } else {
                                "0".to_string()
                            })
                            .into_any_element()
                    });
                    let category_badge = if show_categories && !overlay.categories.is_empty() {
                        Some(
                            div()
                                .flex_shrink_0()
                                .text_size(px(9.0))
                                .text_color(rgb(theme::ACCENT))
                                .child(
                                    overlay
                                        .categories
                                        .iter()
                                        .map(|c| format!("{c:?}"))
                                        .collect::<Vec<_>>()
                                        .join(","),
                                )
                                .into_any_element(),
                        )
                    } else {
                        None
                    };
                    let stack_badge = if show_stack_depth {
                        overlay.stack_depth.map(|depth| format!("sp{depth:+}"))
                    } else {
                        None
                    };
                    let function_name = if show_functions {
                        overlay.function.clone()
                    } else {
                        None
                    };
                    let source_location = if show_source {
                        overlay.source.clone()
                    } else {
                        None
                    };
                    let weak_entity = weak_entity.clone();
                    let target_weak = weak_entity.clone();
                    let row_target = row.target;
                    let target_cell = div()
                        .id(("disasm-target", ix))
                        .w(px(120.0))
                        .flex_shrink_0()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_color(rgb(theme::ACCENT))
                        .child(display_label)
                        .when_some(row_target, |el, target| {
                            el.cursor_pointer().on_click(move |_, window, cx| {
                                cx.stop_propagation();
                                if let Some(panel) = target_weak.upgrade() {
                                    panel.update(cx, |panel, cx| {
                                        panel.goto_address(target, window, cx);
                                    });
                                }
                            })
                        });
                    let source_cell = source_location.map(|location| {
                        let source_weak = weak_entity.clone();
                        let text = format!(
                            "{}:{}",
                            crate::binary::dwarf::short_path(&location.file),
                            location.line
                        );
                        div()
                            .id(("disasm-source", ix))
                            .w(px(130.0))
                            .flex_shrink_0()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_size(px(9.0))
                            .text_color(rgb(theme::MUTED))
                            .cursor_pointer()
                            .child(text)
                            .on_click(move |_, window, cx| {
                                cx.stop_propagation();
                                if let Some(panel) = source_weak.upgrade() {
                                    panel.update(cx, |panel, cx| {
                                        panel.goto_source(location.clone(), window, cx);
                                    });
                                }
                            })
                            .into_any_element()
                    });
                    let mut line = h_flex()
                        .id(("disasm-row", ix))
                        .h(px(ROW_HEIGHT))
                        .w_full()
                        .px_2()
                        .gap_2()
                        .items_center()
                        .font_family(mono_for_rows.clone())
                        .text_size(px(10.5))
                        .when(label.is_empty(), |el| el.bg(rgb(theme::HEX_BG)))
                        .when(!label.is_empty(), |el| el.bg(rgb(theme::CARD_BG)))
                        .when_some(trace_count, |el, count| {
                            el.bg(rgb(if count > 0 {
                                theme::TRACE_EXECUTED_BG
                            } else {
                                theme::TRACE_UNEXECUTED_BG
                            }))
                        })
                        .when(is_reference, |el| el.bg(rgb(theme::REFERENCE_BG)))
                        .when(shared_selected && !selected, |el| {
                            el.bg(rgb(theme::REFERENCE_BG))
                        })
                        .when(in_dependency && !selected && !is_overwritten, |el| {
                            el.bg(rgb(theme::DEPENDENCY_BG))
                        })
                        .when(is_overwritten && !selected, |el| {
                            el.bg(rgb(theme::OVERWRITTEN_BG))
                        })
                        .when(selected, |el| el.bg(rgb(theme::SELECTION_BG)))
                        .child(
                            h_flex()
                                .w(px(96.0))
                                .flex_shrink_0()
                                .gap_1()
                                .items_center()
                                .child(
                                    div()
                                        .text_color(rgb(theme::OFFSET_TEXT))
                                        .child(format!("{address:08X}")),
                                )
                                .when(overlapped, |el| {
                                    el.child(
                                        div()
                                            .text_size(px(9.0))
                                            .text_color(rgb(theme::ACCENT))
                                            .child("⇄"),
                                    )
                                })
                                .when(ref_count > 0, |el| {
                                    el.child(
                                        div()
                                            .text_size(px(9.0))
                                            .text_color(rgb(theme::ACCENT))
                                            .child(format!("◀{ref_count}")),
                                    )
                                }),
                        )
                        .child(target_cell)
                        .child(
                            div()
                                .w(px(150.0))
                                .flex_shrink_0()
                                .text_color(rgb(theme::HEX_TEXT))
                                .child(hex_bytes.join(" ")),
                        )
                        .when_some(function_name, |el, name| {
                            el.child(
                                div()
                                    .w(px(110.0))
                                    .flex_shrink_0()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_size(px(9.0))
                                    .text_color(rgb(theme::SUCCESS))
                                    .child(name),
                            )
                        })
                        .when_some(source_cell, |el, cell| el.child(cell))
                        .when_some(stack_badge, |el, depth| {
                            el.child(
                                div()
                                    .flex_shrink_0()
                                    .text_size(px(9.0))
                                    .text_color(rgb(theme::DIRTY))
                                    .child(depth),
                            )
                        })
                        .when_some(trace_badge, |el, badge| el.child(badge))
                        .when_some(category_badge, |el, badge| el.child(badge))
                        .child(
                            h_flex()
                                .flex_1()
                                .min_w_0()
                                .overflow_hidden()
                                .gap_2()
                                .items_center()
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .text_color(rgb(if is_branch {
                                            theme::DIRTY
                                        } else {
                                            theme::TEXT
                                        }))
                                        .child(text)
                                        .when_some(referenced_string, |el, value: String| {
                                            el.child(
                                                div()
                                                    .flex_shrink_0()
                                                    .whitespace_nowrap()
                                                    .text_size(px(9.5))
                                                    .text_color(rgb(theme::SUCCESS))
                                                    .child(format!("; \"{}\"", short(&value, 48))),
                                            )
                                        }),
                                ),
                        )
                        .child(
                            div()
                                .w(px(220.0))
                                .flex_shrink_0()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_color(rgb(if note.is_empty() {
                                    theme::MUTED
                                } else {
                                    theme::SUCCESS
                                }))
                                .child(note),
                        );
                    if !selected {
                        line = line.cursor_pointer();
                    }
                    out.push(line.on_click(move |_, window, cx| {
                        if let Some(panel) = weak_entity.upgrade() {
                            panel.update(cx, |panel, cx| panel.select_row(ix, window, cx));
                        }
                    }));
                }
                out
            })
            .track_scroll(&self.scroll)
            .size_full()
            .into_any_element()
        };

        v_flex()
            .size_full()
            .bg(rgb(theme::PANEL_BG))
            .text_color(rgb(theme::TEXT))
            .overflow_hidden()
            .child(
                v_flex()
                    .flex_shrink_0()
                    .gap_1p5()
                    .px_3()
                    .py_2()
                    .border_b_1()
                    .border_color(rgb(theme::BORDER))
                    .bg(rgb(theme::BAR_BG))
                    .when_some(density_strip, |el, strip| el.child(strip))
                    .when_some(truncation_banner, |el, banner| el.child(banner))
                    .child(editor)
                    .child(refs_row)
                    .child(
                        h_flex()
                            .w_full()
                            .gap_3()
                            .items_center()
                            .justify_between()
                            .child(status)
                            .child(legend),
                    ),
            )
            .child(
                div()
                    .relative()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_hidden()
                    .child(body)
                    .child(
                        Scrollbar::vertical(&self.scroll)
                            .id("disasm-scrollbar")
                            .mode(ScrollbarMode::Always)
                            .viewport_from_layout(),
                    ),
            )
            .into_any_element()
    }
}
