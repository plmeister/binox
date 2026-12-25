//! Rendering for the disassembly tab: header controls, references list and
//! the virtualized instruction listing.

use super::*;
use super::editor;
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
        .child(
            div()
                .w(px(8.0))
                .h(px(8.0))
                .rounded_sm()
                .bg(rgb(color)),
        )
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
        let mono = cx.theme().mono_font_family.clone();
        let format_label = match (self.format, self.image_base) {
            (Some(format), base) if base != 0 => {
                format!("{} · base {base:#x}", format.label())
            }
            (Some(format), _) => format.label().to_string(),
            (None, _) => "raw bytes".to_string(),
        };
        let section_count = self.sections.len();

        // Section selector (executable sections first).
        let mut section_row = h_flex().gap_1().items_center().flex_wrap();
        section_row = section_row.child(
            div()
                .pr_1()
                .text_size(px(9.5))
                .font_semibold()
                .text_color(rgb(theme::FAINT))
                .child(format!("SECTIONS ({section_count})")),
        );
        let code_count = self
            .sections
            .iter()
            .filter(|section| section.executable)
            .count();
        let shown_sections = if self.show_all_sections {
            section_count
        } else {
            code_count.max(8).min(section_count)
        };
        for (ix, section) in self.sections.iter().take(shown_sections).enumerate() {
            let selected = ix == self.selected_section;
            let label = format!("{} · {}", section.name, human_size(section.size));
            let tooltip = if self.image_base != 0 {
                let rva = section.address;
                let va = self.image_base.saturating_add(rva);
                format!(
                    "{} @ file {:#X} .. {:#X}, RVA {rva:#X}, VA {va:#X}{}",
                    section.name,
                    section.offset,
                    section.offset.saturating_add(section.size),
                    if section.executable { " · code" } else { "" }
                )
            } else {
                format!(
                    "{} @ file {:#X} .. {:#X}, VA {:#X}{}",
                    section.name,
                    section.offset,
                    section.offset.saturating_add(section.size),
                    section.address,
                    if section.executable { " · code" } else { "" }
                )
            };
            section_row = section_row.child(
                Button::new(("disasm-section", ix))
                    .xsmall()
                    .ghost()
                    .label(label)
                    .selected(selected)
                    .tooltip(tooltip)
                    .on_click(cx.listener(move |this, _, _window, cx| this.set_section(ix, cx))),
            );
        }
        if section_count > code_count.max(8) || self.show_all_sections {
            section_row = section_row.child(
                Button::new("disasm-all-sections")
                    .xsmall()
                    .ghost()
                    .label(if self.show_all_sections {
                        format!("Code sections ({code_count})")
                    } else {
                        format!("All {section_count} sections")
                    })
                    .tooltip("Toggle between executable sections and every section")
                    .on_click(cx.listener(|this, _, _window, cx| {
                        this.show_all_sections = !this.show_all_sections;
                        cx.notify();
                    })),
            );
        }

        // Architecture selector + SIMD metadata.
        let arch = self.arch;
        let arch_row = h_flex()
            .gap_1()
            .items_center()
            .flex_wrap()
            .child(
                div()
                    .pr_1()
                    .text_size(px(9.5))
                    .font_semibold()
                    .text_color(rgb(theme::FAINT))
                    .child("ARCH"),
            )
            .children(Arch::ALL.into_iter().enumerate().map(|(ix, candidate)| {
                Button::new(("disasm-arch", ix))
                    .xsmall()
                    .ghost()
                    .label(candidate.label())
                    .tooltip(candidate.description())
                    .selected(candidate == arch)
                    .on_click(cx.listener(move |this, _, _window, cx| this.set_arch(candidate, cx)))
            }))
            .child(
                div()
                    .pl_2()
                    .text_size(px(9.5))
                    .text_color(rgb(theme::MUTED))
                    .child(format!("SIMD: {}", arch.simd_extensions().join(", "))),
            );

        let overlay_row = h_flex()
            .gap_1()
            .items_center()
            .flex_wrap()
            .child(
                div()
                    .pr_1()
                    .text_size(px(9.5))
                    .font_semibold()
                    .text_color(rgb(theme::FAINT))
                    .child("VIEW"),
            )
            .child(
                Button::new("view-listing")
                    .xsmall()
                    .ghost()
                    .label("Listing")
                    .selected(!self.show_graph)
                    .on_click(cx.listener(|this, _, _window, cx| {
                        this.show_graph = false;
                        cx.notify();
                    })),
            )
            .child(
                Button::new("view-graph")
                    .xsmall()
                    .ghost()
                    .label("CFG Graph")
                    .selected(self.show_graph)
                    .on_click(cx.listener(|this, _, _window, cx| {
                        this.show_graph = true;
                        cx.notify();
                    })),
            )
            .when(!self.show_graph, |el| el
            .child(
                div()
                    .pl_2()
                    .pr_1()
                    .text_size(px(9.5))
                    .font_semibold()
                    .text_color(rgb(theme::FAINT))
                    .child("OVERLAYS"),
            )
            .child(
                Button::new("overlay-categories")
                    .xsmall()
                    .ghost()
                    .label("Categories")
                    .selected(self.show_categories)
                    .on_click(cx.listener(|this, _, _window, cx| {
                        this.show_categories = !this.show_categories;
                        cx.notify();
                    })),
            )
            .child(
                Button::new("overlay-stack")
                    .xsmall()
                    .ghost()
                    .label("Stack depth")
                    .selected(self.show_stack_depth)
                    .on_click(cx.listener(|this, _, _window, cx| {
                        this.show_stack_depth = !this.show_stack_depth;
                        cx.notify();
                    })),
            )
            .child(
                Button::new("overlay-functions")
                    .xsmall()
                    .ghost()
                    .label("Functions")
                    .selected(self.show_functions)
                    .on_click(cx.listener(|this, _, _window, cx| {
                        this.show_functions = !this.show_functions;
                        cx.notify();
                    })),
            )
            .child(
                Button::new("overlay-source")
                    .xsmall()
                    .ghost()
                    .label("Source")
                    .selected(self.show_source)
                    .on_click(cx.listener(|this, _, _window, cx| {
                        this.show_source = !this.show_source;
                        cx.notify();
                    })),
            )
            .child(
                Button::new("overlay-density")
                    .xsmall()
                    .ghost()
                    .label("Density")
                    .selected(self.show_density)
                    .on_click(cx.listener(|this, _, _window, cx| {
                        this.show_density = !this.show_density;
                        cx.notify();
                    })),
            ));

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
        let legend = h_flex()
            .gap_2()
            .items_center()
            .child(swatch(theme::SELECTION_BG, "selected"))
            .child(swatch(theme::REFERENCE_BG, "related to selection"))
            .child(swatch(theme::DIRTY, "branch"))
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
                    let is_branch = row.is_branch;
                    // Rows tied to the selection: the address the selected
                    // instruction branches to, and rows that branch to the
                    // selected address.
                    let references_selection = selected_address
                        .is_some_and(|address| row.target == Some(address) && address != row.instruction.address_u64());
                    let referenced_by_selection =
                        selected_target.is_some_and(|target| target == address);
                    let is_reference = !selected && (references_selection || referenced_by_selection);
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
                        overlay
                            .stack_depth
                            .map(|depth| format!("sp{depth:+}"))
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
                            el.cursor_pointer()
                                .on_click(move |_, window, cx| {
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
                        .when(is_reference, |el| el.bg(rgb(theme::REFERENCE_BG)))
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
                                )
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
                                        .child(section_row)
                    .child(arch_row)
                    .child(overlay_row)
                    .when_some(density_strip, |el, strip| el.child(strip))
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
    }
}

