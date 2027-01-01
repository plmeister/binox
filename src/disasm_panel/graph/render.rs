use super::*;

fn edge_color(kind: EdgeKind) -> u32 {
    match kind {
        EdgeKind::Branch => theme::DIRTY,
        EdgeKind::Fallthrough => theme::MUTED,
    }
}

fn stroke_polyline(
    window: &mut Window,
    origin: Point<Pixels>,
    points: &[(f32, f32)],
    color: u32,
    dashed: bool,
    width: f32,
) {
    if points.len() < 2 {
        return;
    }
    let at = |x: f32, y: f32| point(origin.x + px(x), origin.y + px(y));
    let mut builder = PathBuilder::stroke(px(width));
    if dashed {
        builder = builder.dash_array(&[px(5.0), px(3.0)]);
    }
    builder.move_to(at(points[0].0, points[0].1));
    for &(x, y) in &points[1..] {
        builder.line_to(at(x, y));
    }
    if let Ok(path) = builder.build() {
        window.paint_path(path, rgb(color));
    }
}

fn arrow_head(points: &[(f32, f32)]) -> Option<[(f32, f32); 3]> {
    let (end, prev) = (points.last()?, points.get(points.len().checked_sub(2)?)?);
    let dx = end.0 - prev.0;
    let dy = end.1 - prev.1;
    let length = (dx * dx + dy * dy).sqrt();
    if length < 0.01 {
        return None;
    }
    let ux = dx / length;
    let uy = dy / length;
    let size = 7.0;
    let base = (end.0 - ux * size, end.1 - uy * size);
    let left = (base.0 - uy * size * 0.55, base.1 + ux * size * 0.55);
    let right = (base.0 + uy * size * 0.55, base.1 - ux * size * 0.55);
    Some([*end, left, right])
}

fn paint_arrow(window: &mut Window, origin: Point<Pixels>, points: &[(f32, f32)], color: u32) {
    let Some(triangle) = arrow_head(points) else {
        return;
    };
    let mut builder = PathBuilder::fill();
    builder.add_polygon(
        &triangle.map(|(x, y)| point(origin.x + px(x), origin.y + px(y))),
        true,
    );
    if let Ok(path) = builder.build() {
        window.paint_path(path, rgb(color));
    }
}

impl DisasmPanel {
    pub(in crate::disasm_panel) fn rebuild_graph(&mut self) {
        self.hovered_block = None;
        let view = match self.graph_model.as_ref().as_ref() {
            Some(model) => build_view(
                model,
                &self.rows,
                self.graph_focus,
                self.graph_depth,
                &self.graph_expanded,
                self.graph_include_callers,
                self.trace_coverage.as_ref().as_ref(),
            ),
            None => None,
        };
        self.graph = Rc::new(view);
    }

    pub(in crate::disasm_panel) fn set_graph_depth(
        &mut self,
        depth: usize,
        cx: &mut Context<Self>,
    ) {
        if self.graph_depth == depth {
            return;
        }
        self.graph_depth = depth;
        self.rebuild_graph();
        cx.notify();
    }

    pub(in crate::disasm_panel) fn toggle_graph_callers(&mut self, cx: &mut Context<Self>) {
        self.graph_include_callers = !self.graph_include_callers;
        self.rebuild_graph();
        cx.notify();
    }

    pub(in crate::disasm_panel) fn toggle_graph_function(
        &mut self,
        function_id: u64,
        cx: &mut Context<Self>,
    ) {
        if !self.graph_expanded.remove(&function_id) {
            self.graph_expanded.insert(function_id);
        }
        self.rebuild_graph();
        cx.notify();
    }

    pub(in crate::disasm_panel) fn focus_graph_function(
        &mut self,
        function_id: u64,
        cx: &mut Context<Self>,
    ) {
        if self.graph_focus != Some(function_id) {
            self.graph_focus = Some(function_id);
            self.graph_expanded.clear();
            self.graph_expanded.insert(function_id);
        }
        self.rebuild_graph();
        cx.notify();
    }

    #[allow(dead_code)]
    pub(in crate::disasm_panel) fn focus_graph_address(
        &mut self,
        address: u64,
        cx: &mut Context<Self>,
    ) -> bool {
        let Some(function_id) = self
            .graph_model
            .as_ref()
            .as_ref()
            .and_then(|model| model.function_at(address))
        else {
            return false;
        };
        self.focus_graph_function(function_id, cx);
        true
    }

    #[allow(dead_code)]
    pub(in crate::disasm_panel) fn enter_graph(&mut self, cx: &mut Context<Self>) {
        self.show_graph = true;
        if self.graph_focus.is_none() {
            if let Some(function_id) = self.rows.get(self.selected_row).and_then(|row| {
                self.graph_model
                    .as_ref()
                    .as_ref()
                    .and_then(|model| model.function_at(row.instruction.address_u64()))
            }) {
                self.graph_focus = Some(function_id);
                self.graph_expanded.clear();
                self.graph_expanded.insert(function_id);
            }
        }
        self.rebuild_graph();
        cx.notify();
    }

    /// Render the focused function/call graph view.
    pub(in crate::disasm_panel) fn render_graph(&self, cx: &mut Context<Self>) -> AnyElement {
        let Some(graph) = (*self.graph).clone() else {
            return div()
                .p_3()
                .text_size(px(11.0))
                .text_color(rgb(theme::MUTED))
                .child("No functions decoded to build a graph.")
                .into_any_element();
        };
        let mono = cx.theme().mono_font_family.clone();
        let graph_width = graph.width.max(1.0);
        let graph_height = graph.height.max(1.0);
        let edges = graph.edges.clone();
        let call_edges = graph.call_edges.clone();
        let selected_row = self.selected_row;
        let hovered_block = self.hovered_block;
        let doc_id = self.doc_id;
        let section_action = self
            .sections
            .get(self.selected_section)
            .map(|section| (section.offset, section.name.clone()));
        let reveal_root = self.root.clone();

        let focus_label = graph
            .focus
            .and_then(|id| graph.function(id))
            .map(|function| {
                format!(
                    "{} [{} {}%]",
                    function.name,
                    function.origin.as_str(),
                    function.confidence
                )
            })
            .unwrap_or_else(|| "(no function)".into());

        let info = h_flex()
            .flex_wrap()
            .gap_2()
            .items_center()
            .px_2()
            .py_1()
            .border_b_1()
            .border_color(rgb(theme::BORDER))
            .text_size(px(9.0))
            .text_color(rgb(theme::MUTED))
            .child(
                div()
                    .font_semibold()
                    .text_color(rgb(theme::FAINT))
                    .child("FOCUS"),
            )
            .child(
                div()
                    .font_family(mono.clone())
                    .text_color(rgb(theme::ACCENT))
                    .child(focus_label.clone()),
            )
            .child(format!("· {} function(s)", graph.functions.len()))
            .child(format!("· depth {}", self.graph_depth))
            .when(self.graph_include_callers, |el| el.child("· callers"))
            .when(graph.truncated, |el| {
                el.child(
                    div()
                        .text_color(rgb(theme::DIRTY))
                        .child("· truncated to first 96 functions"),
                )
            })
            .when(self.bytes_truncated || self.instructions_truncated, |el| {
                el.child(
                    div()
                        .text_color(rgb(theme::DIRTY))
                        .child("· listing truncated"),
                )
            })
            .when(self.trace.is_some(), |el| {
                el.child(
                    div()
                        .text_color(rgb(theme::SUCCESS))
                        .child("· trace overlay active"),
                )
            });

        // Call edges sit behind function cards so they only show in the gaps
        // and around the outside of the layout.
        let call_canvas = canvas(
            move |_, _, _| {},
            move |bounds, _, window, _cx| {
                let origin = bounds.origin;
                for edge in &call_edges {
                    stroke_polyline(window, origin, &edge.points, theme::ACCENT, false, 1.5);
                    paint_arrow(window, origin, &edge.points, theme::ACCENT);
                }
            },
        )
        .w(px(graph_width))
        .h(px(graph_height));
        let call_canvas_layer = div()
            .absolute()
            .left_0()
            .top_0()
            .w(px(graph_width))
            .h(px(graph_height))
            .child(call_canvas);

        let block_canvas = canvas(
            move |_, _, _| {},
            move |bounds, _, window, _cx| {
                let origin = bounds.origin;
                for edge in &edges {
                    if hovered_block == Some(edge.to) {
                        continue;
                    }
                    let color = edge_color(edge.kind);
                    let dashed = edge.kind == EdgeKind::Fallthrough;
                    stroke_polyline(window, origin, &edge.points, color, dashed, 1.5);
                    paint_arrow(window, origin, &edge.points, color);
                }
                // Draw the hovered block's incoming edges last so they stay
                // on top of every other edge.
                for edge in &edges {
                    if hovered_block != Some(edge.to) {
                        continue;
                    }
                    stroke_polyline(
                        window,
                        origin,
                        &edge.points,
                        theme::ACCENT,
                        edge.kind == EdgeKind::Fallthrough,
                        2.75,
                    );
                    paint_arrow(window, origin, &edge.points, theme::ACCENT);
                }
            },
        )
        .w(px(graph_width))
        .h(px(graph_height));
        let block_canvas_layer = div()
            .absolute()
            .left_0()
            .top_0()
            .w(px(graph_width))
            .h(px(graph_height))
            .child(block_canvas);

        let mut backgrounds: Vec<AnyElement> = Vec::new();
        let mut overlays: Vec<AnyElement> = Vec::new();
        for function in &graph.functions {
            let border = if function.is_focus {
                theme::ACCENT
            } else {
                match function.trace_execution_count {
                    Some(0) => theme::FAINT,
                    Some(_) => theme::SUCCESS,
                    None => theme::BORDER,
                }
            };
            backgrounds.push(
                div()
                    .absolute()
                    .left(px(function.x))
                    .top(px(function.y))
                    .w(px(function.width))
                    .h(px(function.height))
                    .rounded_sm()
                    .border_1()
                    .border_color(rgb(border))
                    .bg(rgb(theme::CARD_BG))
                    .into_any_element(),
            );

            let weak = cx.entity().downgrade();
            let focus_weak = cx.entity().downgrade();
            let function_id = function.id;
            let expanded = function.expanded;
            let is_focus = function.is_focus;
            let header = h_flex()
                .id(("cfg-fn-header", function.id))
                .absolute()
                .left(px(function.x))
                .top(px(function.y))
                .w(px(function.width))
                .h(px(FUNCTION_HEADER_HEIGHT))
                .px_1p5()
                .gap_1p5()
                .items_center()
                .rounded_t_sm()
                .bg(rgb(theme::BAR_BG))
                .border_b_1()
                .border_color(rgb(theme::BORDER))
                .font_family(mono.clone())
                .text_size(px(9.0))
                .cursor_pointer()
                .child(div().text_color(rgb(theme::MUTED)).child(if expanded {
                    "▾"
                } else {
                    "▸"
                }))
                .child(
                    div()
                        .text_color(rgb(if is_focus {
                            theme::ACCENT
                        } else {
                            theme::SUCCESS
                        }))
                        .font_semibold()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .child(function.name.clone()),
                )
                .when(is_focus, |el| {
                    el.child(
                        div()
                            .px(px(4.0))
                            .rounded_sm()
                            .bg(rgb(theme::ACCENT_SOFT))
                            .text_color(rgb(theme::ACCENT))
                            .text_size(px(8.0))
                            .child("FOCUS"),
                    )
                })
                .when(!is_focus, |el| {
                    el.child(
                        div()
                            .id(("cfg-fn-focus", function.id))
                            .px(px(4.0))
                            .rounded_sm()
                            .border_1()
                            .border_color(rgb(theme::BORDER))
                            .text_color(rgb(theme::MUTED))
                            .text_size(px(8.0))
                            .cursor_pointer()
                            .child("focus")
                            .on_click(move |_, _, cx| {
                                cx.stop_propagation();
                                if let Some(panel) = focus_weak.upgrade() {
                                    panel.update(cx, |panel, cx| {
                                        panel.focus_graph_function(function_id, cx);
                                    });
                                }
                            }),
                    )
                })
                .child(
                    div()
                        .text_size(px(8.5))
                        .text_color(rgb(theme::FAINT))
                        .child(format!("{:#X}..{:#X}", function.start, function.end)),
                )
                .when(
                    function.origin != inst_analysis::FunctionOrigin::Symbol,
                    |el| {
                        el.child(
                            div()
                                .text_size(px(8.0))
                                .text_color(rgb(
                                    if function.origin == inst_analysis::FunctionOrigin::Heuristic {
                                        theme::DIRTY
                                    } else {
                                        theme::MUTED
                                    },
                                ))
                                .child(format!(
                                    "{} {}%",
                                    function.origin.as_str(),
                                    function.confidence
                                )),
                        )
                    },
                )
                .when_some(
                    function
                        .trace_executed_blocks
                        .zip(function.trace_total_blocks),
                    |el, (executed, total)| {
                        let hits = function.trace_execution_count.unwrap_or(0);
                        el.child(
                            div()
                                .text_size(px(8.5))
                                .text_color(rgb(if hits > 0 {
                                    theme::SUCCESS
                                } else {
                                    theme::MUTED
                                }))
                                .child(format!(
                                    "{} {executed}/{total} blocks · {hits} hits",
                                    if hits > 0 { "trace" } else { "not executed" }
                                )),
                        )
                    },
                )
                .child(div().flex_1())
                .child(
                    div()
                        .text_size(px(8.5))
                        .text_color(rgb(theme::MUTED))
                        .child(if expanded {
                            "Hide listing"
                        } else {
                            "Show listing"
                        }),
                )
                .on_click(move |_, _, cx| {
                    if let Some(panel) = weak.upgrade() {
                        panel.update(cx, |panel, cx| {
                            panel.toggle_graph_function(function_id, cx);
                        });
                    }
                });
            overlays.push(header.into_any_element());

            if expanded {
                for block in &function.blocks {
                    let hover_weak = cx.entity().downgrade();
                    let block_id = block.id;
                    let highlighted = block.rows.contains(&selected_row);
                    let target_address = block.start_address;
                    let reveal_root = reveal_root.clone();
                    let section_action = section_action.clone();
                    let trace_count = block.execution_count;
                    let executed = trace_count.map(|count| count > 0);
                    let block_border = if highlighted {
                        theme::ACCENT
                    } else {
                        match executed {
                            Some(true) => theme::SUCCESS,
                            Some(false) => theme::FAINT,
                            None => theme::BORDER,
                        }
                    };
                    let block_bg = match executed {
                        Some(true) => theme::TRACE_EXECUTED_BG,
                        Some(false) => theme::TRACE_UNEXECUTED_BG,
                        None => theme::CARD_BG,
                    };
                    let line_color = if executed == Some(false) {
                        theme::MUTED
                    } else {
                        theme::HEX_TEXT
                    };
                    let body = block.lines.iter().map(|line| {
                        div()
                            .h(px(LINE_HEIGHT))
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_size(px(9.0))
                            .text_color(rgb(line_color))
                            .child(line.clone())
                    });
                    let block_element = v_flex()
                        .id(("cfg-block", block.id))
                        .absolute()
                        .left(px(block.x))
                        .top(px(block.y))
                        .w(px(block.width))
                        .h(px(block.height))
                        .rounded_sm()
                        .border_1()
                        .border_color(rgb(block_border))
                        .bg(rgb(block_bg))
                        .overflow_hidden()
                        .cursor_pointer()
                        .child(
                            h_flex()
                                .h(px(BLOCK_HEADER_HEIGHT))
                                .px_1p5()
                                .gap_2()
                                .items_center()
                                .bg(rgb(theme::BAR_BG))
                                .border_b_1()
                                .border_color(rgb(theme::BORDER))
                                .text_size(px(8.5))
                                .font_family(mono.clone())
                                .child(div().text_color(rgb(theme::ACCENT)).child(format!(
                                    "block #{} · {:#X}..{:#X}",
                                    block.block, block.start_address, block.end_address
                                )))
                                .when_some(trace_count, |el, count| {
                                    el.child(
                                        div()
                                            .flex_1()
                                            .text_color(rgb(if count > 0 {
                                                theme::SUCCESS
                                            } else {
                                                theme::MUTED
                                            }))
                                            .child(if count > 0 {
                                                format!("executed {count}x")
                                            } else {
                                                "not executed".to_string()
                                            }),
                                    )
                                }),
                        )
                        .child(
                            v_flex()
                                .px(px(BLOCK_PAD))
                                .py(px(BLOCK_PAD))
                                .font_family(mono.clone())
                                .children(body),
                        )
                        .on_hover(move |hovered, _window, cx| {
                            if let Some(panel) = hover_weak.upgrade() {
                                panel.update(cx, |panel, cx| {
                                    let changed = if *hovered {
                                        panel.hovered_block != Some(block_id)
                                    } else {
                                        panel.hovered_block == Some(block_id)
                                    };
                                    if changed {
                                        panel.hovered_block = hovered.then_some(block_id);
                                        cx.notify();
                                    }
                                });
                            }
                        })
                        .on_click(move |_, window, cx| {
                            let Some((section_offset, section_name)) = section_action.clone()
                            else {
                                return;
                            };
                            if let Some(root) = reveal_root.upgrade() {
                                root.update(cx, |root, cx| {
                                    root.reveal_disasm(
                                        doc_id,
                                        section_offset,
                                        section_name,
                                        target_address,
                                        window,
                                        cx,
                                    );
                                });
                            }
                        });
                    overlays.push(block_element.into_any_element());
                }
            } else {
                let detail = v_flex()
                    .absolute()
                    .left(px(function.x + 8.0))
                    .top(px(function.y + FUNCTION_HEADER_HEIGHT + 5.0))
                    .w(px(function.width - 16.0))
                    .gap_0p5()
                    .child(
                        div()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_size(px(9.5))
                            .text_color(rgb(theme::TEXT))
                            .child(format!(
                                "{} blocks · {} instructions",
                                function.block_count, function.instruction_count
                            )),
                    )
                    .child(
                        div()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_size(px(8.5))
                            .text_color(rgb(theme::MUTED))
                            .child(format!(
                                "depth {} · callers {} · callees {}",
                                function.depth, function.caller_count, function.callee_count
                            )),
                    )
                    .when_some(
                        function
                            .trace_executed_blocks
                            .zip(function.trace_total_blocks),
                        |el, (executed, total)| {
                            let hits = function.trace_execution_count.unwrap_or(0);
                            el.child(
                                div()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_size(px(8.5))
                                    .text_color(rgb(if hits > 0 {
                                        theme::SUCCESS
                                    } else {
                                        theme::MUTED
                                    }))
                                    .child(format!(
                                        "trace: {executed}/{total} blocks · {hits} hits"
                                    )),
                            )
                        },
                    );
                overlays.push(detail.into_any_element());
            }
        }

        let graph_canvas = div()
            .id("disasm-cfg-canvas")
            .relative()
            .w(px(graph_width))
            .h(px(graph_height))
            .child(call_canvas_layer)
            .children(backgrounds)
            .child(block_canvas_layer)
            .children(overlays);

        let legend = h_flex()
            .flex_wrap()
            .gap_3()
            .items_center()
            .px_2()
            .py_1()
            .text_size(px(9.0))
            .text_color(rgb(theme::MUTED))
            .child("Disassembly menu: graph depth, callers and listing collapse · click a header to show/hide its listing · click a block to jump to its listing · hover a block to highlight its incoming edges")
            .child(div().text_color(rgb(theme::DIRTY)).child("—— branch"))
            .child(div().text_color(rgb(theme::MUTED)).child("-- fallthrough"))
            .child(div().text_color(rgb(theme::ACCENT)).child("—— call"))
            .when(self.trace.is_some(), |el| {
                el.child(
                    div()
                        .text_color(rgb(theme::SUCCESS))
                        .child("green block = executed"),
                )
                .child(
                    div()
                        .text_color(rgb(theme::FAINT))
                        .child("dim block = unexecuted"),
                )
            });

        v_flex()
            .size_full()
            .child(info)
            .child(legend)
            .child(
                div()
                    .id("disasm-cfg-scroll")
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_scrollbar()
                    .child(graph_canvas),
            )
            .into_any_element()
    }
}
