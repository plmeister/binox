//! Binox — a lazy, dockable hex viewer/editor built on GPUI Kit.

extern crate gpui_kit as gpui;

mod annotations;
mod app_model;
mod binary;
mod buffer;
mod compare;
mod console;
mod dependencies;
mod decode;
mod discovery;
mod disasm_panel;
mod disasm;
mod document;
mod file_panel;
mod heatmap;
mod instruction_search;
mod map_panel;
mod panels;
mod patch;
mod project;
mod interpretations;
mod search;
mod selection;
mod source_map;
mod strings;
mod strings_panel;
mod structures;
mod theme;
mod trace;
mod util;
mod workspace;
mod workspace_types;
mod workspace_view;
mod xrefs;

use std::path::PathBuf;

use gpui_kit::assets::Assets;
use gpui_kit::*;

fn initial_path_from_args() -> Option<PathBuf> {
    let raw = std::env::args().skip(1).find(|arg| !arg.starts_with('-'))?;
    match util::resolve_path(&raw) {
        Ok(path) => Some(path),
        Err(_) => Some(PathBuf::from(raw)),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|arg| {
        matches!(
            arg.as_str(),
            "--console" | "--script" | "-f" | "--exec" | "-c"
        )
    }) {
        console::main();
        return;
    }

    let startup_tab = if args.iter().any(|arg| arg == "--disasm") {
        workspace::StartupTab::Disasm
    } else if args.iter().any(|arg| arg == "--strings") {
        workspace::StartupTab::Strings
    } else if args.iter().any(|arg| arg == "--map") {
        workspace::StartupTab::ByteMap
    } else if args.iter().any(|arg| arg == "--entropy") {
        workspace::StartupTab::Entropy
    } else {
        workspace::StartupTab::None
    };
    let initial_path = initial_path_from_args();
    let arm_push_pop_aliases = !args.iter().any(|arg| {
        matches!(arg.as_str(), "--arm-stm" | "--arm-no-aliases" | "--stm-ldm")
    });
    let disasm_options = disasm::DisasmOptions {
        arm_push_pop_aliases,
    };
    let app = gpui_kit::application().with_assets(Assets);

    app.run(move |cx| {
        gpui_kit::init(cx);
        workspace::init(cx);

        let bounds = Bounds::centered(None, size(px(1440.0), px(900.0)), cx);
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            window_min_size: Some(Size {
                width: px(760.0),
                height: px(520.0),
            }),
            ..Default::default()
        };

        let path = initial_path.clone();
        gpui_kit::open_window(options, cx, move |window, cx| {
            cx.new(|cx| {
                workspace::Binox::new(path.clone(), startup_tab, disasm_options, window, cx)
            })
        })
        .detach_and_log_err(cx);
    });
}
