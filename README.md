# Binox

A fast, memory-mapped hex viewer/editor with a dockable panel layout, built in
Rust with [GPUI Kit](https://crates.io/crates/gpui-kit) `1.0.0`.

Binox is designed to open very large files without reading them into memory.
The original file is memory-mapped read-only and edits live in a small piece
overlay on top, so both memory use and startup time stay proportional to what
you actually view or change, not to file size.

## Features

- **Lazy storage for enormous files** — `mmap` base + piece table overlay.
  Random access is `O(log pieces)`; memory is proportional to edited bytes.
  A 16 GiB file opens instantly and a byte can be changed at offset 12 GiB
  without copying the file.
- **Hex + ASCII editing** — selectable 8 / 16 / 32 bytes-per-row layouts
  (grouped 4 / 8 / 8) from the top bar, with an offset gutter, vertical
  scrollbar, and ASCII column. Type hex digits (high nibble then low nibble)
  in the HEX column, or printable ASCII in the ASCII column. Click cells,
  Shift+click / Shift+arrows to select, and use `Insert` to add a `0x00` byte.
  Typing into an empty file appends the first byte.
- **Undo / redo** with inverse edit records (no snapshots) and content-state
  IDs so undoing back to the saved state correctly clears the dirty flag.
- **Atomic streaming save** — pieces are streamed to a temporary file in the
  destination directory, flushed, synced, and renamed into place. The original
  mmap stays valid, and the destination is never left half-written.
- **Workspaces** — the left sidebar lists one workspace per open file (name,
  path, dirty dot, pop-out state). Selecting a workspace shows only its
  document and its views; other workspaces stay alive in the background.
  **Pop** moves a workspace into its own top-level window and **Dock** brings
  it back; closing a dirty workspace asks before discarding changes.
- **Multiple views per workspace** — a workspace owns one shared document and
  can show several hex views and several disassembly views at the same time
  (connected to the same undoable buffer), plus Strings, Byte Map and Entropy
  tabs. Use **New Hex View** / **New Disassembly View** in the **File** menu
  to add more.
- **Dockable panels** powered by GPUI Kit's dock system
  - **Workspaces** (left sidebar) — replace the old Files panel; each entry
    has Pop/Dock and Close controls.
  - **Tools** (bottom) — Go to offset (decimal or `0x` hex, `va:`/`rva:`/`file:`
    or symbol), find next pattern, insert `0x00`, delete byte, undo, redo, save.
  - **Data at cursor** (bottom, closable) — decoded integers/floats at the
    active hex view's cursor with little/big-endian toggle. It is a regular
    dock tab, not a fixed footer inside the hex view; close it or reopen it
    from **File → Data at Cursor Panel**.
  - **Navigator** (optional right dock) — Functions, Symbols and Imports for
    the workspace's document, opened on demand from **File → Navigator Panel**,
    the top-bar **Navigator** button or `Ctrl+B`; click a row to jump the
    workspace to that address. No navigator is created until requested.
  - **Code Search** (bottom, on demand) — instruction/value search over
    decoded executable sections: immediates (`imm 0x1234 [width=32]`),
    instruction sequences (`seq mov eax, 1 | add eax, 2 | ret`, `*` wildcard),
    register reads/writes (`reg rax write`, `reads:rbx writes:rcx` filters) and
    branch/call targets (`target 0x401000 call`). Query syntax matches console
    `isearch`; decoding runs off the UI thread and clicking a result focuses
    disassembly at that instruction. Open it from **File → Code Search Panel**
    or the top-bar **Search** button.
  - **Dependencies** (bottom, on demand) — register def-use navigation for
    the selected instruction: reaching definitions (backward), reached uses
    (forward) and overwritten definitions, with branch-merge markers and an
    optional register filter (`eax`/`rax`, `w0`/`x0`, etc. resolve to the same
    family). Clicking a row jumps disassembly to that instruction; related
    rows are highlighted in the listing, with overwritten definitions in a
    distinct colour. Open it from **File → Register Dependencies Panel** or
    the top-bar **Deps** button.
  - **Structures** (bottom, on demand) — user-defined declarative structures
    parsed at a chosen base offset. Fields show offset, size, type, value and
    resolved references; clicking a field selects/highlights its byte range in
    the hex view, and reference fields jump to their resolved target. Open it
    from **File → Structures Panel**, the top-bar **Structs** button, or console
    `struct` commands. Definitions are stored in the document's
    `<file>.binox.json` sidecar.
- **Search** — hex pattern input such as `DE AD BE EF`, `deadbeef`, or
  `0xDEADBEEF`; searches forward from the cursor/selection and wraps once.
- **Virtualized rendering** — only visible rows are built per frame; mouse
  wheel and the vertical scrollbar are clamped to the document.
- **Native file browsing and drag/drop** — the **Open** button and `Ctrl+O`
  invoke the platform file picker (XDG desktop portal on Linux). Files
  dropped from the desktop onto the window open as new tabs (or switch to
  their existing tab); dropped folders are skipped.
- **Disassembly views** — click **Disasm** (or press `Ctrl+D`) to open a
  center-dock disassembly view for the active workspace; use **New
  Disassembly View** in the **File** menu for an independent second view.
  ELF32/64, PE32/PE32+, Mach-O (32/64, thin/FAT), DEX/Android APK, WASM, CLR
  and JVM class metadata are parsed (random-access reads for ELF/PE, so huge files are not
  loaded); executable sections are listed first. ELF program headers supply
  fallback executable `PT_LOAD` segments for stripped or sectionless binaries,
  skipping the ELF header so headers are never decoded as code, and map their
  file offsets to virtual addresses. Mach-O universal binaries expose a
  **File → Mach-O Slice** menu (and console `slice [list|<index>]`) that lists
  every architecture slice, switches entry point/symbols/sections to the
  selected slice, switches compatible disassembly views to its architecture,
  and keeps section offsets relative to the original universal file. Pick a section and an
  architecture (`x86-16/32/64`, `ARM`, `Thumb`, `ARM64`, `RV32`, `RV64`, `CLR`,
  `JVM`, `DEX`, `WASM`) to decode it through the common `inst-model` instruction
  layer (`inst-decoders`, x86 in Intel syntax). ARM/Thumb renderer aliases are
  configurable: by default stack operations show as `push`/`pop`; switch
  **Disassembly → ARM push/pop aliases** off (or use `--arm-stm` / console
  `syntax arm stm`) to show the original `stmfd sp!`/`ldmfd sp!` forms. Branch targets inside the
  region get automatic `loc_<ADDR>` labels; select a row to attach a
  persistent label, usage note and/or free-form tags, stored beside the
  original file as `<file>.binox.json` and re-loaded next time. Operands that
  reference a scanned string show its value inline beside the instruction.
  Non-executable sections can be shown with **All N sections**; plain files
  fall back to a `(raw file)` section. The listing has a vertical scrollbar.
  The **Disassembly → Interpretations** menu retains competing decodes of the
  same byte range (for example ARM and Thumb, or different entry points):
  add the current selection as an interpretation, switch architecture/entry,
  add another, then cycle between them. Instructions that overlap another
  interpretation are marked `⇄`; each interpretation keeps its own instruction
  boundaries and CFG and none overwrite the others.
- **ARM/Thumb execution-state tracking** — the common model records ARM/Thumb
  execution state, Thumb IT-block condition/mask state and `BX`/`BLX`
  interworking transitions on every instruction. Discovery seeds state from
  ELF `$a`/`$t` mapping symbols, follows `BLX` immediate switches and known
  register-indirect `BX`/`BLX` targets (bit 0 selects Thumb), decodes targets
  in the resulting state, and never mixes states when simulating backwards.
  CFG blocks split at state/IT boundaries and edges carry their target state;
  the console `disasm` JSON reports `execution_state` and `it_state` per
  instruction.
- **Analysis regression fixtures** — `crates/analysis/tests/fixtures` stores
  small per-architecture byte fixtures (including malformed truncations) and
  expected snapshots of instructions, targets, CFGs, functions and constants.
  `cargo test --workspace` runs them without UI code; set
  `BINOX_BLESS_FIXTURES=1` when intentionally updating snapshots.
- **CFG graph and architecture-independent analysis** — `inst-analysis`
  derives function boundaries, CFG blocks/edges, call graphs, xrefs, stack
  depth, pointer/memory facts, categories, constant values, density heatmaps
  and recursive-descent discovery from common-model facts only. Function provenance records the
  strongest origin (symbol, import, DWARF, entry point, call target, user
  boundary or heuristic) plus confidence and every competing candidate origin.
  Relative branch targets resolve through one canonical `Target::resolve` /
  `Instruction::resolved_target` path. The CFG graph opens in its own tab
  beside the assembly listing, laying out function-level basic blocks as
  cards linked by branch/fallthrough edges, with callers, depth and collapse
  controls in the Disassembly menu. Branch and call snippets name their target
  block (`block #N`) or function (`fn name`), and hovering a block highlights
  the incoming edges that lead to it.
- **Symbols, DWARF and PDBs** — symbol tables, imports, DWARF `.debug_*`/
  Mach-O `__DWARF`, portable PDB data (including sibling `.pdb` files) and
  Go `pclntab` data (including the stripped-binary `.gopclntab` or embedded
  table) enrich function names and source file:line mappings; demangling
  covers Itanium C++, MSVC and Rust names. The optional Navigator lists
  Functions/Symbols/Imports; source lines and clickable branch/call targets
  navigate within the workspace.
- **Strings explorer** — scan the active document for printable ASCII,
  UTF-8, UTF-16LE, and UTF-16BE runs (minimum length is configurable). A
  virtualized table lists file offset, encoding, byte length, semantic tags,
  and value. Tags identify URLs, file paths, GUIDs, IPv4/IPv6 addresses, and
  date/time strings. Filter by any of those fields or by decimal/hex offset,
  click a row for details, jump to the bytes in the hex view, add/remove user
  tags (saved in the file sidecar at the string's file offset), and inspect
  likely pointer references to the string (32/64-bit little- and big-endian
  values) with one-click jumps. **Find in disassembly** decodes executable
  sections and lists instructions whose operands reference the selected
  string; clicking a code reference opens/focuses the disassembly tab at that
  instruction. The string table has a vertical scrollbar.
- **2D byte map** — render the document as a heatmap image with four modes:
  byte value → brightness, high-nibble colour / low-nibble intensity, bit
  density, and a heuristic region map (code, data, strings, unknown). The
  image is generated without loading the whole file (first 8 MiB, downsampled
  to at most 512×512 pixels) and sits in a scrollable view.
- **Entropy visualisation** — entropy is a separate tab (not a byte-map mode)
  using the same renderer with selectable window sizes from 16 to 1024 bytes,
  a live mean/min/max bits-per-byte readout and a scrollable image.
- **Top bar** — path field and Open dialog button, **File** and
  **Disassembly** application menus, New / Save / Save As / Close buttons,
  layout selector (`8` / `16` / `32`), **Disasm**, **Strings**, **Map**,
  **Entropy**, **Navigator**, and active document name. The File menu holds
  workspace/document commands plus New Hex View, New Disassembly View,
  Strings, Byte Map, Entropy, Navigator Panel, Data at Cursor Panel and
  pop-out/dock commands; the Disassembly menu holds the section list,
  architecture selector, ARM push/pop alias switch, Listing / CFG Graph tab
  switch, analysis overlays and graph options. The layout applies to all hex
  views in the workspace.
- **Status bar** — Navigator and bottom-dock toggles, status messages,
  cursor offset, file length, saved/unsaved state, cursor VA/RVA/section,
  undo depth, overlay size and piece count. Decoded data at the cursor lives
  in the dockable Data at cursor panel instead.

## Build and run

Requires Rust ≥ 1.100 (developed with 1.100.1) and the GPUI Linux system
dependencies (Vulkan/EGL, Wayland or X11, xkbcommon, fontconfig).

```sh
cd ~/src/binox
cargo run --release
cargo run --release -- /path/to/file.bin
cargo run --release -- --disasm /path/to/program   # open with a disassembly tab
cargo run --release -- --strings /path/to/file.bin # open the Strings explorer
cargo run --release -- --map /path/to/file.bin     # open the 2D byte map
cargo run --release -- --entropy /path/to/file.bin # open the entropy view
cargo run --release -- --console                   # text-mode REPL
```

On a headless shell set the display environment first, e.g.:

```sh
WAYLAND_DISPLAY=wayland-1 XDG_RUNTIME_DIR=/run/user/1000 cargo run --release
# or
DISPLAY=:0 cargo run --release
```

## Keybindings

### Global

| Keys | Action |
| --- | --- |
| `Ctrl+N` | New untitled document |
| `Ctrl+O` | Open the native file picker |
| `Ctrl+S` | Save active document (untitled: saves to the path bar path) |
| `Ctrl+Shift+S` | Save As to the path bar path |
| `Ctrl+W` | Close the active view tab, or close the workspace (asks before discarding unsaved changes) |
| `Ctrl+D` | Open (or focus) a disassembly view for the active workspace |
| `Ctrl+Z` / `Ctrl+Shift+Z` / `Ctrl+Y` | Undo / redo / redo |
| `Ctrl+Tab` / `Ctrl+Shift+Tab` | Next / previous workspace |
| `Ctrl+B` | Toggle the optional Navigator panel |
| `Ctrl+J` | Toggle the bottom dock (Tools / Data at cursor) |

### Hex editor (when the hex view has focus)

| Keys | Action |
| --- | --- |
| Arrows | Move cursor one byte / one row |
| `Home` / `End` | Start / end of row |
| `Ctrl+Home` / `Ctrl+End` | Start / end of file |
| `Ctrl+Left` / `Ctrl+Right` | Jump ±256 bytes |
| `PageUp` / `PageDown` | Move one screen |
| `Shift` + movement / `Shift+click` | Extend selection |
| `Tab` | Switch between HEX and ASCII typing columns |
| `0-9 A-F` (HEX) | Edit high nibble, then low nibble; advances after the second digit |
| Printable keys (ASCII) | Overwrite byte with that ASCII code; advances |
| `Insert` | Insert a `0x00` byte at the cursor |
| `Delete` | Delete the byte at the cursor |
| `Backspace` | Cancels a pending high nibble, otherwise moves left |
| `Escape` | Clear selection and pending nibble |
| Mouse wheel | Scroll rows |
| Scrollbar drag / track click / `PgUp` / `PgDn` | Scroll the hex view |

Typing into an empty file appends the first byte at offset 0. Otherwise bytes
are overwritten in place; use `Insert` (or **Insert 0x00** in the Tools panel)
to insert a new byte at the cursor.

## Usage notes

- **Opening a file**: click **Open** or press `Ctrl+O` to use the native file
  picker, drop files from a file manager onto the window, or type an absolute
  path, a `~/` path, a path relative to the working directory, or a quoted
  path containing spaces into the top path field and press `Enter`. Each file
  opens in its own workspace; an already-open path activates its existing
  workspace instead. Files can also be passed on the command line.
- **Workspaces and pop-out windows**: the left **WORKSPACES** sidebar lists
  every open document. Click a row to show it in the main window; use **Pop**
  to move it into a separate top-level window with its own dock layout
  intact, and **Dock** (or closing the window) to bring it back. Only the
  selected non-popped workspace is rendered in the main content area.
- **Document overview**: each hex view shows a narrow 2D bitmap outline of
  the whole file between the byte grid and the scrollbar, with the visible
  row range highlighted. Click or drag anywhere on it to scrub the viewport and
  cursor to that part of the file.
- **Multiple views**: **File → New Hex View** adds another hex view sharing
  the workspace's document (each view has its own cursor/selection);
  **File → New Disassembly View** adds a second disassembly listing tab.
  **Disassembly → CFG Graph** opens the graph in its own tab next to the
  listing (clicking a graph block jumps back to the listing at that block).
  Edits in any hex view update the shared undoable buffer and every panel.
- **Optional panels**: **Navigator** opens the Functions/Symbols/Imports
  panel in the right dock on demand (button, menu or `Ctrl+B`). **Data at
  cursor** lives in the bottom dock as a closable panel; if closed, reopen it
  with **File → Data at Cursor Panel**. Both can be dragged/docked like other
  dock panels.
- **Changing layout**: click `8`, `16`, or `32` in the **LAYOUT** group on the
  top bar. Row scroll position is preserved by byte offset and the toolbar
  highlights the active layout.
- **Saving an untitled document**: enter a destination path in the top path
  field and press `Ctrl+S` (or click **Save** / **Save As**).
- **Unsaved changes**: the workspace row and tab title show a dirty indicator,
  the toolbar button reads `Save*`, and closing a dirty workspace opens a
  confirmation dialog.
- **Find hex**: enter hex bytes in the Tools panel and press `Enter`; matches
  wrap around the file. The matched bytes are selected and the cursor moves to
  the start of the match.
- **Go to offset**: accepts decimal (`4096`) or hex (`0x1000`), underscores
  ignored.
- **Disassembly**: the **Disasm** button or `Ctrl+D` opens a view for the
  active workspace's document. The compact header keeps only the annotation editor,
  references list, status line and legend; its options live in the top bar's
  **Disassembly** menu instead of always-visible header rows. From that menu
  choose the section (code sections plus non-code sections), the architecture
  (with each ISA's SIMD extension list), Listing or CFG Graph tabs, **ARM
  push/pop aliases** (off shows `stmfd sp!`/`ldmfd sp!` instead of
  `push`/`pop`; 16-bit Thumb push/pop remain as-is), analysis overlays
  (categories, stack depth, functions, source, density), and graph options
  (depth, include callers, collapse all listings), or **Reload sections**. The CFG graph tab shows branch targets as block or function
  names; hover a block to highlight its incoming edges and click it to jump to
  the listing. Click any instruction row to select it; the **ANNOTATE** inputs
  then edit that address's label, note and comma-separated tags. **Apply**
  saves the sidecar and re-renders the listing so every branch targeting the
  address shows the label, both at the location (label column) and at each
  referencing instruction (`→ label`). Empty label/note fields clear those
  entries; an empty tags field clears the tags. Instructions whose operands
  reference a scanned string show it inline as `; "value"`. **Hex tab**
  returns to the source tab. Each row shows address (with `◀n` when `n`
  instructions reference it), label, raw bytes, mnemonic + operands, and
  note.
- **References**: selecting an instruction highlights its branch target and
  any instructions that branch to the selected address in a separate colour
  (see the legend under the annotate row). The **REFERENCES TO …** row lists
  the incoming branches in the current section — click one to jump to it.
  **Find all sections** decodes the other executable sections and adds
  cross-section references (section + address) that also jump on click.
- **Strings explorer**: open with the **Strings** toolbar button or
  `--strings`. Set **MIN LEN** (1–256) and press **Scan** or `Enter`; the
  scan is chunked, so large files are not loaded whole. **FILTER** matches
  the value, encoding, tags, or offset (decimal, hex, or `0x` hex). Click a
  row to show its full details and any pointer-sized values that look like a
  reference to its file offset or section virtual address; **Jump to
  location** selects the string's bytes in the hex tab, and each reference
  button selects the candidate pointer's bytes. The selected string also
  shows its semantic and user tags, a tag input (**Add tag**, comma separated,
  also `Enter`) with removable user-tag chips, and **Find in disassembly**
  code references. **Reload** rescans after edits. UTF-16 detection is heuristic: aligned runs are preferred, and
  ASCII/UTF-16 boundary overlaps are trimmed, but byte-order-ambiguous runs
  can still be labelled either LE or BE.
- **Byte map**: open with **Map** or `--map`; choose Value, Nibbles, Bit
  density or Regions in the header (entropy has its own tab). **Regions** uses
  ELF/PE executable-section ranges plus printable-run heuristics, so it is a
  guide rather than a parser-verified classification. The map covers the
  first 8 MiB of the document, downsampled to at most 512×512 pixels (the
  status line reports dimensions, bytes per pixel, and coverage). Use
  **Reload** after editing.
- **Entropy view**: open with **Entropy** or `--entropy`; select a window
  size from 16 to 1024 bytes. The status line reports the map dimensions,
  bytes per pixel, coverage, and mean/min/max Shannon entropy in bits/byte.
  Like the byte map it covers the first 8 MiB and can be reloaded.

## Architecture

```
src/
  main.rs        — window bootstrap, CLI arguments (`--console`, `--disasm`,
                   `--strings`, `--map`, `--entropy`), module wiring
  workspace.rs   — root `Binox`: workspace sidebar, pop-out top-level windows,
                   global actions/keybindings, open/save/close routing
  workspace_view.rs — per-workspace `Workspace` entity: top bar and app menus,
                   its own DockArea/DockSkin, views, optional panels, status
  document.rs    — shared `Document` (buffer, path/name, parsed BinaryInfo,
                   content generation, address-space conversion and shared
                   selection state) owned by one workspace and observed by all
                   its views
  selection.rs   — unified location/selection value model: explicit address
                   spaces, ranges, multiple highlights and panel source ids
  interpretations.rs — competing decode interpretations over one byte range,
                   each with its own architecture, entry point, instructions
                   and derived CFG
  app_model.rs   — `AppModel`: workspace entries/metadata, active workspace,
                   active panel slots, status, recents, selected disasm arch
  buffer.rs      — DocumentBuffer: mmap + piece table + undo/redo + save + find
  buffer/pieces.rs — PieceTable, EditKind, UndoEntry (storage model)
  file_panel.rs  — FilePanel: virtualized hex/ASCII grid, keyboard handling,
                   cursor/selection/nibble state; implements the dock Panel
  disasm_panel.rs — DisasmPanel center view: section/arch state, string index
                   for inline operand references, listing rebuild
  disasm_panel/actions.rs — row selection, annotation apply, cross-section
                   scan and cross-reference jump actions
  disasm_panel/editor.rs — annotation inputs (label/note/tags) and references
                   row rendering
  disasm_panel/render.rs — compact header, virtualized instruction listing
                   and selection/reference highlighting
  disasm_panel/graph.rs — separate-tab function-level CFG/call graph backed by
                   `inst_analysis::CallGraph`, layered layout, block cards,
                   target labels on branch snippets and hover edge highlighting
  xrefs.rs       — StringIndex (offset ↔ virtual-address lookup, operand
                   resolution) and executable-section code-reference scan
  strings.rs     — string scanner (ASCII/UTF-8/UTF-16LE/BE), hit model and
                   pointer-reference finder; no GPUI imports
  strings/classify.rs — URL/path/GUID/IP/timestamp heuristics
  strings_panel.rs — StringsPanel center tab: scan/filter state, row
                   selection and pointer-reference actions
  strings_panel/actions.rs — tag editing/persistence and code-reference scan
  strings_panel/details.rs — selected-string details, user tags and code-ref
                   buttons
  strings_panel/render.rs — header controls and virtualized string table
  heatmap.rs     — pure heatmap model: modes, grid layout, downsampling,
                   entropy statistics; no GPUI imports
  heatmap/color.rs — Shannon entropy, colour ramps, nibble palette and
                   per-byte region classification
  map_panel.rs   — MapPanel center tab for Byte Map / Entropy views: mode
                   and window state, document reads and image creation
  map_panel/render.rs — controls, legends, status and the scrollable image
  panels.rs      — shared panel helpers and dock panel plumbing
  panels/symbols_panel.rs — optional Navigator (Functions/Imports/Symbols)
  panels/tools_panel.rs — Tools panel (goto, find, edit, save actions)
  panels/cursor_data_panel.rs — closable Data at cursor decode table panel
  binary/        — compatibility facade re-exporting `binary-core` and
                   `binary-formats`
  annotations.rs — label/note/tag store keyed by Location (virtual address or
                   file offset); loads/saves the `<file>.binox.json`
                   sidecar atomically
  decode.rs      — data-format decode table (integers + floats) shared by UI/CLI
  discover.rs    — recursive-descent function discovery adapter with
                   per-root provenance and user-defined function seeds
  source_map.rs  — source file/line lookup shared by DWARF and PDB views
  disasm/        — application dispatch over `inst-decoders` and listing
                   builder (`listing.rs`); architectures in `x86.rs`,
                   `arm.rs`, `arm64.rs`, `riscv.rs`, `clr.rs`, `jvm.rs`,
                   `dex.rs`, `wasm.rs` (+ SIMD extension metadata)
  console.rs     — text-mode REPL (`--console`) over the same model
  util.rs        — size/offset formatting, path resolution, pattern parsing
  theme.rs       — fixed dark palette for the hex grid and chrome
crates/
  inst-model/    — common `Instruction`/`Operand`/`Address` model
  decoders/      — `inst-decoders`: x86, ARM/Thumb, AArch64, RISC-V, CLR,
                   JVM, DEX/Dalvik and WASM decoders mapped into `inst-model`
  analysis/      — `inst-analysis`: effects, stack, CFG, references, dataflow,
                   call graph, classification, constants, compare, discovery
  binary-core/   — shared container/section/symbol/import model, demangling and
                   bounds-checked scalar readers
  binary-formats/ — ELF, PE, Mach-O, DEX, APK, WASM, CLR, JVM, DWARF,
                   portable PDB and Go pclntab parsers behind a random-access reader
                   (`parse_file`); symbols/imports and address-space helpers
                   (`BinaryInfo::describe_address*`)
```

Model and view are separate: `buffer.rs`/`buffer/pieces.rs`, `document.rs`,
`app_model.rs`, `decode.rs`, `binary/`, `annotations.rs`, and `disasm/` hold
state, parsing and decoding with no GPUI imports, so the GPUI workspace/panels
and the console REPL drive the same code. Analyses consume only common-model
facts and never architecture-specific mnemonics.

### Storage design (`buffer.rs`)

`DocumentBuffer` keeps:

- `Option<Arc<Mmap>>` — read-only map of the original file (zero-length files
  map nothing).
- A `PieceTable` — ordered `Piece::Source { start, len }` (ranges of the mmap)
  and `Piece::Owned(Vec<u8>)` (edited/inserted bytes). Adjacent compatible
  pieces coalesce, so typing a long run of bytes stores one owned piece, not
  one per byte. A cached `starts: Vec<u64>` enables `O(log pieces)` lookup via
  binary search.
- Undo/redo stacks of inverse edit records (`Overwrite`, `Insert`, `Delete`),
  each carrying before/after content-state IDs. Each new edit bumps a
  monotonic state counter; undo/redo restore the recorded state so undoing
  back to the saved state makes the buffer clean again.
- `save()` writes each piece through a `BufWriter` to a sibling temp file,
  `sync_all`s it, preserves the target file's permissions, and renames it over
  the destination. Because the source file is never modified in place, the
  original mmap remains valid after saving.
- `find()` scans in 64 KiB windows with overlap so patterns spanning chunk
  boundaries are found with bounded memory.

Saving a document backed by an mmap re-writes the whole logical file (streamed
piece by piece); the original source pieces still come from the original mmap,
so the overlay does not accumulate across saves.

### UI design

Each workspace is an `Entity<Workspace>` that owns one shared `Entity<Document>`
and its own GPUI Kit `DockSkin`/`DockArea` (with a unique dock id). The main
window root (`Binox`) renders the workspace sidebar and only the active
non-popped `Workspace`; popping a workspace opens its existing entity in a
separate top-level window via `gpui_kit::open_window`, and docking back closes
that window without rebuilding the dock layout or dropping views. The workspace
sidebar lists every workspace's name, path, dirty state and popped state, with
click-to-activate, Pop/Dock and Close controls.

A workspace's dock starts with a center `FilePanel` and a collapsible bottom
dock holding `ToolsPanel` and the closable `CursorDataPanel`. The Navigator
(`SymbolsPanel`) is created lazily and added to the right dock the first time
it is requested; `Data at cursor` can be closed and reopened from the File
menu. All dock panels expose the standard close/move/drag behaviour; editing
actions dispatch to the workspace's shared `Document`. Multiple hex views and
multiple disassembly views coexist in the center dock and all observe the same
document, while per-view state (cursor, selection, chosen section, layout)
stays local.

Every edit advances the document's content generation (undo restores the
earlier state id), so metadata is re-parsed and disassembly/string panels
refresh only when content changed. Selection changes bump a separate revision
and publish explicit address-space locations/ranges through the shared
`Document`; hex, disassembly and strings views both highlight and navigate
cross-view selections.

`AppModel` is a shared `Entity` owned by `Binox`. Each `Document` mirrors its
metadata (name, path, dirty, length, owned bytes) into `AppModel` through the
owning workspace, and each panel records which panel id is active for its
slot; panels refresh by observing `Document`/`AppModel`. The workspace sidebar
observes `AppModel` and stays in sync.

Only visible hex rows are rendered. `HexLayout` defines 8, 16, and 32
bytes-per-row geometry (offset width, hex/ASCII cell widths, grouping gaps,
and font size); a `HexScrollHandle` adapts pixel offsets from the GPUI
`Scrollbar` to row indices. An `on_prepaint` hook records the view height to
compute the number of visible rows and triggers one follow-up frame when it
changes. Mouse-wheel deltas are converted to row steps and clamped to the
document.

## Console mode

`binox --console` runs a text-mode interface over the same model (no GUI):

```
binox> open /path/to/file.bin
binox> info
binox> inspect 0 16
binox> hex 0 32
binox> disasm x86-64 0 16
binox> analyze arm64
binox> discover arm64
binox> quit
```

Commands include `open`, `inspect`, `hex`, `disasm <arch> [offset] [count]`,
`analyze <arch>`, `discover <arch>`, `function <address>|clear <address>`,
`isearch [arch] <imm|seq|reg|target ...>`,
`deps [arch] <address> [register]`, `compare <other-file>`,
`struct add <file.json>|list|show <name> [base]|remove <name>|clear`,
`info`, `symbols [filter]`,
`imports [filter]`, `dwarf`, `pdb`, `addr`, `rebase <base>|reset`,
`search text|utf16|utf16le|utf16be|hex|imm|refs ...`,
`patch <offset> <hex>`, `nop <arch> <offset> [len]`, `save [path]`,
`find`, `syntax [arm aliases|stm]`, `json [on|off]` and `help`.
`--script <file>` and `--exec "<cmd>; ..."` run commands without a prompt;
`--arm-stm` starts with ARM `stmfd`/`ldmfd` syntax instead of `push`/`pop`;
`--json` (global or per-command) emits compact
NDJSON objects, and failures are reported as
`{"command":...,"ok":false,"error":...}`. Architecture names include
`x86-16`, `x86-32`, `x86-64`, `arm`, `thumb`, `arm64`, `rv32`, `rv64`,
`clr`, `jvm` and `wasm`.

### Instruction and value search

`isearch [arch] <query>` (and the **Code Search** panel) searches decoded
instructions across executable sections (or the whole raw file). Common query
forms:

- `imm <value> [width=<bits>]` — immediate operand match (`0x`, `0b` or decimal;
  negative values allowed).
- `seq <insn> | <insn> | ...` — consecutive instruction sequence; each entry is
  a mnemonic or normalized `mnemonic operands` text, `*` matches any
  instruction. Literal numbers are compared canonically so hex/`h` suffixes and
  decimal spellings are equivalent.
- `reg <register> [read|write|readwrite]` — register-effects match; partial
  register aliases (e.g. `eax`/`rax`, `w0`/`x0`) resolve to the same register
  family.
- `target <address> [any|call|branch]` — direct branch/call target match.
- Append `reads:<reg[,reg]>` and/or `writes:<reg[,reg]>` to filter any pattern
  by register accesses.

`--json` returns an NDJSON report with `arch`, `query`, `count`, `truncated`,
`instructions_scanned`, `sections_scanned`, `errors`, and `results` entries
containing `section`, `section_offset`, `address`, `size`, `text` and
`detail`. Search is bounded (8 MiB per section, 200,000 instructions and 512
results by default); the panel decodes in the background and discards stale
results when the document or architecture changes.

### Binary comparison

`compare <other-file>` (alias `diff`) compares the current document with
another file. `inst-analysis::diff` reports changed byte ranges as `insert`,
`delete` or `replace` hunks after trimming equal prefixes/suffixes and running
a bounded Myers search (large differing middles fall back to a single
replacement hunk). `src/compare.rs` adds matching sections by name, status
(`identical`/`modified`/`added`/`removed`) and offset translation between both
sides. `--json` reports `identical`, both file sizes, summary counts, changed
ranges with both offsets/lengths, and per-section statuses/changes.

The bottom-dock **Binary Compare** panel (File menu / top-bar **Compare**) uses
the same model. Enter a path and click Compare; click an offset in either the
first or second column to reveal that range in the document's hex view. The
second side is opened as its own workspace if it is not already open, keeping
corresponding locations navigable. Sequence-level semantic comparison over
common-model instruction facts remains available in
`inst-analysis::compare::compare_sequences`.

### Memory and pointer analysis

Decoders attest architecture-independent `DataOperation` facts (move, address
formation, arithmetic, bitwise, shift) on each `inst-model` instruction.
`inst-analysis::memory` runs a CFG-aware pointer pass over those facts to track
register pointer values, resolve stack-frame slots and global/static addresses,
record pointer arithmetic (including scaled base+index formation), and group
repeated base-relative accesses into probable structure field layouts. Every
pointer, arithmetic and memory-reference result is labelled `proven`,
`heuristic` or `unresolved`, so computed PC-relative/stack facts stay distinct
from raw-immediate guesses. Results are included in `ProgramSummary` and in
console `analyze` text/JSON output under `memory` (`references`, `pointers`,
`arithmetic`, `structures`).

### Persistent analysis projects

User annotations live in a sidecar next to the binary (`<file>.binox.json`),
independent of the binary bytes. The sidecar stores labels, notes, tags,
user-defined function boundaries, declarative structures and alternative
decode interpretations (architecture, execution state, entry address, byte
range and syntax options). Each save records a SHA-256 fingerprint and size of
the binary; when the project is reopened the fingerprint is verified and the
saved interpretations are re-decoded from the verified bytes.

If the underlying binary has changed, loading reports a **mismatch** with both
fingerprints and withholds the stale annotations instead of applying old
addresses to different bytes. Legacy sidecars created before fingerprints
still load but are marked **legacy/unverified**. The console `project` command
prints the sidecar status, fingerprint and stored item counts; `open` also
reports the project state, and the disassembly, strings and structures panels
surface mismatch warnings in their status areas.

### Dynamic execution traces

Execution traces are imported as versioned JSON: optional `modules`
(`name`, runtime `base`, optional `size`), `instructions` entries with
`address` or `module`+`offset` and optional `count`, and `blocks` entries with
`start`/`end` or module-relative `start_offset`/`end_offset` plus optional
`count`. Numeric values accept JSON integers or decimal/`0x` strings.
`src/trace.rs` maps runtime addresses to binary section/file offsets (including
relocated PE/ELF module bases), and `inst-analysis::trace` overlays explicit
instruction and basic-block counts on CFGs. Block counts propagate to
instructions, and unmatched or clamped events are reported as incomplete
rather than failing the import.

Console: `trace import <trace.json>`, `trace show`, `trace clear`. After
import, `disasm` rows include execution counts (`--json` adds
`execution_count`/`executed`), and `analyze` adds per-block counts plus a
`trace` coverage summary. In the GUI, use **Disassembly → Import execution
trace…**; listing rows show execution counts and executed/unexecuted shading,
and CFG blocks/functions show counts and distinct executed/unexecuted colors.
Opening another file or clearing the trace removes the overlay.

### Register dependency navigation

`deps [arch] <address> [register]` (and the **Register Dependencies** panel)
exposes CFG-aware reaching-definition analysis over decoded common-model
instructions. For the selected instruction it reports the definitions reaching
each register read (backward), the uses reached by each register write
(forward), and the previous definitions overwritten by the write. Definitions
and uses are keyed by canonical register family, so partial-register aliases
(`eax`/`rax`/`ax`/`al`/`ah`, AArch64 `w0`/`x0`, and similar) share a dependency
chain while the original register spelling is preserved at each site. Uses with
multiple reaching definitions from branch paths carry a `branch_merge` flag.
`--json` emits the selected instruction's `address`, `index`, `size`, `text`,
`reads`, `writes`, `filter`, `filter_matched`, plus `backward`, `forward` and
`overwritten` arrays of `{register, address, size, text, branch_merge}` links.
The panel follows the active disassembly selection, lets you enter an optional
register filter, and navigates to a linked instruction on click.

### User-defined structures

Structure definitions are plain JSON: a named object with optional `endian`
(`little`/`big`), a `fields` array and optional nested `structs` keyed by type
name. Field types are `u8`/`u16`/`u32`/`u64`, `i8`..`i64`, `f32`/`f64`,
`pointer` (with `width` 1/2/4/8) or a nested structure name. Fields support
explicit `offset` (number or `0x` string), per-field `endian`, arrays via
`"array": N` / `"count": N` or a `type[N]` suffix, and `space`
(`file`/`va`/`rva`) to treat integer/pointer values as document references
resolved through the parsed binary metadata. Example:

```json
{
  "name": "Header",
  "endian": "little",
  "fields": [
    {"name": "magic", "type": "u32"},
    {"name": "version", "type": "u16"},
    {"name": "flags", "type": "u8[4]"},
    {"name": "next", "type": "pointer", "width": 8, "space": "va", "offset": 16}
  ]
}
```

Load with `struct add header.json`, then inspect with `struct show Header
0x100` or select it in the **Structures** panel. Reads past EOF are reported
as truncated fields instead of failing, and arrays/nesting are capped to keep
malformed definitions safe.

## Disassembly

`src/disasm/` is the application-facing dispatch and formatting layer over the
standalone `inst-decoders` crate. It covers `x86` (x86-16/32/64, Intel syntax;
MMX/SSE/AVX/AVX-512/FMA), `arm` (ARM + Thumb, NEON/VFP), `arm64` (AArch64,
NEON/SVE), `riscv` (RV32/RV64), `clr` (CIL bytecode), `jvm` (class-file
bytecode), `dex` (Android Dalvik bytecode) and `wasm` (core + 0xFC
misc/bulk-memory, 0xFD SIMD, 0xFE atomics, 0xFB GC families). Each architecture lists the SIMD/vector instruction sets it
decodes (`Arch::simd_extensions`), and scalar plus SIMD encodings are
unit-tested.

`crates/binary-formats/` parses ELF32/ELF64, PE32/PE32+, Mach-O 32/64 (thin and FAT),
DEX files and Android APK archives (stored or DEFLATE-compressed
`classes*.dex` members), WASM modules, CLR metadata and JVM class files,
attaching DWARF or portable PDB debug info and symbols/imports where present. Section tables are read through a
random-access callback so large files need not be loaded; executable sections
are offered first and each section is decoded linearly, capped at 8 MiB /
50,000 instructions per listing. The Disassembly menu selects the architecture
and section; address resolution goes through `BinaryInfo::describe_address*`,
so VA/RVA/file-offset mappings and image-base overrides are consistent across
the status bar, goto bar, disassembly header and console.

`src/disasm/listing.rs` builds the annotated view: in-range direct branch
targets get automatic `loc_<ADDR>` labels, and user labels override them and
are displayed at both the target and the referencing instruction. Labels,
notes and tags live in `Annotations` (`src/annotations.rs`) keyed by
`Location` — virtual addresses for disassembly, file offsets for strings —
and are persisted atomically to `<file>.binox.json` beside the source file,
so every reference to an annotated location shares it and annotations survive
restarts. `src/xrefs.rs` builds a `StringIndex` that maps scanned strings to
both their file offset and (when inside a mapped section) virtual address,
resolves each instruction's operand references against it for inline display,
and provides an explicit executable-section scan for Strings → Disassembly
cross-references.

`inst-analysis` derives CFGs, functions, call graphs, xrefs, stack depth,
pointers/memory references, categories, constants and recursive-descent
discovery from `inst-model` facts only. The disassembly view also builds a reverse index from branch target to
the rows that reference it: that index drives `◀n` incoming-reference counts,
selection highlighting, and the REFERENCES list. **Find all sections** decodes
the other executable sections to collect cross-section references.

`binox --disasm <file>` opens the GUI with a disassembly view already created
for the file (add `--arm-stm` to start with `stmfd`/`ldmfd`); the regular GUI
uses the **Disasm** toolbar button or `Ctrl+D`.
Other timer/startup tabs (`--strings`, `--map`, `--entropy`) work the same way.

## Limitations / not yet included

- **No layout persistence** — the dock arrangement and selected hex row
  layout reset to the default on launch (the dock area is initialized with a
  fresh layout each run).
- **Native dialog on Linux** — the Open picker relies on the XDG desktop
  portal being available; without it an error is shown in the status bar and
  the path bar / drag-and-drop remain usable.
- **No insert-mode nibble UI** beyond `Insert 0x00` / `Delete` and typing at
  EOF; bytes are overwritten in place, not shifted while typing.
- **No mouse drag selection** — use Shift+arrows or Shift+click.
- **Plain `on_key_down` hex editor** — global `Ctrl+Z` bindings may shadow
  undo inside the path/input fields.
- **No file watching** — external changes to an open file are not detected.
- **No encryption/compression or disk-backed undo** — undo records live in
  memory (proportional to edited bytes).
- **Disassembly is section-linear at the top level** — the listing decodes a
  chosen section linearly (recursive-descent discovery, symbols, CFG and call
  graph refine function boundaries, but linear decoding still includes data
  embedded in code). Only ELF, PE, Mach-O, DEX/APK, WASM, CLR and JVM
  containers have structured parsers; other files decode as a single raw section, and a
  listing is a snapshot until **Reload** is pressed. **Find all sections** is
  synchronous and decodes each executable section once, so it can take a
  moment on large binaries. String↔code cross-references resolve operand
  targets from model data; inline referenced strings scan the first 32 MiB of
  the document, and **Find in disassembly** caps each executable section at
  8 MiB / 50,000 instructions.
- **No automatic architecture detection** — opening an ARM/AArch64/RISC-V/WASM
  binary defaults to the last selected disassembly architecture (`x86-64` on
  first launch); choose the architecture in the **Disassembly** menu or pass
  it explicitly to console commands (`disasm arm64`, `analyze riscv64`, ...).
  The cross-architecture samples under `samples/arch/` document the mapping.
- **Annotations are sidecar-only** — labels, notes and tags are keyed by
  generalised locations in `<file>.binox.json` (`va:0x...` virtual
  addresses for disassembly, `off:0x...` file offsets for strings; legacy
  bare-number keys still load as virtual addresses). Untitled documents
  cannot persist them, and the sidecar is not written into the binary itself.
- **Strings and maps are snapshots** — the Strings explorer and both map tabs
  read the document when opened or reloaded; edits made in the hex tab are
  not reflected until **Reload** is pressed. Pointer-reference search scans
  at most the first 32 MiB, and 4/8-byte integer matches are heuristic (a
  coincidental constant can match). UTF-16 endianness is ambiguous when a
  string is preceded by a zero byte; aligned runs are preferred.
- **Map coverage** — Byte Map and Entropy tabs read the first 8 MiB of the
  document and downsample to at most 512×512 pixels. The Regions mode is a
  heuristic based on executable section ranges and printable runs, not a
  full data/code analysis. The 2D grid width may be narrower than 512 columns
  for short inputs so the image stays legible.
- **Tests**: `buffer.rs`, `decode.rs`, `binary/`, `annotations.rs`,
  `disasm/` (including listings), `strings.rs` (+ `strings/tests.rs`),
  `heatmap.rs` (+ `heatmap/tests.rs`), `xrefs.rs`, `util.rs`,
  `file_panel.rs`, `panels/`, `disasm_panel.rs`, `strings_panel.rs`, and
  `map_panel.rs` have unit tests
  (`cargo test`); the full UI still has no automated tests.
