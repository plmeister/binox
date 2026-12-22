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
- **Multi-tab center workspace** powered by GPUI Kit's dock system. Tabs can be
  reordered/dragged, and the center group is never left empty.
- **Dockable panels**
  - **Files** (left) — open tabs with dirty dot, size, and path; click to switch.
  - **Tools** (bottom) — Go to offset (decimal or `0x` hex), find next hex
    pattern (wrapping search), insert `0x00`, delete byte, undo, redo, save.
- **Search** — hex pattern input such as `DE AD BE EF`, `deadbeef`, or
  `0xDEADBEEF`; searches forward from the cursor/selection and wraps once.
- **Virtualized rendering** — only visible rows are built per frame; mouse
  wheel and the vertical scrollbar are clamped to the document.
- **Native file browsing and drag/drop** — the **Open** button and `Ctrl+O`
  invoke the platform file picker (XDG desktop portal on Linux). Files
  dropped from the desktop onto the window open as new tabs (or switch to
  their existing tab); dropped folders are skipped.
- **Disassembly tab** — click **Disasm** (or press `Ctrl+D`) to open a
  center-dock disassembly tab for the active file. ELF32/64 and PE32/PE32+
  section tables are parsed (random-access reads, so huge files are not
  loaded); executable sections are listed first. Pick a section and an
  architecture (`x86-16/32/64`, `ARM`, `Thumb`, `ARM64`) to decode it in full
  (Capstone, x86 in Intel syntax). Branch targets inside the region get
  automatic `loc_<ADDR>` labels; select a row to attach a persistent label,
  usage note and/or free-form tags, stored beside the original file as
  `<file>.binox.json` and re-loaded next time. Operands that reference a
  scanned string show its value inline beside the instruction. Non-executable
  sections can be shown with **All N sections**; plain files fall back to a
  `(raw file)` section. The listing has a vertical scrollbar.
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
- **Top bar** — path field and Open dialog button, New / Save / Save As /
  Close buttons, layout selector (`8` / `16` / `32`), **Disasm**,
  **Strings**, **Map**, **Entropy**, and active document name. The layout
  applies to all open tabs and new tabs in the session.
- **Status bar** — dock toggles, status messages, cursor offset, file length,
  saved/unsaved state, undo depth, overlay size and piece count.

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
| `Ctrl+W` | Close active tab (asks before discarding unsaved changes) |
| `Ctrl+D` | Open (or focus) the disassembly tab for the active file |
| `Ctrl+Z` / `Ctrl+Shift+Z` / `Ctrl+Y` | Undo / redo / redo |
| `Ctrl+Tab` / `Ctrl+Shift+Tab` | Next / previous tab |
| `Ctrl+B` / `Ctrl+J` | Toggle Files / Tools panels |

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
  path containing spaces into the top path field and press `Enter`. Already-open
  paths switch to their existing tab. Files can also be passed on the command
  line.
- **Changing layout**: click `8`, `16`, or `32` in the **LAYOUT** group on the
  top bar. Row scroll position is preserved by byte offset and the toolbar
  highlights the active layout.
- **Saving an untitled document**: enter a destination path in the top path
  field and press `Ctrl+S` (or click **Save** / **Save As**).
- **Unsaved changes**: the tab title shows an amber dot, the toolbar button
  reads `Save*`, and closing a dirty tab opens a confirmation dialog.
- **Find hex**: enter hex bytes in the Tools panel and press `Enter`; matches
  wrap around the file. The matched bytes are selected and the cursor moves to
  the start of the match.
- **Go to offset**: accepts decimal (`4096`) or hex (`0x1000`), underscores
  ignored.
- **Disassembly**: the **Disasm** button or `Ctrl+D` opens a tab for the
  active document. The header shows the detected format, section buttons
  (click **All N sections** to reveal non-code sections too), and the
  architecture buttons with the SIMD extension list for the selected ISA.
  Click any instruction row to select it; the **ANNOTATE** inputs then edit
  that address's label, note and comma-separated tags. **Apply** saves the
  sidecar and re-renders the listing so every branch targeting the address
  shows the label, both at the location (label column) and at each
  referencing instruction (`→ label`). Empty label/note fields clear those
  entries; an empty tags field clears the tags. Instructions whose operands
  reference a scanned string show it inline as `; "value"`. **Reload** re-reads
  sections/bytes from the document, and **Hex tab** returns to the source
  tab. Each row shows address (with `◀n` when `n` instructions reference it),
  label, raw bytes, mnemonic + operands, and note.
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
  workspace.rs   — Binox root: top bar, dock area, status bar, actions,
                   document lifecycle, save/open/close flows, disassembly /
                   strings / map tabs
  buffer.rs      — DocumentBuffer: mmap + piece table + undo/redo + save + find
  buffer/pieces.rs — PieceTable, EditKind, UndoEntry (storage model)
  file_panel.rs  — FilePanel: virtualized hex/ASCII grid, keyboard handling,
                   cursor/selection/nibble state; implements the dock Panel
  disasm_panel.rs — DisasmPanel center tab: section/arch state, string index
                   for inline operand references, listing rebuild
  disasm_panel/actions.rs — row selection, annotation apply, cross-section
                   scan and cross-reference jump actions
  disasm_panel/editor.rs — annotation inputs (label/note/tags) and references
                   row rendering
  disasm_panel/render.rs — header controls, virtualized instruction listing
                   and selection/reference highlighting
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
  app_model.rs   — AppModel: Vec<DocEntry>, active doc, status, recents,
                   selected disasm arch / active disassembly, strings and map
                   tab ids
  panels.rs      — shared panel helpers
  panels/files_panel.rs    — FilesPanel (left dock)
  panels/tools_panel.rs    — ToolsPanel (bottom dock)
  binary/        — ELF (`elf.rs`) and PE (`pe.rs`) section-table parsers with
                   a random-access reader (`parse_file`), shared section model
                   and a raw-file pseudo-section fallback
  annotations.rs — label/note/tag store keyed by Location (virtual address or
                   file offset); loads/saves the `<file>.binox.json`
                   sidecar atomically
  decode.rs      — data-format decode table (integers + floats) shared by UI/CLI
  disasm/        — Capstone-backed disassembly model, one module per ISA:
                   x86.rs, arm.rs, arm64.rs (+ SIMD extension metadata)
  disasm/listing.rs — listing builder: auto branch-target labels + user labels
  console.rs     — text-mode REPL (`--console`) over the same model
  util.rs        — size/offset formatting, path resolution, pattern parsing
  theme.rs       — fixed dark palette for the hex grid and chrome
```

Model and view are separate: `buffer.rs`/`buffer/pieces.rs`, `app_model.rs`,
`decode.rs`, `binary/`, `annotations.rs`, and `disasm/` hold state, parsing
and decoding with no GPUI imports, so the GPUI workspace/panels and the
console REPL drive the same code.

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

The workspace uses GPUI Kit's `DockSkin`/`DockArea`. The center group holds one
`FilePanel` per open document; the left/bottom docks hold `FilesPanel` and
`ToolsPanel` (all non-closable and collapsible).

`AppModel` is a shared `Entity` owned by the root. Each `FilePanel` holds a
`WeakEntity<AppModel>` and publishes a `DocMeta` snapshot (name, path, dirty,
length, cursor, selection, owned bytes) after every change. The side panel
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
binox> inspect 0 16
binox> hex 0 32
binox> disasm x86-64 0 16
binox> quit
```

Commands: `open <path>`, `inspect [offset] [count]` (data-format table), `hex
[offset] [count]` (hex dump), `disasm <arch> [offset] [count]` (Capstone),
and `help`.

## Disassembly

The `src/disasm/` module wraps the Capstone engine and exposes one module per
architecture: `x86` (x86-16/32/64, Intel syntax; MMX/SSE/AVX/AVX-512/FMA),
`arm` (ARM + Thumb, NEON/VFP), and `arm64` (AArch64, NEON/SVE). Each
architecture lists the SIMD/vector instruction sets it decodes
(`Arch::simd_extensions`), and scalar plus SIMD encodings are unit-tested.

`src/binary/` parses ELF32/ELF64 (little-/big-endian) and PE32/PE32+ section
tables through random-access reads, so a disassembly tab can be opened on a
large file without loading it. Executable sections (ELF `SHF_EXECINSTR`, PE
`IMAGE_SCN_MEM_EXECUTE`/`CNT_CODE`) are offered first; each section is decoded
linearly from its virtual address, capped at 8 MiB / 50,000 instructions per
listing.

`src/disasm/listing.rs` builds the annotated view: in-range direct branch
targets get automatic `loc_<ADDR>` labels, and user labels override them and
are displayed at both the target and the referencing instruction. Labels,
notes and tags live in `Annotations` (`src/annotations.rs`) keyed by
`Location` — virtual addresses for disassembly, file offsets for strings —
and are persisted atomically to `<file>.binox.json` beside the source
file, so every reference to an annotated location shares it and annotations
survive restarts. `src/xrefs.rs` builds a `StringIndex` that maps scanned
strings to both their file offset and (when inside a mapped section) virtual
address, resolves each instruction's operand references against it for
inline display, and provides an explicit executable-section scan for
Strings → Disassembly cross-references.

The panel also builds a reverse index from branch target to the rows that
reference it. That index drives the `◀n` incoming-reference counts, the
selection highlighting (target row and referring rows in a distinct colour),
and the REFERENCES list, which can jump to any referring instruction. Because
the reverse index only covers the decoded section, **Find all sections**
explicitly decodes every other executable section and collects branches to
the selected address, so references across `.text`/`.plt`/etc. can be found
too.

`binox --disasm <file>` opens the GUI with a disassembly tab already
created for the file; the regular GUI uses the **Disasm** toolbar button or
`Ctrl+D`.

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
- **Disassembly is linear** — no symbol table, relocation, or data-vs-code
  analysis; branch targets are detected heuristically from operand text.
  Only ELF and PE containers are parsed (other files decode as a single raw
  section), and a listing is a snapshot until **Reload** is pressed.
  **Find all sections** is synchronous and decodes each executable section
  once, so it can take a moment on large binaries; indirect branches
  (`call rax`, jump tables) are not resolved and therefore not indexed.
  String↔code cross-references are heuristic: operand targets are parsed from
  rendered instruction text (absolute `0x...` immediates and x86 RIP-relative
  `[rip ± disp]` forms; decimal immediates and other base-register
  displacements are not resolved). Inline referenced strings scan the first
  32 MiB of the document; **Find in disassembly** caps each executable section
  at 8 MiB / 50,000 instructions.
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
