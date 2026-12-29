# Binox — QA Pass and Development Backlog

This document records a source-level QA review and the suggested follow-up
actions. It is a planning artifact, not a claim that every finding has been
reproduced.

> **QA caveat:** This backlog is based on a source-level review. The findings
> should be verified against the current working tree before being treated as
> confirmed defects; the review did not run the test suite or reproduce the
> reported behaviours.

The backlog is split into four milestones rather than a large collection of
unrelated feature tickets. The first milestone is deliberately about
correctness: there is little value in adding sophisticated analysis on top of
unreliable foundations.

## Suggested next actions

Don't turn all 18 items into immediate work. Start with these five, which
address the most important architectural risks and establish a foundation for
several of the more interesting features:

1. **BIN-002** — Analysis invalidation after edits.
2. **BIN-003** — Standardise relative branch target resolution.
3. **BIN-005** — Improve function discovery provenance.
4. **BIN-009** — Unified document location and selection model.
5. **BIN-014** — Multiple decode interpretations.

One further point: make the common instruction model the contract between all
of these systems. Avoid allowing individual UI panels to independently infer
control flow, resolve addresses or reconstruct instruction semantics. That
logic belongs in shared analysis code, with explicit confidence and provenance.

### Milestone 1 status (tracked on `feat/qa-foundation`)

- [x] **BIN-001** — The buffer records the backing file's path, identity
  (device/inode/ctime on Unix), length and modification time, and re-checks it
  on a workspace poll. In-place modification/truncation remaps safely and
  zero-fills any bytes beyond the new EOF (never touching invalid mapped
  pages); replacement/removal keep the original mapping readable. Stale state
  is shown in the status bar and metadata/panels refresh on content changes.
- [x] **BIN-004** — `DetectionStatus` distinguishes recognised containers from
  unsupported data and malformed binaries with the parser failure reason.
  ELF/PE/Mach-O/WASM/Java parsers report truncated headers and out-of-range
  tables as errors, Document preserves the reason while keeping raw bytes
  available, the status bar shows it persistently, and console `open`/`info`
  report the distinction. Tests cover malformed/unsupported inputs and
  truncated magic prefixes without panics.
- [x] **BIN-006** — ELF program headers are parsed and executable `PT_LOAD`
  segments provide synthetic sections when the section table is absent or has
  no executable sections. Segment file offsets map to virtual addresses,
  executable segments that begin at offset 0 skip the ELF/program headers so
  header bytes are never decoded as code, and section metadata is retained
  when available. Tests cover sectionless ELF64, header-starting segments,
  address mapping and section-table truncation.
- [x] **BIN-007** — Mach-O universal binaries enumerate architecture slices
  (`FatSlice` with CPU type, outer-file offset and size) and parse the selected
  slice while keeping section offsets in original container coordinates.
  Selection is exposed via the **File → Mach-O Slice** menu, the Document API
  (`select_macho_slice`), and console `slice [list|<index>]`; `info` reports
  slices and the selected one. Switching slices refreshes entry point,
  symbols, sections and dependent views, and updates compatible disassembly
  architectures. Tests cover x86-64/ARM64 slices, entry points, address-to-
  offset remapping and out-of-range selection.
- [x] **BIN-008** — `crates/analysis/tests/fixtures/analysis_cases.json` holds
  small hex fixtures for every supported architecture plus malformed/truncated
  inputs; `analysis_snapshots.json` records expected instructions, resolved
  targets, CFGs, function boundaries, constants, stack depth and categories.
  `crates/analysis/tests/regression.rs` decodes through `inst-decoders` and
  analyses purely through the public `inst-analysis` API (no UI code), checks
  determinism and coverage of all 11 architectures, and runs under
  `cargo test --workspace`. The RISC-V decoder now marks `jal ra` as a call
  rather than a branch, covered by the regression fixture.
- [x] **BIN-002** — `Document` owns a buffer-derived generation (undo restores
  earlier ids); metadata re-parses on edit, and disassembly/strings refresh on
  generation change while selection-only updates avoid byte-derived work.
  Tests cover header/code edits, metadata refresh, undo/redo and save/reopen.
- [x] **BIN-003** — `Target::Relative` resolves once from the end of the
  instruction via `Target::resolve`/`Instruction::resolved_target`; CFG,
  discovery, xrefs, constants and listings consume it. Tests cover forward and
  backward targets, variable instruction lengths and x86/ARM/Thumb/AArch64
  agreement across listing, CFG, xrefs and constants.
- [x] **BIN-005** — Functions report origin, confidence and all competing
  candidate origins (symbol/import/debug/entry/call-target/user/heuristic).
  Seed evidence is preserved, tail calls/shared code do not create spurious
  boundaries, and user-defined boundaries live in the sidecar (`function` console
  command) and seed discovery as `FunctionOrigin::UserDefined`.
- [x] **BIN-011** — CFG-aware reaching definitions now record overwritten
  definitions, and the dependency layer exposes backward definitions,
  forward uses and overwritten values for the selected instruction, with
  canonical register-family aliases and branch-merge markers. The bottom-dock
  **Register Dependencies** panel and console `deps` command share the same
  snapshot; the listing highlights related and overwritten rows and panel rows
  navigate to the instruction.
- [x] **BIN-009** — Shared selection model (`src/selection.rs`, `Document`)
  uses explicit address spaces (VA/RVA/file offset/method offset), primary
  locations, ranges and multiple highlights with conversion through existing
  binary address helpers. Hex, disassembly and strings views publish and
  observe document selections, highlight overlaps and navigate cross-view.
- [x] **BIN-014** — `InterpretationSet` retains multiple decodes (architecture,
  mode, entry point) of the same bytes; each has its own instructions and CFG,
  navigation cycles without overwriting, and the disassembly menu can add
  interpretations at the selected instruction and mark overlapping instructions.
- [x] **BIN-012** — `inst-analysis::diff` reports changed byte ranges as
  insert/delete/replace hunks using prefix/suffix trimming and a bounded Myers
  search; `src/compare.rs` matches sections by name, reports per-section
  changes and status, and translates offsets between both sides. The bottom-dock
  **Binary Compare** panel and console `compare <other-file>` expose the same
  result; clicking either offset in the panel reveals that side's range in its
  hex view (opening the other file when needed). Tests cover identical files,
  insertions/deletions, modified executable sections, offset translation with
  nonzero bases and substantially different file sizes.
- [x] **BIN-015** — Instructions/analysis locations carry ARM/Thumb
  `ExecutionState`, Thumb `ItState` (condition/mask with architectural
  advance) and `ExecutionStateTransition` (`SwitchTo`/`Interworking`/`Return`)
  derived from common-model facts. `BX`/`BLX` transitions drive mixed-mode
  discovery (including known register-indirect targets and ELF `$a`/`$t`
  mapping-symbol seeds), CFG blocks split on state/IT boundaries with
  `target_state` on edges, and `InterpretationSet::add_with_state` preserves
  competing ARM/Thumb views of the same bytes. Tests cover mixed ARM/Thumb
  discovery, interworking bit-0 target selection for immediate and copied
  registers, IT-block flow, CFG state splitting, alternative views and console
  JSON state output.
- [x] **BIN-016** — Decoders expose architecture-independent `DataOperation`
  facts (move, address formation, add/subtract/multiply, bitwise, shift) that
  `inst-analysis::memory` consumes without inspecting mnemonics. CFG-aware
  register tracking resolves stack-frame slots, global/static addresses,
  pointer arithmetic (including scaled/indexed formation) and repeated
  base-relative accesses grouped into probable structure field layouts. Every
  pointer, arithmetic and memory fact carries `proven`/`heuristic`/`unresolved`
  confidence, and `ProgramSummary` plus console `analyze` text/JSON expose the
  results. Tests cover synthetic and decoder-backed x86, AArch64, RISC-V, CLR,
  JVM and WASM operation facts, global/stack resolution, arithmetic, structure
  grouping, branch merges and provenance.
- [x] **BIN-017** — Versioned JSON trace format (`modules`, `instructions`,
  `blocks`) with runtime-to-file mapping through binary sections (including
  relocated PE/ELF module bases, raw files and PE preferred addresses).
  `inst-analysis::trace` overlays explicit instruction and block counts on
  common-model CFGs, propagates block counts to instructions, and reports
  unmatched/incomplete events without rejecting the trace. Console `trace
  import|show|clear` and `disasm`/`analyze` JSON/text expose execution counts;
  the Disassembly menu imports/clears traces and highlights executed and
  unexecuted listing rows and CFG blocks. Tests cover mapping relocated and
  incomplete traces plus CFG/block coverage.
- [x] **BIN-018** — The persistent project sidecar (`<file>.binox.json`)
  stores labels, notes, tags, user-defined function boundaries, structures and
  alternative decode interpretations (architecture, state, entry, range and
  options) independently of binary bytes. Each save records a streaming
  SHA-256 fingerprint of the binary; loading verifies it and withholds stale
  data with a clear mismatch warning instead of silently applying addresses to
  a changed file (legacy sidecars without a fingerprint load as unverified).
  Interpretations are re-decoded from verified bytes on reopen, and console
  `project` reports status/fingerprint/stored counts; opening a file surfaces
  the same project state. Tests cover reopen round-trips, fingerprint
  detection, stale-data withholding and legacy/invalid sidecars.

### Suggested implementation order

The items need not be implemented in numerical order. Some features depend on
others, and there are opportunities to combine work.

| Order | Issues | Rationale |
| --- | --- | --- |
| 1 | BIN-001, BIN-002, BIN-004 | Prevent crashes and stale results |
| 2 | BIN-003, BIN-006, BIN-007 | Correct address and format handling |
| 3 | BIN-005, BIN-008 | Trustworthy analysis |
| 4 | BIN-009 | Shared interaction foundation |
| 5 | BIN-010, BIN-013 | Immediate user-facing value |
| 6 | BIN-011 | Expose existing analytical capability |
| 7 | BIN-014, BIN-015 | Distinctive disassembly capability |
| 8 | BIN-012, BIN-016 | Broader analysis |
| 9 | BIN-018, BIN-017 | Persistence and runtime integration |

## Milestone 1: Correctness and reliability

**P0 — Do first.** These issues can result in incorrect analysis, crashes or
misleading output.

### BIN-001 — Protect against backing-file modification

- **Severity:** Critical
- **Estimated effort:** Medium

**Problem:** The memory-mapped source file can be modified or truncated
externally while open.

**Implementation:**

- Record original file identity, size and modification metadata.
- Detect changes before accessing mapped data where practical.
- Present a clear stale-document warning.
- Document the limitations of external modification.

**Acceptance tests:**

- Modify the source file externally while Binox is open.
- Truncate the source file.
- Replace the source file.
- Confirm Binox reports the change without silently presenting stale data as
  current.
- Verify no unsafe access to invalid mapped regions.

### BIN-002 — Analysis invalidation after edits

- **Severity:** Critical
- **Estimated effort:** Medium

**Problem:** Binary metadata and derived analysis can become stale when the
underlying document changes.

**Implementation:**

- Introduce a document generation/version counter.
- Associate derived analysis with the generation that produced it.
- Invalidate or refresh metadata after edits.
- Prevent stale results from being presented as current.
- Avoid unnecessarily recomputing unaffected analysis.

**Acceptance tests:**

- Modify executable headers and verify metadata is invalidated.
- Modify executable code and verify disassembly is refreshed.
- Modify strings and verify string results become stale.
- Undo changes and verify analysis returns to the correct state.
- Save and reopen the document and compare results.

### BIN-003 — Standardise relative branch target resolution

- **Severity:** High
- **Estimated effort:** Low–medium

**Problem:** Relative target calculations appear to use different reference
points in CFG construction and discovery.

**Implementation:**

- Define one canonical target representation.
- Establish whether decoder output is an absolute address or displacement.
- Resolve relative targets in one shared location.
- Remove duplicate architecture-specific resolution logic where possible.

**Acceptance tests:**

- Test forward and backward branches.
- Test different instruction lengths.
- Test ARM, Thumb, x86 and AArch64.
- Assert identical targets in disassembly, CFG and cross-reference results.

### BIN-004 — Report binary parser failures

- **Severity:** High
- **Estimated effort:** Low

**Problem:** Parser errors are discarded and can result in silent fallback to
raw-file interpretation.

**Implementation:**

- Preserve parser errors and warnings.
- Expose detection status and failure reasons.
- Distinguish unsupported formats from malformed files.
- Retain raw-file fallback behaviour.

**Acceptance tests:**

- Open malformed ELF, PE and Mach-O files.
- Open valid but unsupported formats.
- Verify errors are visible without preventing raw inspection.
- Verify malformed input never causes a panic.

## Milestone 2: Analysis quality

**P1 — High priority.** These issues determine how useful Binox is when
analysing unfamiliar executables.

### BIN-005 — Improve function discovery provenance

- **Severity:** Medium–high
- **Estimated effort:** Medium

**Problem:** Heuristically identified functions can appear equivalent to
symbol-derived functions.

**Implementation:**

- Add function origin/provenance.
- Track confidence or certainty.
- Distinguish symbol, entry-point, call-target and heuristic discovery.
- Support user-defined function boundaries.
- Preserve conflicting candidate boundaries.

**Acceptance tests:**

- Analyse stripped and unstripped binaries.
- Verify symbol-derived functions are distinguishable.
- Verify heuristic discoveries are labelled.
- Verify tail calls and shared code don't silently create misleading
  boundaries.

### BIN-006 — ELF program-header support

- **Severity:** Medium
- **Estimated effort:** Medium

**Problem:** ELF analysis should not depend on section headers being present.

**Implementation:**

- Parse program headers.
- Identify executable `PT_LOAD` regions.
- Map file offsets to virtual addresses.
- Prefer executable segments for code discovery.
- Retain section-based metadata where available.

**Acceptance tests:**

- Analyse normal ELF binaries.
- Analyse stripped ELF binaries.
- Analyse binaries with no section header table.
- Verify executable discovery doesn't decode ELF headers as code.

### BIN-007 — Mach-O universal architecture selection

- **Severity:** Low–medium
- **Estimated effort:** Low–medium

**Problem:** FAT binaries currently select the first architecture slice.

**Implementation:**

- Enumerate available slices.
- Expose architecture selection.
- Ensure all address conversions are relative to the selected slice.
- Preserve the original container offsets.

**Acceptance tests:**

- Open x86-64/ARM64 universal binaries.
- Switch between slices.
- Verify correct architecture and entry point.
- Verify offsets map back to the correct location in the original file.

### BIN-008 — Expand analysis regression tests

- **Severity:** Medium
- **Estimated effort:** Medium

**Problem:** Analysis correctness needs repeatable test coverage.

**Implementation:**

- Establish a small binary fixture collection.
- Store expected instructions, targets, CFGs and function boundaries.
- Test every supported architecture.
- Add malformed-input fixtures.
- Make regression tests independent of UI code.

**Acceptance tests:**

- Run all fixtures in CI.
- Ensure expected analysis output is deterministic.
- Add a fixture for every discovered analysis regression.

## Milestone 3: High-value usability features

**P2 — Build on the foundations.** These features make the existing
capabilities considerably more useful.

### BIN-009 — Unified document location and selection model

- **Severity:** Medium
- **Estimated effort:** Medium

**Implementation:**

- Establish a shared selection model.
- Represent selections using explicit address spaces.
- Support ranges, individual locations and multiple highlights.
- Allow views to publish and subscribe to selection changes.

**Acceptance tests:**

- Select bytes and highlight their corresponding disassembly.
- Select an instruction and highlight its bytes.
- Select a string and highlight its source location.
- Navigate between virtual addresses and file offsets.
- Verify selection remains coherent across multiple open views.

### BIN-010 — User-defined binary structures

- **Severity:** Medium
- **Estimated effort:** Medium–high

**Implementation:**

- Define a small declarative structure format.
- Support integers, floats, arrays and nested structures.
- Support explicit offsets and endianness.
- Display parsed fields alongside the hex view.
- Allow fields to reference other document locations.

**Acceptance tests:**

- Define and parse a simple header.
- Parse nested structures.
- Parse arrays.
- Test both endian modes.
- Highlight individual field ranges.
- Handle structures extending beyond EOF safely.

**Status: implemented.** `src/structures.rs` parses declarative JSON
definitions (`name`, `endian`, `fields`, nested `structs`) with
`u8..u64`/`i8..i64`/`f32`/`f64`, `pointer` widths, explicit offsets, per-field
endianness, `array`/`count` or `type[N]` arrays, and `space` (`file`/`va`/`rva`)
references resolved through `BinaryInfo`. Definitions persist in the
`<file>.binox.json` sidecar (`structures`); console `struct add|list|show|remove|clear`
inspects them (NDJSON under `--json`), and the bottom-dock **Structures** panel
(File menu / top-bar **Structs** button) displays parsed fields next to the
hex view, highlights a field's file range on click and jumps resolved
references. Reads are bounds-checked with explicit truncated/error fields past
EOF, plus array/nesting/total-field limits. Unit tests cover simple headers,
nested structures, arrays, both endian modes, explicit offsets, references and
EOF truncation; `tests/structures_cli.rs` covers console/sidecar round trips.

### BIN-011 — Register dependency navigation

- **Severity:** Medium
- **Estimated effort:** Medium

**Implementation:**

- Expose existing reaching-definition analysis.
- Navigate backwards to register definitions.
- Navigate forwards to register uses.
- Highlight overwritten values.
- Present dependencies in a dedicated panel.

**Acceptance tests:**

- Trace a register through a basic block.
- Trace a register across basic blocks.
- Verify branch merges are represented correctly.
- Verify register aliases and architecture-specific register widths are
  handled.

**Status: implemented.** `inst-analysis`'s reaching-definition pass now records
the definitions overwritten by each write (including definitions arriving on
multiple CFG paths), and `src/dependencies.rs` builds per-instruction snapshots
of backward reaching definitions, forward uses and overwritten definitions.
Queries use canonical `RegisterKey`s, so x86 `rax/eax/ax/al/ah` and AArch64
`wN/xN` aliases share a dependency chain while displaying the register
spelling at each site; branch merges are marked on each link. The bottom-dock
**Register Dependencies** panel (File menu / top-bar **Deps**) tracks the active
disassembly selection, supports an optional register filter, shows backward,
forward and overwritten groups, and clicking a row navigates to that
instruction. The disassembly listing highlights related and overwritten rows
with distinct colours. The console `deps [arch] <address> [register]` command
emits the same snapshot as text or NDJSON. Unit tests in `src/dependencies.rs`
cover a basic block, cross-block branch merges, overwritten values, x86/AArch64
aliases and widths; `tests/dependencies_cli.rs` covers console navigation,
merges and error handling.

### BIN-012 — Binary comparison

- **Severity:** Medium
- **Estimated effort:** Medium–high

**Implementation:**

- Compare two documents.
- Identify changed byte ranges.
- Synchronise navigation.
- Compare matching sections.
- Later, compare functions using instruction sequences.

**Acceptance tests:**

- Compare identical files.
- Compare files with inserted and deleted regions.
- Compare modified executable sections.
- Verify corresponding locations remain navigable.
- Test files of substantially different sizes.

**Status: implemented.** `crates/analysis/src/diff.rs` diffs byte ranges with
prefix/suffix trimming and a bounded Myers search (falling back to one
replacement hunk beyond the edit-distance bound), and `translate_offset` maps
locations across equal regions and changed hunks. `src/compare.rs` compares
whole documents, matches sections by name, classifies them as
identical/modified/added/removed and translates file offsets between both
sides. The console `compare <other-file>` command (`diff` alias) emits the
summary, section statuses, changed ranges and offset pairs as text or NDJSON.
The bottom-dock **Binary Compare** panel (File menu / top-bar **Compare**)
lists sections and changes; clicking an offset on either side reveals that
range in the corresponding document's hex view, opening the comparison file in
its own workspace when necessary. Function/instruction-sequence comparison
remains available through `inst-analysis::compare::compare_sequences` for later
workflow integration. Unit tests cover identical inputs, insert/delete/replace
hunks, nonzero section bases, offset translation and bounded fallback;
`tests/compare_cli.rs` covers identical files, inserted/deleted regions,
modified executable sections, large size differences and error handling.

### BIN-013 — Instruction and value search

- **Severity:** Low–medium
- **Estimated effort:** Low–medium

**Implementation:**

- Search for immediate values.
- Search for instruction sequences.
- Filter by register reads/writes.
- Search branch and call targets.
- Expose results in a navigable result panel.

**Acceptance tests:**

- Find immediate values across architectures.
- Match instruction sequences across different instruction lengths.
- Verify results navigate to the correct instruction.
- Test large files without blocking the UI.

**Status: implemented.** `src/instruction_search.rs` searches decoded
common-model `inst-model` instructions: immediate operands (with optional
width), instruction sequences (wildcards allowed), register reads/writes
including partial-register aliases via register families, and direct
branch/call targets. Optional `reads:`/`writes:` filters combine with any
pattern. The console `isearch [arch] <query>` command (`imm`, `seq`, `reg`,
`target`, `--json` NDJSON) and the bottom-dock **Code Search** panel (File menu
/ top-bar **Search**) share the same engine; results open/focus disassembly at
the exact instruction. Sections are capped to a bounded prefix and decoding
runs on the GPUI background executor with generation-based cancellation, so
large files do not block the UI. Unit tests cover all supported architectures,
variable-length x86 sequences, register effects, branch/call targets, result
limits and malformed bytes; `tests/instruction_search_cli.rs` covers the
console and NDJSON output.

## Milestone 4: Distinctive reverse-engineering features

**P3 — Longer-term differentiators.** These are the features that distinguish
Binox from a conventional hex editor/disassembler.

### BIN-014 — Multiple decode interpretations

- **Severity / strategic value:** Very high
- **Estimated effort:** Medium

**Implementation:**

- Allow multiple decoders and modes over the same byte range.
- Store alternative instruction boundaries.
- Support alternative entry points.
- Preserve competing interpretations.
- Display overlapping instructions.

**Acceptance tests:**

- Decode the same bytes as ARM and Thumb.
- Decode the same region from different entry points.
- Verify alternative interpretations don't overwrite one another.
- Navigate between interpretations.
- Verify CFGs remain associated with the correct interpretation.

### BIN-015 — ARM/Thumb execution-state tracking

- **Severity:** High
- **Estimated effort:** High

**Implementation:**

- Track `BX` and `BLX` state transitions.
- Represent ARM and Thumb state in analysis locations.
- Track IT execution state.
- Support mixed-mode control-flow graphs.
- Preserve alternative state interpretations.

**Acceptance tests:**

- Analyse a binary containing ARM and Thumb functions.
- Follow state transitions through indirect branches where targets are known.
- Verify the target is decoded in the correct state.
- Test alternative entry points and overlapping code.

### BIN-016 — Memory and pointer analysis

- **Severity:** High
- **Estimated effort:** High

**Implementation:**

- Track known pointer values.
- Resolve stack-relative accesses.
- Identify global/static data accesses.
- Track basic pointer arithmetic.
- Associate memory references with structures where possible.

**Acceptance tests:**

- Resolve simple global references.
- Track stack variables within a function.
- Identify common pointer arithmetic patterns.
- Clearly distinguish proven values from heuristic guesses.

### BIN-017 — Dynamic execution trace import

- **Severity:** Medium–high
- **Estimated effort:** Medium–high

**Implementation:**

- Define a trace import format.
- Import instruction/basic-block execution counts.
- Overlay execution coverage on CFGs.
- Highlight executed and unexecuted code.
- Support runtime-to-file address mapping.

**Acceptance tests:**

- Import a synthetic trace.
- Display execution counts in disassembly.
- Highlight executed CFG blocks.
- Correctly map relocated modules.
- Handle incomplete traces.

### BIN-018 — Persistent analysis projects

- **Severity:** Medium
- **Estimated effort:** Medium

**Implementation:**

- Store user annotations independently of binary bytes.
- Persist function boundaries and alternative interpretations.
- Store structures and labels.
- Associate project data with a binary fingerprint.
- Detect when the underlying binary has changed.

**Acceptance tests:**

- Close and reopen a project.
- Verify annotations and analysis survive.
- Open a modified binary and detect mismatches.
- Avoid silently applying stale offsets to a different binary.
