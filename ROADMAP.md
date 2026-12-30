# Binox Refactoring & Common Instruction Model Roadmap

## Phase 1: Common Instruction Model Crate (`inst-model`) — implemented
- [x] Create standalone independent crate (`crates/inst-model`).
- [x] **Core Types**:
  - `Instruction`: address (`Address`), size, architecture identity, opcode/mnemonic ID, ordered operands, access flags, control flow category, extension bytes/payload.
  - `Address`: distinguish `Virtual(u64)`, `FileOffset(u64)`, `MethodOffset(u32)`.
  - `Operand`: `Register`, `Immediate`, `Memory`, `BranchTarget`, `LocalVar`, `Stack`, `Metadata`.
  - `Register`: architecture tag, class, index, bit offset, width, alias info.
  - `Memory`: base, index, scale, displacement, PC-relative, pre/post-index, extensions.
  - `OperandAccess`: Read, Write, ReadWrite, AddressOnly.
  - `ControlFlow`: Sequential, Branch(conditional/unconditional), Call, Return, Indirect, Trap.
  - `ExecutionModel`: Register, Stack, Hybrid.
  - `Extension`: Architecture-specific payload (x86 prefixes/AVX, ARM condition codes/SIMD, JVM/CLR metadata).
- [x] **Validation Tests**: Represent representative instructions from x86, AArch64, RISC-V, CLR, JVM (SIMD, complex addressing, implicit operands, partial registers, calls, stackops).

## Phase 2: Capstone Adapter & UI Migration — implemented
- [x] Add `inst-model` path dependency to `binox` crate.
- [x] Implement adapter mapping Capstone output to `inst-model` (removed in Phase 4).
- [x] Migrate `binox` UI, listing, xrefs, and analysis layers to consume `inst-model` exclusively without depending directly on Capstone.
  - Instructions keep original bytes by `ByteRef` against the section buffer, preserve Capstone syntax in a custom extension for lossless display, and expose branch targets/operands/control flow for labels and xrefs.

## Phase 3: Separate Analysis Layer — implemented
- [x] Standalone `crates/analysis` (`inst-analysis`) depending only on `inst-model`, with no Capstone/UI dependency.
- [x] Register & memory read/write tracking (`effects`): per-instruction effects, canonical register alias keys (`al`/`ah`/`eax`/`rax`, `w1`/`x1`), and sequence summaries.
- [x] Stack effects & depth state (`stack`): pointer-width push/pop/call/ret deltas, explicit SP adjustments, ARM pre/post-index writeback, stack-slot accesses and cumulative depth with unknown tracking.
- [x] Control flow graph & branch targets/xrefs (`cfg`, `references`): basic blocks, fallthrough/branch edges, predecessors, call sites, indirect successors, typed references and xref index.
- [x] Data dependencies (`dataflow`): CFG-aware reaching definitions and def-use dependency edges, including canonical partial-register aliases.
- [x] Listing/xrefs address resolution delegated to `inst-analysis::references`; decoder emits architecture-independent stack direction flags.

## Phase 4: Native & Bytecode Decoders Integration (One-by-One)
- [x] Integrate native decoders: `iced_x86` (x86/x86-64, incl. MMX/SSE/AVX/AVX-512), `exarmo_aarch64` / `exarmo_aarch32` (AArch64, ARM/Thumb, incl. NEON).
- [x] Integrate RISC-V decoder: `disc-v` (RV32/RV64; display syntax preserved).
- [x] Integrate managed bytecode decoders: `dotscope` (CLR/CIL, method-offset addresses), `jcdc_classfile` (JVM).
- [x] Phase out legacy capstone backend: `capstone` dependency and `src/disasm/adapter.rs` removed; binox disasm UI/CLI dispatch to the standalone `inst-decoders` crate.
- [x] Decoder detail preservation: exact rendered instruction text stored in a `decoder`/`syntax` custom extension; native x86 prefix/VEX/mask extension data, ARM condition/set-flags/shift extension data, RISC-V/Clr/Jvm opcode extensions.
- [x] Tests: scalar/SIMD for x86, ARM, AArch64; Thumb-2; RISC-V (`li`/`ret`); CLR (`nop`/`ret`); JVM (`nop`/`return`); max-instruction truncation; arch aliases for riscv/clr/jvm.

## Phase 5: Static Analysis Features (One-by-One)
These features build on the common instruction model and the analysis layer; each
produces reusable, indexed results that feed the UI, listing, xrefs and tests,
independent of any particular architecture or view.

### Feature 1: Instruction classification
- [x] Add `inst-analysis::classification`: derive an instruction's categories from model facts only (control flow, `InstructionFlags`, operand kinds/access), never from mnemonic text. Categories: operation (memory/register/stack/flow), SIMD, floating point, privileged/atomic/system, illegal.
- [x] Expose a lookup for instruction density by category (count over a decoded range).

### Feature 2: Cross-reference index
- [x] Extend `ReferenceKind` with `String`, `Constant` and `Metadata` alongside `BranchTarget`, `CallTarget`, `MemoryAddress`, `Immediate`.
- [x] Map operands: `Operand::MetadataRef` -> metadata kind (type/method/field/string/call site/constant/local signature), `Operand::Immediate` (value) -> constant, string-like metadata -> string.
- [x] Index string/constant/metadata references in the xref index.

### Feature 3: Basic block detection
- [x] Extend `cfg` with function-aware grouping: blocks grouped by call/return/throw boundaries; function-level block lists and edges.

### Feature 4: Control-flow graphs
- [x] Build CFGs at function granularity (successors/predecessors per block) from `cfg` edges plus call/return/throw boundaries.

### Feature 5: Function identification
- [x] Detect function boundaries from control flow (Call/Return/MethodJump/Throw), symbol addresses and method metadata (`MetadataRef`, method-offset addresses).
- [x] Name/order functions by their symbol or by first instruction address.

### Feature 6: Call graph
- [x] Map function -> called functions (direct call/branch targets, including metadata method references) and external API calls (targets outside the analyzed set).
- [x] Index call edges by caller and callee.

### Feature 7: Register and stack tracking
- [x] Reuse `effects` (register producers/consumers, memory access effects) and `stack` (SP deltas, depth state); expose sequence-level summaries that feed dataflow and constant analysis.

### Feature 8: Constant propagation
- [x] Resolve simple expressions from model facts: immediates, absolute/PC-relative memory address resolution (reuse `references`), branch target addresses.
- [x] Expose resolved constant values (address or immediate) per instruction/operand with source (immediate, branch target, memory base+displacement).

### Feature 9: Semantic comparison
- [x] Add `inst-analysis::compare`: compare instruction sequences and control flow for two function/binary sets (same or different architectures), reporting added/removed/reordered instructions and flow mismatches.

### Feature 10: Visual analysis
- [x] Code/data classification for hex views: bytes that decode as instructions vs data (instruction density / iset classification).
- [x] Instruction-density heatmaps from classification counts.
- [x] Analysis overlays in the disassembly listing (stack depth, category badges, function membership, comparison results) reusing the same indexed analysis results.
- [x] CFG graph view in the disassembly tab: basic blocks rendered as boxes containing assembly, linked by branch/fallthrough edges.

### Feature 11: Memory and pointer analysis
- [x] Decoder-derived `DataOperation` facts in `inst-model` for move/address formation/arithmetic across native and managed decoders; no analysis mnemonic string checks.
- [x] CFG-aware pointer value tracking, stack-relative and global/static memory classification, pointer arithmetic patterns and probable structure field layouts with explicit proven/heuristic/unresolved provenance (`inst-analysis::memory`).
- [x] Integrate into `ProgramSummary` and console `analyze` text/JSON output.

### Plan notes (common model only)
- Every feature consumes `inst-model` facts (`Instruction`, `Operand`, `InstructionFlags`, `ControlFlow`, `Target`, `Address`) and never architecture-specific types.
- New analysis modules live in `crates/analysis` (`inst-analysis`) so binox UI, listing, xrefs, heatmap and console share one implementation.
- Architecture coverage: x86/x86-64, ARM/Thumb, AArch64, RISC-V, CLR, JVM, DEX, WASM; managed bytecode addresses (`MethodOffset`), WASM module file offsets (`FileOffset`) and native addresses (`Virtual`/`FileOffset`) are resolved through the existing `address_value`/`references` helpers.

## Phase 6: General-Purpose Reverse-Engineering Toolkit

### Immediate wins
- [x] **Symbol demangling**: C++ Itanium, MSVC, Rust legacy/v0 names are demangled for listings, symbols, call graphs and PDB output (`crates/binary-core/src/demangle.rs`); raw names remain available for filtering.
- [x] **Imports and relocations**: ELF `.dynsym`/`.rela.plt`/`.rela.dyn` (including PLT stub symbols) and PE import directory/IAT descriptors are parsed into `BinaryInfo.imports` with slot/stub addresses, library and kind; console `imports` command prints them.
- [x] **Unwind-table function boundaries (PE)**: PE `.pdata` `RUNTIME_FUNCTION` entries add/annotate real function ranges, replacing heuristic fragments where available.
- [x] **ELF `.eh_frame` function boundaries**: `gimli` parses CIE/FDE records to recover function starts/sizes on stripped Linux/BSD/macOS binaries, filling unnamed functions and sizes where symbols lack them.
- [x] **Resolve GOT/IAT indirect calls in analysis**: direct PLT/thunk calls resolve through synthetic import symbols; indirect calls through PC-relative/absolute memory operands (e.g. `call [rip+disp]` into GOT/IAT slots) resolve the slot address, import slot/stub names feed listings and analysis, and xrefs/call-graph JSON entries report `target_name`. Register-indirect calls stay generic.
- [x] **Address-space helpers in GUI/CLI**: console `addr` describes VA/RVA/file offset/section and `rebase <base>|reset` overrides the image base for `addr`/`v2f`/`f2v`; status bar shows cursor VA/RVA/section and disassembly header/tooltips read image base + RVA/VA; goto accepts `va:`, `rva:`, `file:` and symbol names (`crates/binary-formats/src/lib.rs`, `src/file_panel.rs`, `src/console.rs`).
- [x] **Scriptable/headless commands**: `binox --script <file>` and `binox --exec "<cmd>; ..."` run console commands without a prompt; script comments (`#`) and `quit` supported.
- [x] **Structured JSON output**: `--json` (global or per-command) emits NDJSON objects for `info`, `symbols`, `imports`, `analyze`, `v2f`/`f2v`, `inspect`, `hex`, `disasm`, `open`, `pdb` and `help`; `analyze` includes sections/functions/call graph/constants/CFG/xrefs, plus CLR/JVM methods and PDB sequence points.
- [x] **Basic section/info inspection**: console `info`, `symbols [filter]`, `imports [filter]`, `v2f`, `f2v`.
- [x] **GUI navigation wiring**: clickable branch/call targets and xrefs in the listing/CFG, Functions/Imports/Symbols Navigator side panel, go-to-address/symbol/function (`va:`/`rva:`/`func:`), and source file:line jumps from DWARF and portable PDBs (embedded or sibling `.pdb`).
- [x] **Expanded search**: console `search text|utf16|utf16le|utf16be|hex|imm|refs` finds encoded text, byte patterns, immediates (LE/BE widths) and references to an address via the existing `inst-analysis` xref index; GUI find accepts `text:`, `utf16:`, `hex:`, `imm:` prefixes and bare hex/text (`src/search.rs`).
- [x] **Patch workflow from disassembly**: console `patch <offset> <hex>` / `nop <arch> <offset> [len]` / `save [path]` edit the undoable buffer and write patched copies; disassembly tab has NOP, Copy addr and Copy bytes actions (NOP fills per architecture) and reloads the section so listing and hex views stay synchronized (`src/patch.rs`).
- [x] **Mach-O parser**: thin 32/64-bit LE/BE load commands, segments/sections, symbol table, function starts, `LC_MAIN`/dylib libraries, chained-fixup imports and FAT/FAT64 wrapper handling (`crates/binary-formats/src/macho.rs`).
- [x] **WASM parser**: logical sections, types, imports/exports, function bodies (locals, code offsets/sizes), symbols and the custom `name` section; `info` reports module details and `symbols`/`imports` consume wasm entries (`crates/binary-formats/src/wasm.rs`).
- [x] **WASM architecture**: hand-written LEB128 decoder for core plus `0xFC` misc/bulk-memory, `0xFD` SIMD, `0xFE` atomics and `0xFB` GC families emitting common-model stack facts; `wasm`/`webassembly` arch alias, `disasm wasm`, `analyze wasm` per-function module-body decoding with JSON metadata and `0x01` NOP patching (`crates/decoders/src/wasm.rs`, `src/disasm/wasm.rs`).
- [x] **Cross-architecture sample corpus**: `samples/arch/sample.c` + `samples/build-arch.sh` cross-compile x86, x86-64, ARM, Thumb, AArch64, RISC-V 64 ELF executables (symbols + DWARF + musl imports) and a freestanding WASM module with `zig cc`, covering every native/bytecode architecture Binox decodes.

### Medium effort
- [x] **DWARF parser** (`gimli`): functions, inlines and line tables for ELF `.debug_*` and Mach-O `__DWARF` sections; DWARF names enrich stripped symbols, `dwarf`/`info`/`analyze`/JSON surface files/functions/inlines/lines, and the disassembly listing shows source file:line (`crates/binary-formats/src/dwarf.rs`).
- [x] **Recursive-descent function discovery**: follow call/jump targets, resolve switch/jump tables, skip unreachable data and seed from entry/symbols/DWARF/imports; `analyze` and `discover` consume the hints, and JSON reports roots/jump tables (`crates/analysis/src/discovery.rs`, `src/discovery.rs`).
- [x] **Go `pclntab`**: recover function names and source lines on stripped Go binaries (`crates/binary-formats/src/gopclntab.rs`; Go 1.2/1.16/1.18/1.20+ layouts, named or embedded `.gopclntab` sections, function/line tables consumed by `info`, `symbols`, `addr` and source-map lookups).
- [x] **DEX/APK support**: DEX header/tables (strings, types, protos, fields, methods, class defs/data, `code_item` instruction arrays, MUTF-8), Android APK ZIP central-directory parsing with stored/DEFLATE `classes*.dex` extraction and multidex merge, plus a hand-written Dalvik bytecode decoder with metadata token spaces, branches/calls/returns/traps and switch/array payloads (`crates/binary-formats/src/dex.rs`, `apk.rs`; `crates/decoders/src/dex.rs`, `src/disasm/dex.rs`); `dex`/`dalvik`/`android` arch aliases, per-method `analyze dex` text/JSON, `info` summaries and Navigator/goto entries.
- [ ] **COFF `.obj` and `ar` archives**: object file sections/symbols/relocs and archive member browsing.
- [ ] **Call graph / CFG / xref GUI panels** backed by existing `inst-analysis` indexes.
- [x] **Stack frame and signature summaries**: argument/local recovery from calling conventions and stack effects (tracked in `crates/analysis/src/stack.rs`).
- [ ] **Triage heuristics**: section anomalies, packer/entropy signatures, import hashes, RTTI/type info.
- [ ] **Expanded sample corpus** with build scripts and integration fixtures for every format/feature above (cross-architecture ELF/WASM samples are in `samples/arch/`).

### Later / hard
- [ ] Type propagation and signature recovery across calls.
- [ ] Decompiler / expression lifting over the common instruction model.
- [x] Byte/section binary compare and side-by-side offset navigation (`inst-analysis::diff`, Compare panel); function-level instruction-sequence diff UI still pending over `inst-analysis::compare`.

## Phase 7: QA Correctness and Reliability Backlog

A source-level QA pass is documented in [QA_BACKLOG.md](QA_BACKLOG.md) with
problem statements, implementation notes and acceptance tests for each item.
**These findings are unverified against the current tree and must be
reproduced before being treated as confirmed defects.** Start with the
architectural foundation: BIN-002, BIN-003, BIN-005, BIN-009 and BIN-014.

### Milestone 1 — Correctness and reliability (P0)
- [x] **BIN-001** Protect against backing-file modification (critical).
- [x] **BIN-002** Analysis invalidation after edits (critical).
- [x] **BIN-003** Standardise relative branch target resolution (high).
- [x] **BIN-004** Report binary parser failures instead of silent fallback (high).

### Milestone 2 — Analysis quality (P1)
- [x] **BIN-005** Improve function discovery provenance and confidence.
- [x] **BIN-006** ELF program-header support, including sectionless binaries.
- [x] **BIN-007** Mach-O universal architecture/slice selection.
- [x] **BIN-008** Expand analysis regression tests and binary fixtures.

### Milestone 3 — High-value usability features (P2)
- [x] **BIN-009** Unified document location and selection model.
- [x] **BIN-010** User-defined binary structures.
- [x] **BIN-011** Register dependency navigation.
- [x] **BIN-012** Binary comparison.
- [x] **BIN-013** Instruction and value search.

### Milestone 4 — Distinctive reverse-engineering features (P3)
- [x] **BIN-014** Multiple decode interpretations over the same byte range.
- [x] **BIN-015** ARM/Thumb execution-state tracking.
- [x] **BIN-016** Memory and pointer analysis.
- [x] **BIN-017** Dynamic execution trace import.
- [x] **BIN-018** Persistent analysis projects.

**Cross-cutting contract:** the common instruction model (`inst-model`) and
shared analysis layer own control-flow inference, address resolution and
instruction semantics. UI panels should consume explicit indexed results with
confidence and provenance rather than re-deriving them independently.
