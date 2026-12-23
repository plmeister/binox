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

### Plan notes (common model only)
- Every feature consumes `inst-model` facts (`Instruction`, `Operand`, `InstructionFlags`, `ControlFlow`, `Target`, `Address`) and never architecture-specific types.
- New analysis modules live in `crates/analysis` (`inst-analysis`) so binox UI, listing, xrefs, heatmap and console share one implementation.
- Architecture coverage: x86/x86-64, ARM/Thumb, AArch64, RISC-V, CLR, JVM; managed bytecode addresses (`MethodOffset`) and native addresses (`Virtual`/`FileOffset`) are resolved through the existing `address_value`/`references` helpers.
