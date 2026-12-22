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
- [x] Implement adapter mapping Capstone output to `inst-model` (`src/disasm/adapter.rs` is the sole Capstone-detail boundary).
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
