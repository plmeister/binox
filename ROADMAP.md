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

## Phase 2: Capstone Adapter & UI Migration (next)
- [ ] Add `inst-model` path dependency to `binox` crate.
- [ ] Implement adapter mapping Capstone output to `inst-model`.
- [ ] Migrate `binox` UI, listing, xrefs, and analysis layers to consume `inst-model` exclusively without depending directly on Capstone.

## Phase 3: Separate Analysis Layer
- Independent analysis modules operating over `inst-model`:
  - Register & memory read/write tracking.
  - Stack effects & depth state.
  - Control flow graph (CFG) & branch targets/cross-refs.
  - Data dependencies.

## Phase 4: Native & Bytecode Decoders Integration (One-by-One)
- Integrate native decoders: `iced_x86`, `exarmo_aarch64` / `stride`, `disc-v` (RISC-V).
- Integrate managed bytecode decoders: `clidec` / `dotscope` (CLR), `jcdc_classfile` (JVM).
- Verify detail preservation and phase out legacy capstone backend.
