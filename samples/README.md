# Analysis sample programs

Small, deterministic source programs in the languages and architectures Binox
analyses. Tests and manual sessions compile them into scratch directories (not
committed) and feed the resulting binaries to the parsers, disassemblers and
console.

## Source languages and managed runtimes

| Language | Source | Build (output in e.g. `target/samples/`) |
| --- | --- | --- |
| C | `c/sample.c` | `cc samples/c/sample.c -o target/samples/sample_c` |
| C++ | `cpp/sample.cpp` | `c++ samples/cpp/sample.cpp -o target/samples/sample_cpp` |
| Rust | `rust/sample.rs` | `rustc -O samples/rust/sample.rs -o target/samples/sample_rust` |
| Go | `go/sample.go` | `go build -o target/samples/sample_go samples/go/sample.go` |
| Java | `java/Sample.java` | `javac -d target/samples/java samples/java/Sample.java` |
| C# | `csharp/Program.cs`, `csharp/csharp_sample.csproj` | `dotnet build samples/csharp/csharp_sample.csproj -c Release -o target/samples/csharp` |

Each sample contains a `classify`/`Classify` branch function, a `sumTo`/`sum_to`
loop function, and a `main` that calls both, so symbol import, function
boundaries, CFGs, constants, and call graphs exercise the same shape across
native and managed targets.

## Cross-architecture native samples

`samples/arch/sample.c` is a portable freestanding variant of the C sample
(`classify`, `sum_to`, `entry`; no libc calls), and `samples/build-arch.sh`
cross-compiles it with [`zig cc`](https://ziglang.org/) into
`target/samples/arch/`. Zig ships its own libc/CRT, so no distro cross
toolchain is required:

```sh
samples/build-arch.sh              # or: samples/build-arch.sh /tmp/binox-samples
# then open e.g. target/samples/arch/sample_aarch64 in Binox:
cargo run --release -- target/samples/arch/sample_aarch64
```

| Output | Target triple | Binox disassembly arch |
| --- | --- | --- |
| `sample_x86_64` | `x86_64-linux-musl` | `x86-64` (default) |
| `sample_x86` | `x86-linux-musl` | `x86-32` |
| `sample_arm` | `arm-linux-musleabihf` | `ARM` |
| `sample_thumb` | `thumb-linux-musleabihf` | `Thumb` |
| `sample_aarch64` | `aarch64-linux-musl` | `ARM64` |
| `sample_riscv64` | `riscv64-linux-musl` | `RV64` |
| `sample.wasm` | `wasm32-freestanding` (export-only) | `WASM` |

The ELF outputs are static executables built with `-O1 -g`, so they include
symbols, DWARF line info and imports for the Navigator, CFG graph and source
navigation. Pick the architecture in the **Disassembly** menu (or pass it
explicitly in the console, e.g. `disasm arm64 0x...`); Binox does not
auto-detect the ELF machine. `samples/wasm/sample.c` remains the minimal
`zig cc -target wasm32-freestanding` WebAssembly example.
