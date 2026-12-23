# Analysis sample programs

Small, deterministic source programs in the languages Binox analyses. Tests can
compile them with the local toolchain into scratch directories (not committed)
and feed the resulting ELF, PE/CLR, and class files to the parsers/console.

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
