#!/bin/sh
# Cross-compile samples/arch/sample.c for Binox's native architectures with
# `zig cc` (Zig ships its own libc/CRT cross toolchains). Outputs go to
# target/samples/arch/ (or the directory given as $1):
#
#   samples/build-arch.sh [out-dir]
#
# Override the compiler with ZIG=/path/to/zig. The wasm target uses the
# freestanding export-only recipe from samples/wasm/sample.c; the ELF targets
# are static musl executables with symbols and DWARF so Binox can show
# functions, imports, source lines and CFGs.
set -eu
cd "$(dirname "$0")/.."
out=${1:-target/samples/arch}
mkdir -p "$out"
: "${ZIG:=zig}"

build() {
    target=$1
    name=$2
    shift 2
    printf '  %-18s %s\n' "$name" "$target"
    "$ZIG" cc -target "$target" -O1 -g "$@" samples/arch/sample.c -o "$out/$name"
}

echo "Building architecture samples into $out"
build x86_64-linux-musl sample_x86_64
build x86-linux-musl sample_x86
build aarch64-linux-musl sample_aarch64
build arm-linux-musleabihf sample_arm
build thumb-linux-musleabihf sample_thumb
build riscv64-linux-musl sample_riscv64
build wasm32-freestanding sample.wasm -nostdlib -DBINOX_NO_MAIN \
    -Wl,--no-entry -Wl,--export=classify -Wl,--export=sum_to -Wl,--export=entry

echo "Done. Open any of these in Binox (e.g. cargo run --release -- $out/sample_aarch64)."
