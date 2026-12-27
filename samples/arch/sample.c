// Portable cross-architecture sample: the same classify/sum_to/entry shape as
// samples/c/sample.c, without libc calls so it can be built freestanding.
// Build with samples/build-arch.sh (needs `zig` on PATH); outputs land in
// target/samples/arch/ and each ELF carries DWARF + symbols for Binox.

#if defined(__GNUC__) || defined(__clang__)
#define BINOX_NOINLINE __attribute__((noinline))
#else
#define BINOX_NOINLINE
#endif

BINOX_NOINLINE int classify(int x) {
    if (x > 10) {
        return x * 2;
    }
    return x + 1;
}

BINOX_NOINLINE int sum_to(int n) {
    int s = 0;
    for (int i = 0; i < n; i++) {
        s += i;
    }
    return s;
}

BINOX_NOINLINE int entry(int x) {
    return classify(x) + sum_to(x);
}

#ifndef BINOX_NO_MAIN
int main(void) {
    return entry(5) == 16 ? 0 : 1;
}
#endif
