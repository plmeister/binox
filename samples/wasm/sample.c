// Freestanding WebAssembly sample: build with
//   zig cc -target wasm32-freestanding -nostdlib -g -O1 \
//     -Wl,--no-entry -Wl,--export=add -Wl,--export=answer sample.c -o sample.wasm
static int helper(int x) { return x * 2; }

int add(int a, int b) { return helper(a) + b; }
int answer(void) { return 42; }
