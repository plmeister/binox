#include <stdio.h>

int classify(int x) {
    if (x > 10) {
        return x * 2;
    } else {
        return x + 1;
    }
}

int sum_to(int n) {
    int s = 0;
    for (int i = 0; i < n; i++) {
        s += i;
    }
    return s;
}

int main(void) {
    printf("hello %d\n", classify(5) + sum_to(10));
    return 0;
}
