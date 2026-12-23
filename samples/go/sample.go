package main

import "fmt"

//go:noinline
func classify(x int) int {
    if x > 10 {
        return x * 2
    }
    return x + 1
}

//go:noinline
func sumTo(n int) int {
    s := 0
    for i := 0; i < n; i++ {
        s += i
    }
    return s
}

func main() {
    fmt.Println("go", classify(5)+sumTo(10))
}
