#include <cstdio>

struct Shape {
    virtual int area() const = 0;
    virtual ~Shape() = default;
};

struct Rect : Shape {
    int w, h;
    Rect(int w, int h) : w(w), h(h) {}
    int area() const override { return w * h; }
};

struct Square : Shape {
    int s;
    explicit Square(int s) : s(s) {}
    int area() const override { return s * s; }
};

int total(Shape *a, Shape *b) {
    return a->area() + b->area();
}

int main() {
    Rect r(3, 4);
    Square s(5);
    std::printf("area=%d\n", total(&r, &s));
    return 0;
}
