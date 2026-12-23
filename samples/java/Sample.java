public class Sample {
    static int classify(int x) {
        if (x > 10) {
            return x * 2;
        }
        return x + 1;
    }

    static int sumTo(int n) {
        int s = 0;
        for (int i = 0; i < n; i++) {
            s += i;
        }
        return s;
    }

    public static void main(String[] args) {
        System.out.println("java " + (classify(5) + sumTo(10)));
    }
}
