using System;

class Program
{
    static int Classify(int x)
    {
        if (x > 10) return x * 2;
        return x + 1;
    }

    static int SumTo(int n)
    {
        int s = 0;
        for (int i = 0; i < n; i++) s += i;
        return s;
    }

    static void Main()
    {
        Console.WriteLine("hello " + (Classify(5) + SumTo(10)));
    }
}
