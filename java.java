import java.util.Scanner;

class Number {
    private int num;

    void setInt(int n) {
        num = n;
    }

    void checkProperties() {
        System.out.println("Zero:" + (num == 0));
        System.out.println("Positive:" + (num > 0));
        System.out.println("Negative:" + (num < 0));
        System.out.println("Odd:" + (num % 2 != 0));
        System.out.println("Even:" + (num % 2 == 0));
        System.out.println("Prime:" + isPrime());
        System.out.println("Armstrong:" + isArmstrong());
    }

    boolean isPrime() {
        if (num <= 1) return false;
        for (int i = 2; i <= num / 2; i++) {
            if (num % i == 0) return false;
        }
        return true;
    }

    boolean isArmstrong() {
        int temp = num, sum = 0, rem;
        while (temp != 0) {
            rem = temp % 10;
            sum += rem * rem * rem;
            temp /= 10;
        }
        return sum == num;
    }

    // Double operations
    void operations(double x) {
        double fact = 1;
        int n = (int)x;

        for (int i = 1; i <= n; i++) {
            fact *= i;
        }

        System.out.println("Factorial:" + fact);
        System.out.println("Square root:" + Math.sqrt(x));
        System.out.println("Square:" + (x * x));

        double sum = 0, temp = x;
        while (temp > 0) {
            sum += (int)temp % 10;
            temp /= 10;
        }
        System.out.println("Sum of the digits:" + sum);

        double rev = 0;
        temp = x;
        while (temp > 0) {
            rev = rev * 10 + (int)temp % 10;
            temp /= 10;
        }
        System.out.println("Reverse:" + rev);
    }

    public static void main(String[] args) {
        Scanner sc = new Scanner(System.in);
        Number n = new Number();

        System.out.print("Enter a number:");
        int a = sc.nextInt();
        n.setInt(a);
        n.checkProperties();

        System.out.print("Enter a number:");
        double b = sc.nextDouble();
        n.operations(b);
    }
}