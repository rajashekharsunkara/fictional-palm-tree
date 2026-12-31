package org.codecompanion.confirmationlab;

// Run the same text generator as the Android package, on the lab JVM.
public final class CheckText {
    public static void main(String[] args) {
        System.out.println(Statement.text(args[0], true));
        System.out.println(Statement.text(args[0], false));
    }
}
