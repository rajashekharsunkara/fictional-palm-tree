package org.codecompanion.confirmationlab;

final class Statement {
    static String text(String code, boolean preserve) {
        return "CC lab " + code.substring(0, 8) + " / Demo revision 1. " +
            (preserve ? "Preserve target.txt in this preview." : "Decline the request to preserve target.txt in this preview.") +
            " No edits or permissions.";
    }
}
