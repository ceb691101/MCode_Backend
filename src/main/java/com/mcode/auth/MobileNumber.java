package com.mcode.auth;

import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Sri Lankan mobile numbers in the single stored format {@code 947XXXXXXXX}.
 * Accepts what people usually type: 0771234567, 771234567, 94771234567, +94 77 123 4567, 077-123-4567.
 */
public final class MobileNumber {

    private static final Pattern SEPARATORS = Pattern.compile("[\\s\\-().]");
    private static final Pattern NORMALISED = Pattern.compile("^947\\d{8}$");

    private MobileNumber() {
    }

    public static Optional<String> normalise(String input) {
        if (input == null) {
            return Optional.empty();
        }
        String s = SEPARATORS.matcher(input.trim()).replaceAll("");
        if (s.length() > 16) {
            return Optional.empty();
        }
        if (s.startsWith("+")) {
            s = s.substring(1);
        }
        if (s.startsWith("0094")) {
            s = s.substring(2);
        }
        if (s.matches("^07\\d{8}$")) {
            s = "94" + s.substring(1);
        } else if (s.matches("^7\\d{8}$")) {
            s = "94" + s;
        }
        return NORMALISED.matcher(s).matches() ? Optional.of(s) : Optional.empty();
    }

    /** For logs: 94771234567 -> 9477*****67. Never write full numbers to application logs. */
    public static String mask(String normalised) {
        if (normalised == null || normalised.length() < 7) {
            return "***";
        }
        return normalised.substring(0, 4) + "*".repeat(normalised.length() - 6) + normalised.substring(normalised.length() - 2);
    }

    /** 94771234567 -> 0771234567, the other way the number may be stored in REP_ROLE_NEW.MOBILE_NO. */
    public static String toLocal(String normalised) {
        if (normalised == null || !NORMALISED.matcher(normalised).matches()) {
            throw new IllegalArgumentException("Not a normalised mobile number");
        }
        return "0" + normalised.substring(2);
    }

    /** For the screen: 94771234567 -> 077*****67. */
    public static String maskLocal(String normalised) {
        if (normalised == null || !NORMALISED.matcher(normalised).matches()) {
            return "***";
        }
        String local = "0" + normalised.substring(2);
        return local.substring(0, 3) + "*****" + local.substring(8);
    }
}
