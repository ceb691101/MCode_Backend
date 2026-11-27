package com.mcode.auth;

import java.util.Locale;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Sri Lankan NIC numbers: old format 9 digits + V or X (881234567V), new format 12 digits (199012345678).
 * Stored in REP_ROLE_NEW.EPF_NO for external users. Spaces are ignored, letters are upper-cased.
 */
public final class NicNumber {

    private static final Pattern VALID = Pattern.compile("^(\\d{9}[VX]|\\d{12})$");

    private NicNumber() {
    }

    public static Optional<String> normalise(String input) {
        if (input == null || input.length() > 20) {
            return Optional.empty();
        }
        String s = input.replaceAll("\\s", "").toUpperCase(Locale.ROOT);
        return VALID.matcher(s).matches() ? Optional.of(s) : Optional.empty();
    }

    /** For logs: 199012345678 -> 1990******78, 881234567V -> 8812****7V. Never log full NIC numbers. */
    public static String mask(String nic) {
        if (nic == null || nic.length() < 8) {
            return "***";
        }
        return nic.substring(0, 4) + "*".repeat(nic.length() - 6) + nic.substring(nic.length() - 2);
    }
}
