package com.mcode.security;

import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Small, dependency-free crypto helpers.
 * <ul>
 *   <li>Random values always come from {@link SecureRandom} (CBRS used {@code java.util.Random}, which is predictable).</li>
 *   <li>Hash comparisons are constant-time so response timing does not leak how many characters matched.</li>
 * </ul>
 */
public final class CryptoUtil {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final HexFormat HEX = HexFormat.of();

    private CryptoUtil() {
    }

    /** A numeric code of the given length, each digit uniformly random. Leading zeros are allowed. */
    public static String randomDigits(int length) {
        char[] digits = new char[length];
        for (int i = 0; i < length; i++) {
            digits[i] = (char) ('0' + RANDOM.nextInt(10));
        }
        return new String(digits);
    }

    /**
     * A random positive long (1 .. 2^63-1), used as the REPORT_OTP.ID that the browser sends back.
     * Random rather than a sequence, so one person's code id says nothing about anyone else's.
     */
    public static long randomPositiveLong() {
        long value;
        do {
            value = RANDOM.nextLong() & Long.MAX_VALUE;
        } while (value == 0);
        return value;
    }

    /** 256-bit random token, URL-safe Base64 without padding (43 characters). */
    public static String randomToken() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /** Lower-case hex SHA-256 of the UTF-8 bytes of {@code value}. Used for session tokens (already 256-bit random). */
    public static String sha256Hex(String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HEX.formatHex(digest.digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }

    /**
     * Lower-case hex HMAC-SHA256. Used for OTPs: a 6-digit code has only a million values, so a
     * plain hash could be reversed instantly; the secret key (kept outside the database) prevents that.
     */
    public static String hmacSha256Hex(byte[] key, String value) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return HEX.formatHex(mac.doFinal(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            throw new IllegalStateException("HmacSHA256 not available", e);
        }
    }

    /** Constant-time comparison of two strings (null-safe; null never matches). */
    public static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null) {
            return false;
        }
        return MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
    }
}
