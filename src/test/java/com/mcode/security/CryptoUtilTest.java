package com.mcode.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Set;

import org.junit.jupiter.api.Test;

class CryptoUtilTest {

    @Test
    void randomDigitsHaveRequestedLengthAndOnlyDigits() {
        for (int i = 0; i < 1000; i++) {
            assertThat(CryptoUtil.randomDigits(6)).matches("^\\d{6}$");
        }
    }

    @Test
    void randomDigitsUseAllDigitValues() {
        Set<Character> seen = new HashSet<>();
        for (int i = 0; i < 200; i++) {
            for (char c : CryptoUtil.randomDigits(6).toCharArray()) {
                seen.add(c);
            }
        }
        assertThat(seen).hasSize(10);
    }

    @Test
    void tokensAre43UrlSafeCharsAndUnique() {
        Set<String> tokens = new HashSet<>();
        for (int i = 0; i < 1000; i++) {
            String t = CryptoUtil.randomToken();
            assertThat(t).matches("^[A-Za-z0-9_-]{43}$");
            tokens.add(t);
        }
        assertThat(tokens).hasSize(1000);
    }

    @Test
    void hmacDependsOnKey() {
        byte[] k1 = "key-one-key-one-key-one-key-one-1".getBytes(StandardCharsets.UTF_8);
        byte[] k2 = "key-two-key-two-key-two-key-two-2".getBytes(StandardCharsets.UTF_8);
        assertThat(CryptoUtil.hmacSha256Hex(k1, "123456")).hasSize(64)
                .isNotEqualTo(CryptoUtil.hmacSha256Hex(k2, "123456"))
                .isNotEqualTo(CryptoUtil.sha256Hex("123456"));
    }

    @Test
    void constantTimeEquals() {
        assertThat(CryptoUtil.constantTimeEquals("abc", "abc")).isTrue();
        assertThat(CryptoUtil.constantTimeEquals("abc", "abd")).isFalse();
        assertThat(CryptoUtil.constantTimeEquals(null, "abc")).isFalse();
        assertThat(CryptoUtil.constantTimeEquals(null, null)).isFalse();
    }
}
