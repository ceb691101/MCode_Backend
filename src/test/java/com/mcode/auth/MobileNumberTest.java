package com.mcode.auth;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.api.Test;

class MobileNumberTest {

    @ParameterizedTest
    @ValueSource(strings = {"0771234567", "771234567", "94771234567", "+94771234567", "+94 77 123 4567",
            "077-123-4567", " 077 123 4567 ", "0094771234567", "(077) 123-4567"})
    void acceptsCommonFormats(String input) {
        assertThat(MobileNumber.normalise(input)).contains("94771234567");
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "abc", "0112345678", "07712345", "077123456789", "94112345678",
            "0771234567' OR '1'='1", "+1 555 123 4567", "077 123 456x", "9477123456789012345"})
    void rejectsInvalidNumbers(String input) {
        assertThat(MobileNumber.normalise(input)).isEmpty();
    }

    @Test
    void rejectsNull() {
        assertThat(MobileNumber.normalise(null)).isEmpty();
    }

    @Test
    void masks() {
        assertThat(MobileNumber.mask("94771234567")).isEqualTo("9477*****67");
        assertThat(MobileNumber.maskLocal("94771234567")).isEqualTo("077*****67");
    }
}
