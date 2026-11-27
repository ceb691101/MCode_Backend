package com.mcode.auth;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class NicNumberTest {

    @ParameterizedTest
    @CsvSource({"199012345678,199012345678", "881234567V,881234567V", "881234567v,881234567V",
            "881234567x,881234567X", "' 1990 1234 5678 ',199012345678"})
    void acceptsOldAndNewFormats(String input, String expected) {
        assertThat(NicNumber.normalise(input)).contains(expected);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "12345", "88123456V", "8812345678V", "881234567A", "19901234567", "1990123456789",
            "0771234567", "' OR '1'='1", "199012345678199012345678"})
    void rejectsInvalid(String input) {
        assertThat(NicNumber.normalise(input)).isEmpty();
    }

    @Test
    void rejectsNull() {
        assertThat(NicNumber.normalise(null)).isEmpty();
    }

    @Test
    void masks() {
        assertThat(NicNumber.mask("199012345678")).isEqualTo("1990******78");
        assertThat(NicNumber.mask("881234567V")).isEqualTo("8812****7V");
    }
}
