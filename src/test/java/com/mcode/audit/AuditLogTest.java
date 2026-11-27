package com.mcode.audit;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class AuditLogTest {

    @Test
    void lineBreaksCannotForgeExtraLogLines() {
        assertThat(AuditLog.clean("1.2.3.4\r\n2026-01-01 event=OTP_VERIFY outcome=SUCCESS"))
                .doesNotContain("\n").doesNotContain("\r").startsWith("1.2.3.4__");
    }

    @Test
    void emptyValuesBecomeDash_andLongValuesAreCut() {
        assertThat(AuditLog.clean(null)).isEqualTo("-");
        assertThat(AuditLog.clean("  ")).isEqualTo("-");
        assertThat(AuditLog.clean("x".repeat(500))).hasSize(200);
    }
}
