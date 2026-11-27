package com.mcode.sms;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;

import org.junit.jupiter.api.Test;

class OtpSmsDispatcherTest {

    @Test
    void messageText() {
        assertThat(OtpSmsDispatcher.otpMessage("482913", Duration.ofMinutes(5))).isEqualTo("""
                Your MCode verification code is: 482913
                This code is valid for 5 minutes. For security reasons, please do not share this code with anyone.""");
    }
}
