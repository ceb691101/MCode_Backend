package com.mcode.config;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.URI;
import java.time.Duration;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;

/** The application must refuse to start with weak or developer-only settings in production. */
class StartupSafetyTest {

    private static final SecurityProperties.Otp OTP = new SecurityProperties.Otp(6, Duration.ofMinutes(5), 5,
            Duration.ofSeconds(60), 5, 20, 30);

    private static SecurityProperties security(String pepper, boolean secureCookie) {
        return new SecurityProperties(pepper, OTP,
                new SecurityProperties.Session("MCODE_SESSION", secureCookie, Duration.ofMinutes(30), Duration.ofHours(8), true),
                List.of(), 60);
    }

    private static final String GOOD_PEPPER = "0123456789abcdef0123456789abcdef";

    @Test
    void missingOrShortPepper_stopsStartup() {
        assertThatThrownBy(() -> security(null, true)).hasMessageContaining("otp-pepper");
        assertThatThrownBy(() -> security("", true)).hasMessageContaining("otp-pepper");
        assertThatThrownBy(() -> security("short-secret", true)).hasMessageContaining("otp-pepper");
    }

    @Test
    void weakOtpSettings_stopStartup() {
        assertThatThrownBy(() -> new SecurityProperties.Otp(4, Duration.ofMinutes(5), 5, Duration.ofSeconds(60), 5, 20, 30))
                .hasMessageContaining("otp.length");
        assertThatThrownBy(() -> new SecurityProperties.Otp(6, Duration.ofHours(1), 5, Duration.ofSeconds(60), 5, 20, 30))
                .hasMessageContaining("otp.validity");
        assertThatThrownBy(() -> new SecurityProperties.Otp(6, Duration.ofMinutes(5), 50, Duration.ofSeconds(60), 5, 20, 30))
                .hasMessageContaining("otp.max-attempts");
    }

    @Test
    void dialogModeNeedsCredentialsAndHttps() {
        assertThatThrownBy(() -> new SmsProperties(SmsProperties.Mode.DIALOG,
                new SmsProperties.Dialog(URI.create("https://example.invalid/sms"), "", "", "CEB Info", "c", "r", null)))
                .hasMessageContaining("user and digest");
        assertThatThrownBy(() -> new SmsProperties(SmsProperties.Mode.DIALOG,
                new SmsProperties.Dialog(URI.create("http://example.invalid/sms"), "u", "d", "CEB Info", "c", "r", null)))
                .hasMessageContaining("https");
    }

    @Test
    void logSmsAndInsecureCookie_onlyWithDevProfile() {
        SmsProperties logSms = new SmsProperties(SmsProperties.Mode.LOG, null);
        MockEnvironment prod = new MockEnvironment();
        MockEnvironment dev = new MockEnvironment();
        dev.setActiveProfiles("dev");

        assertThatThrownBy(() -> new StartupSafetyCheck(prod, logSms, security(GOOD_PEPPER, true)).check())
                .hasMessageContaining("sms.mode=LOG");

        SmsProperties dialog = new SmsProperties(SmsProperties.Mode.DIALOG,
                new SmsProperties.Dialog(URI.create("https://example.invalid/sms"), "u", "d", "CEB Info", "c", "r", null));
        assertThatThrownBy(() -> new StartupSafetyCheck(prod, dialog, security(GOOD_PEPPER, false)).check())
                .hasMessageContaining("cookie-secure=false");

        assertThatCode(() -> new StartupSafetyCheck(dev, logSms, security(GOOD_PEPPER, false)).check()).doesNotThrowAnyException();
        assertThatCode(() -> new StartupSafetyCheck(prod, dialog, security(GOOD_PEPPER, true)).check()).doesNotThrowAnyException();
    }
}
