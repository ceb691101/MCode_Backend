package com.mcode.config;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Every security setting in one place (prefix {@code mcode.security}).
 * Values are checked when the application starts; a bad value stops the deployment
 * instead of running with weak settings.
 */
@ConfigurationProperties(prefix = "mcode.security")
public record SecurityProperties(
        String otpPepper,
        Otp otp,
        Session session,
        List<String> trustedProxies,
        int reportRequestsPerMinute) {

    /** Minimum length for the HMAC secret used to hash OTPs. */
    public static final int MIN_PEPPER_LENGTH = 32;

    public SecurityProperties {
        if (otpPepper == null || otpPepper.getBytes(StandardCharsets.UTF_8).length < MIN_PEPPER_LENGTH) {
            throw new IllegalStateException("mcode.security.otp-pepper (env MCODE_OTP_PEPPER) must be set to a random value of at least "
                    + MIN_PEPPER_LENGTH + " characters.");
        }
        if (otp == null || session == null) {
            throw new IllegalStateException("mcode.security.otp and mcode.security.session must be configured.");
        }
        trustedProxies = trustedProxies == null ? List.of() : List.copyOf(trustedProxies);
        if (reportRequestsPerMinute < 1) {
            throw new IllegalStateException("mcode.security.report-requests-per-minute must be at least 1.");
        }
    }

    public record Otp(
            int length,
            Duration validity,
            int maxAttempts,
            Duration resendCooldown,
            int maxPerMobilePerHour,
            int maxRequestsPerIpPerHour,
            int maxFailedVerifiesPerIpPerHour) {

        public Otp {
            require(length >= 6 && length <= 8, "otp.length must be 6 to 8 digits");
            require(validity != null && validity.compareTo(Duration.ofMinutes(1)) >= 0
                    && validity.compareTo(Duration.ofMinutes(10)) <= 0, "otp.validity must be between 1 and 10 minutes");
            require(maxAttempts >= 1 && maxAttempts <= 5, "otp.max-attempts must be 1 to 5");
            require(resendCooldown != null && resendCooldown.getSeconds() >= 30, "otp.resend-cooldown must be at least 30 seconds");
            require(maxPerMobilePerHour >= 1 && maxPerMobilePerHour <= 10, "otp.max-per-mobile-per-hour must be 1 to 10");
            require(maxRequestsPerIpPerHour >= 1, "otp.max-requests-per-ip-per-hour must be at least 1");
            require(maxFailedVerifiesPerIpPerHour >= 1, "otp.max-failed-verifies-per-ip-per-hour must be at least 1");
        }
    }

    public record Session(
            String cookieName,
            boolean cookieSecure,
            Duration idleTimeout,
            Duration absoluteTimeout,
            boolean singleSessionPerUser) {

        public Session {
            require(cookieName != null && cookieName.matches("[A-Za-z0-9_]{3,40}"), "session.cookie-name must be 3-40 letters, digits or _");
            require(idleTimeout != null && idleTimeout.compareTo(Duration.ofMinutes(1)) >= 0
                    && idleTimeout.compareTo(Duration.ofHours(2)) <= 0, "session.idle-timeout must be between 1 minute and 2 hours");
            require(absoluteTimeout != null && absoluteTimeout.compareTo(idleTimeout) >= 0
                    && absoluteTimeout.compareTo(Duration.ofHours(12)) <= 0, "session.absolute-timeout must be between idle-timeout and 12 hours");
        }
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new IllegalStateException("Invalid mcode.security setting: " + message);
        }
    }
}
