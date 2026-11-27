package com.mcode.config;

import java.net.URI;
import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * SMS gateway settings (prefix {@code mcode.sms}).
 * <p>
 * {@code mode=DIALOG} sends real SMS through the Dialog gateway used by CBRS.
 * {@code mode=LOG} writes the OTP to the server log instead; it is only allowed with the
 * {@code dev} profile (enforced by {@link StartupSafetyCheck}).
 */
@ConfigurationProperties(prefix = "mcode.sms")
public record SmsProperties(Mode mode, Dialog dialog) {

    public enum Mode { DIALOG, LOG }

    public SmsProperties {
        if (mode == null) {
            throw new IllegalStateException("mcode.sms.mode must be DIALOG or LOG.");
        }
        if (mode == Mode.DIALOG) {
            if (dialog == null || isBlank(dialog.user()) || isBlank(dialog.digest()) || dialog.url() == null) {
                throw new IllegalStateException("mcode.sms.dialog.url, user and digest must be set when mcode.sms.mode=DIALOG "
                        + "(env MCODE_SMS_USER, MCODE_SMS_DIGEST).");
            }
            if (!"https".equalsIgnoreCase(dialog.url().getScheme())) {
                throw new IllegalStateException("mcode.sms.dialog.url must use https.");
            }
        }
    }

    public record Dialog(
            URI url,
            String user,
            String digest,
            String mask,
            String campaignName,
            String clientRef,
            Duration timeout) {

        public Dialog {
            timeout = timeout == null ? Duration.ofSeconds(10) : timeout;
        }
    }

    private static boolean isBlank(String s) {
        return s == null || s.isBlank();
    }
}
