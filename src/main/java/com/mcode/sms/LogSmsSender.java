package com.mcode.sms;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

/**
 * Developer-only sender: writes the message to the log instead of sending it.
 * The application refuses to start with this sender unless the 'dev' profile is active
 * (see StartupSafetyCheck).
 */
@Component
@ConditionalOnProperty(name = "mcode.sms.mode", havingValue = "LOG")
public class LogSmsSender implements SmsSender {

    private static final Logger log = LoggerFactory.getLogger(LogSmsSender.class);

    @Override
    public boolean send(String mobileNo, String text) {
        log.warn("[DEV ONLY - SMS NOT SENT] to {}: {}", mobileNo, text);
        return true;
    }
}
