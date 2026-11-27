package com.mcode.config;

import java.util.Arrays;

import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;

import jakarta.annotation.PostConstruct;

/**
 * Stops the deployment if a setting meant only for a developer machine is switched on
 * anywhere else. These are the settings that would silently weaken security in production.
 */
@Component
public class StartupSafetyCheck {

    private final Environment environment;
    private final SmsProperties sms;
    private final SecurityProperties security;

    public StartupSafetyCheck(Environment environment, SmsProperties sms, SecurityProperties security) {
        this.environment = environment;
        this.sms = sms;
        this.security = security;
    }

    @PostConstruct
    void check() {
        boolean dev = Arrays.asList(environment.getActiveProfiles()).contains("dev");
        if (dev) {
            return;
        }
        if (sms.mode() == SmsProperties.Mode.LOG) {
            throw new IllegalStateException("mcode.sms.mode=LOG writes OTPs to the log and is only allowed with the 'dev' profile.");
        }
        if (!security.session().cookieSecure()) {
            throw new IllegalStateException("mcode.security.session.cookie-secure=false is only allowed with the 'dev' profile.");
        }
    }
}
