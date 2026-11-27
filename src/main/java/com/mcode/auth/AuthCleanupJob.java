package com.mcode.auth;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import com.mcode.security.LoginRateLimiter;

/**
 * Housekeeping.
 * <ul>
 *   <li>Every 5 minutes: drop expired sessions and rate-limit entries from memory.</li>
 *   <li>Every night: delete REPORT_OTP rows older than 30 days (safe on several servers: a plain DELETE by date).</li>
 * </ul>
 */
@Component
public class AuthCleanupJob {

    private static final Logger log = LoggerFactory.getLogger(AuthCleanupJob.class);
    private static final Duration OTP_RETENTION = Duration.ofDays(30);

    private final AuthRepository repository;
    private final SessionService sessionService;
    private final LoginRateLimiter loginRateLimiter;
    private final Clock clock;

    public AuthCleanupJob(AuthRepository repository, SessionService sessionService, LoginRateLimiter loginRateLimiter, Clock clock) {
        this.repository = repository;
        this.sessionService = sessionService;
        this.loginRateLimiter = loginRateLimiter;
        this.clock = clock;
    }

    @Scheduled(fixedDelayString = "PT5M", initialDelayString = "PT5M")
    public void evictMemory() {
        sessionService.evictExpired();
        loginRateLimiter.evictExpired();
    }

    @Scheduled(cron = "${mcode.cleanup.cron:0 30 2 * * *}")
    public void deleteOldOtps() {
        try {
            int otps = repository.deleteOtpsCreatedBefore(clock.instant().minus(OTP_RETENTION));
            log.info("Clean-up removed {} REPORT_OTP rows older than {} days", otps, OTP_RETENTION.toDays());
        } catch (Exception e) {
            log.warn("REPORT_OTP clean-up failed: {}", e.getClass().getSimpleName());
        }
    }
}
