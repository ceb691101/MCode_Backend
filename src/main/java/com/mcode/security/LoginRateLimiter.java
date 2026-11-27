package com.mcode.security;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import org.springframework.stereotype.Component;

import com.mcode.config.SecurityProperties;

/**
 * Login rate limits, kept in memory (there is no database table for them).
 * <ul>
 *   <li>OTP requests per IP per hour (every request counts, accepted or not)</li>
 *   <li>Wrong / invalid codes per IP per hour</li>
 *   <li>Per login (NIC number): a cool-down between codes and a cap per hour. Counted the same way for
 *       registered and unregistered NICs, so the limits do not reveal which NICs exist.</li>
 * </ul>
 * Every update is atomic per key (ConcurrentHashMap.compute). Limits reset when the server restarts and are per server. With one WildFly that is fine; behind
 * a load balancer with several servers, each server applies the limits on its own.
 */
@Component
public class LoginRateLimiter {

    private static final Duration HOUR = Duration.ofHours(1);

    private final Clock clock;
    private final SecurityProperties.Otp settings;
    private final Map<String, Deque<Instant>> ipRequests = new ConcurrentHashMap<>();
    private final Map<String, Deque<Instant>> ipFailures = new ConcurrentHashMap<>();
    private final Map<String, Deque<Instant>> userCodes = new ConcurrentHashMap<>();

    public LoginRateLimiter(Clock clock, SecurityProperties properties) {
        this.clock = clock;
        this.settings = properties.otp();
    }

    /** Counts one OTP request from this IP. Returns false if the IP is over its hourly limit. */
    public boolean allowOtpRequestFromIp(String ip) {
        Instant now = clock.instant();
        int[] size = new int[1];
        ipRequests.compute(key(ip), (k, q) -> {
            q = q == null ? new ArrayDeque<>() : q;
            prune(q, now);
            q.addLast(now);
            size[0] = q.size();
            return q;
        });
        return size[0] <= settings.maxRequestsPerIpPerHour();
    }

    /** False if this IP has already sent too many wrong codes in the last hour. Does not count anything. */
    public boolean allowVerifyFromIp(String ip) {
        Instant now = clock.instant();
        int[] size = new int[1];
        ipFailures.computeIfPresent(key(ip), (k, q) -> {
            prune(q, now);
            size[0] = q.size();
            return q.isEmpty() ? null : q;
        });
        return size[0] < settings.maxFailedVerifiesPerIpPerHour();
    }

    public void recordFailedVerify(String ip) {
        Instant now = clock.instant();
        ipFailures.compute(key(ip), (k, q) -> {
            q = q == null ? new ArrayDeque<>() : q;
            prune(q, now);
            q.addLast(now);
            return q;
        });
    }

    /**
     * Checks the per-login (NIC) limits and, if allowed, counts a code for it, all in one
     * atomic step so two parallel requests cannot both slip through the cool-down.
     *
     * @return 0 if allowed; a positive number of seconds to wait for the cool-down; or a negative
     *         number of seconds when the hourly cap is reached (see {@link #isHourlyCap(long)}).
     */
    public long tryReserveCode(String key) {
        Instant now = clock.instant();
        long[] result = new long[1];
        userCodes.compute(key, (k, q) -> {
            q = q == null ? new ArrayDeque<>() : q;
            prune(q, now);
            Instant last = q.peekLast();
            if (last != null && now.isBefore(last.plus(settings.resendCooldown()))) {
                result[0] = Math.max(1, Duration.between(now, last.plus(settings.resendCooldown())).toSeconds());
            } else if (q.size() >= settings.maxPerMobilePerHour()) {
                result[0] = -HOUR.toSeconds();
            } else {
                q.addLast(now);
            }
            return q.isEmpty() ? null : q;
        });
        return result[0];
    }

    /** True when a result of {@link #tryReserveCode} means the hourly cap, not the cool-down. */
    public static boolean isHourlyCap(long result) {
        return result < 0;
    }

    /** Drops expired entries. Called by the clean-up job every few minutes so memory stays small. */
    public void evictExpired() {
        Instant now = clock.instant();
        for (Map<String, Deque<Instant>> map : List.of(ipRequests, ipFailures, userCodes)) {
            for (String k : map.keySet()) {
                map.computeIfPresent(k, (key, q) -> {
                    prune(q, now);
                    return q.isEmpty() ? null : q;
                });
            }
        }
    }

    /** Forgets all counts. */
    public void clear() {
        ipRequests.clear();
        ipFailures.clear();
        userCodes.clear();
    }

    /** Keeps only the last hour. The queue is capped so one busy IP cannot use unlimited memory. */
    private static void prune(Deque<Instant> q, Instant now) {
        Instant cutoff = now.minus(HOUR);
        while (!q.isEmpty() && !q.peekFirst().isAfter(cutoff)) {
            q.pollFirst();
        }
        while (q.size() > 1000) {
            q.pollFirst();
        }
    }

    private static String key(String ip) {
        return ip == null ? "unknown" : ip;
    }
}
