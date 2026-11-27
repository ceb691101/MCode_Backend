package com.mcode.security;

import java.time.Clock;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;

import com.mcode.common.ApiException;
import com.mcode.config.SecurityProperties;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Caps report calls per user per minute, to stop a logged-in account from scraping the whole
 * material database with a script. Kept in memory per server; that is enough for this purpose
 * (see LoginRateLimiter for the login limits).
 */
@Component
public class ReportRateLimiter implements HandlerInterceptor {

    private final Map<String, Window> windows = new ConcurrentHashMap<>();
    private final int limit;
    private final Clock clock;

    public ReportRateLimiter(SecurityProperties properties, Clock clock) {
        this.limit = properties.reportRequestsPerMinute();
        this.clock = clock;
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) {
        String userId = CurrentSession.get().user().userId();
        long minute = clock.millis() / 60_000L;
        Window w = windows.compute(userId, (id, old) -> old == null || old.minute() != minute ? new Window(minute, 1) : old.increment());
        if (windows.size() > 10_000) {
            windows.entrySet().removeIf(e -> e.getValue().minute() != minute);
        }
        if (w.count() > limit) {
            long retry = 60 - (clock.millis() / 1000L) % 60;
            throw new ApiException(HttpStatus.TOO_MANY_REQUESTS, "Too many report requests. Wait a minute and try again.", retry);
        }
        return true;
    }

    private record Window(long minute, int count) {
        Window increment() {
            return new Window(minute, count + 1);
        }
    }
}
