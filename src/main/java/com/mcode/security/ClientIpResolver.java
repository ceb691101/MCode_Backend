package com.mcode.security;

import java.util.Set;

import org.springframework.stereotype.Component;

import com.mcode.config.SecurityProperties;

import jakarta.servlet.http.HttpServletRequest;

/**
 * Works out the real client IP, used for rate limits and the audit log.
 * <p>
 * {@code X-Forwarded-For} is only trusted when the request comes directly from a configured
 * reverse proxy ({@code mcode.security.trusted-proxies}). Otherwise anyone could send a fake
 * header and get a fresh rate-limit allowance on every request. When trusted, the right-most
 * address is used: that is the one the proxy itself added, so the client cannot forge it.
 */
@Component
public class ClientIpResolver {

    private static final int MAX_LENGTH = 45;

    private final Set<String> trustedProxies;

    public ClientIpResolver(SecurityProperties properties) {
        this.trustedProxies = Set.copyOf(properties.trustedProxies());
    }

    public String resolve(HttpServletRequest request) {
        String remote = request.getRemoteAddr();
        if (remote != null && trustedProxies.contains(remote)) {
            String forwarded = request.getHeader("X-Forwarded-For");
            if (forwarded != null && !forwarded.isBlank()) {
                String[] parts = forwarded.split(",");
                String last = parts[parts.length - 1].trim();
                if (!last.isEmpty() && last.length() <= MAX_LENGTH && last.matches("[0-9A-Fa-f:.]+")) {
                    return last;
                }
            }
        }
        if (remote == null) {
            return "unknown";
        }
        return remote.length() > MAX_LENGTH ? remote.substring(0, MAX_LENGTH) : remote;
    }
}
