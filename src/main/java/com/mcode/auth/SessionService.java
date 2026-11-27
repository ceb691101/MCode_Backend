package com.mcode.auth;

import java.time.Clock;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

import org.springframework.stereotype.Service;

import com.mcode.config.SecurityProperties;
import com.mcode.security.CryptoUtil;

/**
 * Server-side sessions kept in memory (there is no session table).
 * <ul>
 *   <li>The browser gets a 256-bit random token in an HttpOnly cookie that page scripts cannot read.
 *       Nothing is put in localStorage (MIS keeps user data there).</li>
 *   <li>Only the SHA-256 of the token is kept, so a heap dump cannot be used to log in.</li>
 *   <li>A session ends after {@code idle-timeout} without requests (15 minutes), after
 *       {@code absolute-timeout} (8 hours) even when active, on logout, on a new login by the same user,
 *       or as soon as the user's REP_ROLE_NEW row stops matching (row removed, MCOMPANY no longer
 *       'EXT', EPF_NO or MOBILE_NO changed). The row is checked on every request.</li>
 *   <li>A server restart or redeploy ends every session; users simply log in again.</li>
 * </ul>
 * Sessions live on one server. With several WildFly servers behind a load balancer, sticky sessions are needed.
 */
@Service
public class SessionService {

    private final Map<String, SessionEntry> sessions = new ConcurrentHashMap<>();
    private final AuthRepository repository;
    private final Clock clock;
    private final SecurityProperties.Session settings;

    public SessionService(AuthRepository repository, Clock clock, SecurityProperties properties) {
        this.repository = repository;
        this.clock = clock;
        this.settings = properties.session();
    }

    /** Creates a session and returns the raw token for the cookie. */
    public String createSession(ExtUser user, Instant now) {
        if (settings.singleSessionPerUser()) {
            sessions.values().removeIf(s -> s.userId.equals(user.userId()));
        }
        String token = CryptoUtil.randomToken();
        sessions.put(CryptoUtil.sha256Hex(token),
                new SessionEntry(user.userId(), user.nic(), user.mobileNo(), now.plus(settings.absoluteTimeout()), now));
        return token;
    }

    /** The session for a cookie token, or empty if it is missing, expired, ended or the user is no longer allowed. */
    public Optional<AuthenticatedSession> authenticate(String token) {
        if (token == null || token.length() != 43 || !token.matches("^[A-Za-z0-9_-]+$")) {
            return Optional.empty();
        }
        String key = CryptoUtil.sha256Hex(token);
        SessionEntry s = sessions.get(key);
        if (s == null) {
            return Optional.empty();
        }
        Instant now = clock.instant();
        if (isExpired(s, now)) {
            sessions.remove(key, s);
            return Optional.empty();
        }
        Optional<ExtUser> user = repository.findExternalUser(s.userId, s.mobileNo).filter(u -> u.nic().equals(s.nic));
        if (user.isEmpty()) {
            sessions.remove(key, s);
            return Optional.empty();
        }
        s.lastSeenAt = now;
        return Optional.of(new AuthenticatedSession(key, user.get(), s.expiresAt));
    }

    public void logout(String sessionKey) {
        sessions.remove(sessionKey);
    }

    /** Removes expired sessions so memory does not grow. Called by the clean-up job. */
    public int evictExpired() {
        Instant now = clock.instant();
        int before = sessions.size();
        sessions.values().removeIf(s -> isExpired(s, now));
        return before - sessions.size();
    }

    /** Ends every session at once (everyone must log in again). */
    public void endAllSessions() {
        sessions.clear();
    }

    public int activeSessionCount() {
        return sessions.size();
    }

    private boolean isExpired(SessionEntry s, Instant now) {
        return !now.isBefore(s.expiresAt) || !now.isBefore(s.lastSeenAt.plus(settings.idleTimeout()));
    }

    private static final class SessionEntry {
        final String userId;
        final String nic;
        final String mobileNo;
        final Instant expiresAt;
        volatile Instant lastSeenAt;

        SessionEntry(String userId, String nic, String mobileNo, Instant expiresAt, Instant lastSeenAt) {
            this.userId = userId;
            this.nic = nic;
            this.mobileNo = mobileNo;
            this.expiresAt = expiresAt;
            this.lastSeenAt = lastSeenAt;
        }
    }

    /**
     * The principal stored in Spring Security's context for the current request.
     * {@code sessionKey} is the SHA-256 of the token, never the token itself.
     */
    public record AuthenticatedSession(String sessionKey, ExtUser user, Instant expiresAt) {
    }
}
