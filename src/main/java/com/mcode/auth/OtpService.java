package com.mcode.auth;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.regex.Pattern;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

import com.mcode.audit.AuditEvent;
import com.mcode.audit.AuditLog;
import com.mcode.common.ApiException;
import com.mcode.config.SecurityProperties;
import com.mcode.security.CryptoUtil;
import com.mcode.security.LoginRateLimiter;
import com.mcode.sms.OtpSmsDispatcher;

/**
 * NIC number + SMS OTP login. Users are REP_ROLE_NEW rows with MCOMPANY = 'EXT' (NIC in EPF_NO);
 * the code goes to their MOBILE_NO. Codes are in REPORT_OTP.
 *
 * <h2>Requesting an OTP</h2>
 * The reply is the same whether or not the NIC is registered (same body, same timing,
 * same rate limits), so the login page cannot be used to find out who is registered.
 * Limits: per IP per hour, a cool-down between codes for the same NIC, and a cap per NIC per hour.
 *
 * <h2>Verifying an OTP</h2>
 * The browser sends back the code id it received (REPORT_OTP.ID) plus the code. The attempt is
 * counted first in a single conditional UPDATE, then the code is compared in constant time. After
 * {@code max-attempts} wrong codes the code is locked and a new one is needed.
 */
@Service
public class OtpService {

    private static final Logger log = LoggerFactory.getLogger(OtpService.class);
    /** REPORT_OTP.ID as sent to the browser: a positive number of up to 19 digits. */
    private static final Pattern ID_PATTERN = Pattern.compile("^[1-9][0-9]{0,18}$");
    private static final Duration HOUR = Duration.ofHours(1);

    static final String INVALID_CODE_MESSAGE = "That code is not valid or has expired. Check the SMS and try again, or request a new code.";
    static final String TOO_MANY_MESSAGE = "Too many attempts. Wait a while and try again.";

    private final AuthRepository repository;
    private final AuditLog audit;
    private final LoginRateLimiter limiter;
    private final OtpSmsDispatcher smsDispatcher;
    private final SessionService sessionService;
    private final TransactionTemplate tx;
    private final Clock clock;
    private final SecurityProperties.Otp settings;
    private final byte[] pepper;

    public OtpService(AuthRepository repository, AuditLog audit, LoginRateLimiter limiter, OtpSmsDispatcher smsDispatcher,
                      SessionService sessionService, TransactionTemplate tx, Clock clock, SecurityProperties properties) {
        this.repository = repository;
        this.audit = audit;
        this.limiter = limiter;
        this.smsDispatcher = smsDispatcher;
        this.sessionService = sessionService;
        this.tx = tx;
        this.clock = clock;
        this.settings = properties.otp();
        this.pepper = properties.otpPepper().getBytes(StandardCharsets.UTF_8);
    }

    // ===================================================================== request

    public record OtpRequestResult(String challengeId, long expiresInSeconds, long resendAfterSeconds) {
    }

    /**
     * Sends a login code to the mobile number on record for this NIC (REP_ROLE_NEW.EPF_NO).
     * The reply never contains the mobile number: anyone can type any NIC, so showing even a masked
     * number would reveal who is registered and part of their phone number.
     */
    public OtpRequestResult requestOtp(String rawNic, String clientIp) {
        if (!limiter.allowOtpRequestFromIp(clientIp)) {
            audit.record(AuditEvent.OTP_REQUEST, AuditEvent.RATE_LIMITED, null, null, clientIp, "ip hourly limit");
            throw new ApiException(HttpStatus.TOO_MANY_REQUESTS, TOO_MANY_MESSAGE, HOUR.toSeconds());
        }

        Optional<String> normalised = NicNumber.normalise(rawNic);
        if (normalised.isEmpty()) {
            audit.record(AuditEvent.OTP_REQUEST, AuditEvent.INVALID_INPUT, null, null, clientIp, "invalid NIC format");
            throw new ApiException(HttpStatus.BAD_REQUEST, "Enter your NIC number, such as 199012345678 or 901234567V.");
        }
        String nic = normalised.get();
        String nicForLog = "nic " + NicNumber.mask(nic);

        // Same limits for every NIC, registered or not, checked before the user table is read.
        long wait = limiter.tryReserveCode("nic:" + nic);
        if (wait != 0) {
            audit.record(AuditEvent.OTP_REQUEST, AuditEvent.RATE_LIMITED, null, null, clientIp,
                    nicForLog + "; " + (LoginRateLimiter.isHourlyCap(wait) ? "hourly limit" : "resend cool-down"));
            if (LoginRateLimiter.isHourlyCap(wait)) {
                throw new ApiException(HttpStatus.TOO_MANY_REQUESTS,
                        "Too many codes were requested for this NIC. Try again in an hour.", -wait);
            }
            throw new ApiException(HttpStatus.TOO_MANY_REQUESTS,
                    "A code was sent recently. You can ask for another one in " + wait + " seconds.", wait);
        }

        long id = CryptoUtil.randomPositiveLong();
        Instant now = clock.instant();
        Issued issued = tx.execute(status -> {
            Optional<ExtUser> user = repository.findExternalUserByNic(nic);
            if (user.isEmpty()) {
                return null;
            }
            ExtUser u = user.get();
            String otp = CryptoUtil.randomDigits(settings.length());
            repository.replacePendingOtps(u.userId());
            repository.insertOtp(id, u.userId(), u.mobileNo(), hashOtp(id, otp), now, now.plus(settings.validity()), clientIp);
            return new Issued(u.userId(), u.mobileNo(), otp);
        });

        if (issued == null) {
            audit.record(AuditEvent.OTP_REQUEST, AuditEvent.UNKNOWN_USER, null, null, clientIp, nicForLog);
        } else {
            audit.record(AuditEvent.OTP_REQUEST, AuditEvent.SENT, issued.userId(), issued.mobileNo(), clientIp, nicForLog + "; otp id " + id);
            // Sent in the background: the reply takes the same time whether or not the NIC is registered.
            smsDispatcher.sendOtp(issued.mobileNo(), issued.code(), settings.validity());
        }
        // An unregistered NIC gets an id too (never stored), so the two replies look the same.
        return new OtpRequestResult(Long.toString(id), settings.validity().toSeconds(), settings.resendCooldown().toSeconds());
    }

    private record Issued(String userId, String mobileNo, String code) {
    }

    // ===================================================================== verify

    public record VerifyResult(ExtUser user, String sessionToken) {
    }

    public VerifyResult verifyOtp(String challengeId, String code, String clientIp) {
        Instant now = clock.instant();

        if (!limiter.allowVerifyFromIp(clientIp)) {
            audit.record(AuditEvent.OTP_VERIFY, AuditEvent.RATE_LIMITED, null, null, clientIp, "ip failed-verify limit");
            throw new ApiException(HttpStatus.TOO_MANY_REQUESTS, TOO_MANY_MESSAGE, HOUR.toSeconds());
        }

        Long id = parseId(challengeId);
        if (id == null || code == null || !code.matches("^\\d{" + settings.length() + "}$")) {
            fail(clientIp, null, "malformed input");
            throw new ApiException(HttpStatus.UNAUTHORIZED, INVALID_CODE_MESSAGE);
        }

        // The transaction commits on every path (no exception is thrown inside it), so a used-up
        // attempt is never rolled back.
        Outcome outcome = tx.execute(status -> checkCode(id, code, now));

        switch (outcome.kind) {
            case SUCCESS -> {
                // Created after the transaction has committed, so the code is surely marked as used.
                String token = sessionService.createSession(outcome.user, now);
                audit.record(AuditEvent.OTP_VERIFY, AuditEvent.SUCCESS, outcome.userId, outcome.user.mobileNo(), clientIp, "otp id " + id);
                log.info("Login for user {}", outcome.userId);
                return new VerifyResult(outcome.user, token);
            }
            case LOCKED -> {
                fail(clientIp, outcome.userId, "wrong code; otp id " + id + " locked");
                throw new ApiException(HttpStatus.UNAUTHORIZED,
                        "That code is not correct and no attempts are left. Request a new code.");
            }
            case WRONG -> {
                fail(clientIp, outcome.userId, "wrong code; otp id " + id + "; attempts left " + outcome.attemptsLeft);
                throw new ApiException(HttpStatus.UNAUTHORIZED, "That code is not correct. "
                        + outcome.attemptsLeft + (outcome.attemptsLeft == 1 ? " attempt" : " attempts") + " left.");
            }
            default -> {
                fail(clientIp, outcome.userId, outcome.kind.name().toLowerCase() + "; otp id " + id);
                throw new ApiException(HttpStatus.UNAUTHORIZED, INVALID_CODE_MESSAGE);
            }
        }
    }

    private void fail(String clientIp, String userId, String detail) {
        limiter.recordFailedVerify(clientIp);
        audit.record(AuditEvent.OTP_VERIFY, AuditEvent.FAIL, userId, null, clientIp, detail);
    }

    private static Long parseId(String challengeId) {
        if (challengeId == null || !ID_PATTERN.matcher(challengeId).matches()) {
            return null;
        }
        try {
            return Long.parseLong(challengeId);
        } catch (NumberFormatException e) { // 19 digits above Long.MAX_VALUE
            return null;
        }
    }

    private Outcome checkCode(long id, String code, Instant now) {
        if (!repository.consumeAttempt(id, now, settings.maxAttempts())) {
            return new Outcome(Kind.NOT_PENDING_OR_EXPIRED, null);
        }
        AuthRepository.OtpRow otp = repository.findPendingOtp(id).orElse(null);
        if (otp == null) {
            return new Outcome(Kind.NOT_PENDING_OR_EXPIRED, null);
        }
        if (!CryptoUtil.constantTimeEquals(otp.otpHash(), hashOtp(id, code))) {
            int left = settings.maxAttempts() - otp.attempts();
            if (left <= 0) {
                repository.markOtpLocked(id);
                return new Outcome(Kind.LOCKED, otp.userId());
            }
            Outcome o = new Outcome(Kind.WRONG, otp.userId());
            o.attemptsLeft = left;
            return o;
        }
        if (!repository.markOtpUsed(id)) {
            return new Outcome(Kind.NOT_PENDING_OR_EXPIRED, otp.userId());
        }
        // Re-check the user: the row may have been changed or removed after the code was sent.
        Optional<ExtUser> user = repository.findExternalUser(otp.userId(), otp.mobileNo());
        if (user.isEmpty()) {
            return new Outcome(Kind.USER_NOT_ALLOWED, otp.userId());
        }
        Outcome o = new Outcome(Kind.SUCCESS, otp.userId());
        o.user = user.get();
        return o;
    }

    /**
     * HMAC-SHA256 with the server-side secret, bound to the code id: the same code under another
     * id gives a different hash, and someone who can read REPORT_OTP cannot work the code out.
     */
    String hashOtp(long id, String code) {
        return CryptoUtil.hmacSha256Hex(pepper, id + ":" + code);
    }

    private enum Kind { SUCCESS, WRONG, LOCKED, NOT_PENDING_OR_EXPIRED, USER_NOT_ALLOWED }

    private static final class Outcome {
        final Kind kind;
        final String userId;
        int attemptsLeft;
        ExtUser user;

        Outcome(Kind kind, String userId) {
            this.kind = kind;
            this.userId = userId;
        }
    }
}
