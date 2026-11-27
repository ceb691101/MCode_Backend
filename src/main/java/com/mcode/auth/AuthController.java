package com.mcode.auth;

import java.time.Instant;

import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.web.csrf.CsrfTokenRepository;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.mcode.audit.AuditEvent;
import com.mcode.audit.AuditLog;
import com.mcode.common.ApiException;
import com.mcode.security.ClientIpResolver;
import com.mcode.security.CurrentSession;
import com.mcode.security.SessionCookie;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Login flow:
 * <ol>
 *   <li>GET  /api/auth/csrf          - issues the XSRF-TOKEN cookie (called when the app loads and after login)</li>
 *   <li>POST /api/auth/otp/request   - {nic} -> {challengeId, ...}; an SMS is sent to the mobile on record if the NIC is registered.
 *       challengeId is REPORT_OTP.ID as a string (JavaScript numbers cannot hold 19 digits exactly)</li>
 *   <li>POST /api/auth/otp/verify    - {challengeId, code} -> session cookie</li>
 *   <li>GET  /api/auth/me            - who is logged in</li>
 *   <li>POST /api/auth/logout        - ends the session</li>
 * </ol>
 */
@RestController
@RequestMapping(path = "/api/auth", produces = MediaType.APPLICATION_JSON_VALUE)
public class AuthController {

    private final OtpService otpService;
    private final SessionService sessionService;
    private final SessionCookie sessionCookie;
    private final CsrfTokenRepository csrfTokenRepository;
    private final ClientIpResolver ipResolver;
    private final AuditLog audit;

    public AuthController(OtpService otpService, SessionService sessionService, SessionCookie sessionCookie,
                          CsrfTokenRepository csrfTokenRepository, ClientIpResolver ipResolver, AuditLog audit) {
        this.otpService = otpService;
        this.sessionService = sessionService;
        this.sessionCookie = sessionCookie;
        this.csrfTokenRepository = csrfTokenRepository;
        this.ipResolver = ipResolver;
        this.audit = audit;
    }

    @GetMapping("/csrf")
    public ResponseEntity<Void> csrf() {
        return ResponseEntity.noContent().build();
    }

    public record OtpRequestBody(String nic) {
    }

    public record OtpRequestResponse(String challengeId, long expiresInSeconds, long resendAfterSeconds, String message) {
    }

    @PostMapping(path = "/otp/request", consumes = MediaType.APPLICATION_JSON_VALUE)
    public OtpRequestResponse requestOtp(@RequestBody OtpRequestBody body, HttpServletRequest request) {
        String nic = body == null ? null : body.nic();
        if (nic == null || nic.length() > 20) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Enter your NIC number, such as 199012345678 or 901234567V.");
        }
        OtpService.OtpRequestResult r = otpService.requestOtp(nic, ipResolver.resolve(request));
        return new OtpRequestResponse(r.challengeId(), r.expiresInSeconds(), r.resendAfterSeconds(),
                "If this NIC number is registered for MCode, a login code has been sent by SMS to the mobile number on record.");
    }

    public record OtpVerifyBody(String challengeId, String code) {
    }

    /** userId is REP_ROLE_NEW.EPF_NO, name is REP_ROLE_NEW.ROLENAME. */
    public record UserResponse(String userId, String name, String maskedMobile, Instant sessionExpiresAt) {
    }

    @PostMapping(path = "/otp/verify", consumes = MediaType.APPLICATION_JSON_VALUE)
    public UserResponse verifyOtp(@RequestBody OtpVerifyBody body, HttpServletRequest request, HttpServletResponse response) {
        if (body == null || body.challengeId() == null || body.code() == null
                || body.challengeId().length() > 40 || body.code().length() > 10) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Enter the code from the SMS.");
        }
        OtpService.VerifyResult result = otpService.verifyOtp(body.challengeId().trim(), body.code().trim(),
                ipResolver.resolve(request));
        sessionCookie.write(request, response, result.sessionToken());
        // New CSRF token after login: a token obtained before login cannot be used afterwards.
        csrfTokenRepository.saveToken(null, request, response);
        ExtUser u = result.user();
        return new UserResponse(u.userId(), u.name(), MobileNumber.maskLocal(u.mobileNo()), null);
    }

    @GetMapping("/me")
    public UserResponse me() {
        SessionService.AuthenticatedSession s = CurrentSession.get();
        ExtUser u = s.user();
        return new UserResponse(u.userId(), u.name(), MobileNumber.maskLocal(u.mobileNo()), s.expiresAt());
    }

    @PostMapping("/logout")
    public ResponseEntity<Void> logout(HttpServletRequest request, HttpServletResponse response) {
        SessionService.AuthenticatedSession s = CurrentSession.get();
        sessionService.logout(s.sessionKey());
        sessionCookie.clear(request, response);
        audit.record(AuditEvent.LOGOUT, AuditEvent.SUCCESS, s.user().userId(), s.user().mobileNo(), ipResolver.resolve(request), null);
        return ResponseEntity.noContent().build();
    }
}
