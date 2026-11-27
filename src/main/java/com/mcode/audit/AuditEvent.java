package com.mcode.audit;

/** Event types and outcomes written to the audit log (see AuditLog). Keep names stable: log searches rely on them. */
public final class AuditEvent {

    private AuditEvent() {
    }

    public static final String OTP_REQUEST = "OTP_REQUEST";
    public static final String OTP_VERIFY = "OTP_VERIFY";
    public static final String LOGOUT = "LOGOUT";
    public static final String REPORT_VIEW = "REPORT_VIEW";

    // Outcomes
    public static final String SENT = "SENT";
    public static final String UNKNOWN_USER = "UNKNOWN_USER";
    public static final String INVALID_INPUT = "INVALID_INPUT";
    public static final String RATE_LIMITED = "RATE_LIMITED";
    public static final String SUCCESS = "SUCCESS";
    public static final String FAIL = "FAIL";
}
