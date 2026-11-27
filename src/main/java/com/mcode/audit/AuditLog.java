package com.mcode.audit;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import com.mcode.auth.MobileNumber;

/**
 * Security audit trail, written to the server log (not the database).
 * <p>
 * Everything goes to the log category {@value #CATEGORY}. On WildFly,
 * {@code wildfly/mcode-logging.cli} sends that category to its own daily file,
 * {@code standalone/log/mcode-audit.log}, kept apart from the normal server log.
 * <p>
 * One line per event, as key=value pairs so the file can be searched with grep / findstr:
 * <pre>event=OTP_VERIFY outcome=SUCCESS user=X00123 mobile=9477*****67 ip=203.0.113.10 detail="-"</pre>
 * Mobile numbers are masked. OTP codes and session tokens are never logged.
 * Values are cleaned of line breaks and control characters, so a crafted value cannot add fake lines.
 */
@Component
public class AuditLog {

    public static final String CATEGORY = "mcode.audit";
    private static final Logger audit = LoggerFactory.getLogger(CATEGORY);
    private static final int MAX_VALUE = 200;

    public void record(String eventType, String outcome, String userId, String mobileNo, String clientIp, String detail) {
        audit.info("event={} outcome={} user={} mobile={} ip={} detail=\"{}\"",
                clean(eventType), clean(outcome), clean(userId),
                mobileNo == null ? "-" : MobileNumber.mask(mobileNo), clean(clientIp), clean(detail).replace('"', '\''));
    }

    static String clean(String value) {
        if (value == null || value.isBlank()) {
            return "-";
        }
        String s = value.length() > MAX_VALUE ? value.substring(0, MAX_VALUE) : value;
        StringBuilder out = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            out.append(Character.isISOControl(c) ? '_' : c);
        }
        return out.toString();
    }
}
