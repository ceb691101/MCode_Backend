package com.mcode.auth;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

import com.mcode.config.DataSourceConfig;

/**
 * SQL for users (REP_ROLE_NEW, read only) and one-time codes (REPORT_OTP).
 *
 * <h2>REP_ROLE_NEW</h2>
 * The same table MIS uses for internal staff. Only rows with MCOMPANY = 'EXT' are ever
 * accepted here, so an internal staff row can never be used to log in to MCode.
 * Users log in with their NIC number, which is their EPF_NO (external users' EPF_NO holds their NIC);
 * the code goes to their MOBILE_NO.
 * A user can have several rows (the key is EPF_NO + USERTYPE); they count as one user.
 * MOBILE_NO may hold 94771234567 or 0771234567.
 * This class never writes to REP_ROLE_NEW.
 *
 * <h2>REPORT_OTP</h2>
 * <ul>
 *   <li>ID: random positive number, sent to the browser and sent back with the code</li>
 *   <li>OTP_CODE: HMAC-SHA256 of the code (64 hex characters), never the code itself</li>
 *   <li>NO_OF_ATTEND: wrong-or-right attempts used so far</li>
 *   <li>IS_USED: {@link #PENDING} 0, {@link #USED} 1, {@link #LOCKED} 2, {@link #REPLACED} 3</li>
 *   <li>TELNO: 947XXXXXXXX, EPFNO: REP_ROLE_NEW.EPF_NO, REQUEST_IP: client IP</li>
 * </ul>
 * Every check that must not race (attempt counting, single use) is one conditional UPDATE,
 * so two parallel requests can never both succeed.
 */
@Repository
public class AuthRepository {

    public static final int PENDING = 0;
    public static final int USED = 1;
    public static final int LOCKED = 2;
    public static final int REPLACED = 3;

    private static final Logger log = LoggerFactory.getLogger(AuthRepository.class);

    private final JdbcTemplate jdbc;

    public AuthRepository(@Qualifier(DataSourceConfig.AUTH) JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    // ---------------------------------------------------------------- users (REP_ROLE_NEW, read only)

    private record UserRow(String userId, String nic, String name, String mobileMin, String mobileMax) {
    }

    private static final String USER_COLUMNS = """
            SELECT TRIM(EPF_NO) AS USER_ID, MAX(UPPER(TRIM(EPF_NO))) AS NIC, MAX(TRIM(ROLENAME)) AS USER_NAME,
                   MIN(TRIM(MOBILE_NO)) AS MOBILE_MIN, MAX(TRIM(MOBILE_NO)) AS MOBILE_MAX
              FROM REP_ROLE_NEW
            """;

    private static final org.springframework.jdbc.core.RowMapper<UserRow> USER_ROW = (rs, i) -> new UserRow(
            rs.getString("USER_ID"), rs.getString("NIC"), trim(rs.getString("USER_NAME")),
            rs.getString("MOBILE_MIN"), rs.getString("MOBILE_MAX"));

    /**
     * The external user with this NIC number (kept in REP_ROLE_NEW.EPF_NO). Nobody can log in with the NIC when:
     * it matches more than one EPF_NO (e.g. '881234567v' and '881234567V'), the user's rows hold different mobile numbers,
     * or the mobile number is missing or not a valid Sri Lankan mobile number.
     */
    public Optional<ExtUser> findExternalUserByNic(String nic) {
        List<UserRow> rows = jdbc.query(USER_COLUMNS + """
                 WHERE UPPER(TRIM(EPF_NO)) = ? AND UPPER(TRIM(MCOMPANY)) = ?
                 GROUP BY TRIM(EPF_NO)""", USER_ROW, nic, ExtUser.EXTERNAL_COMPANY);
        if (rows.size() > 1) {
            log.warn("NIC {} belongs to {} external users in REP_ROLE_NEW; login refused until fixed", NicNumber.mask(nic), rows.size());
            return Optional.empty();
        }
        return rows.stream().findFirst().flatMap(r -> toUser(r, "NIC " + NicNumber.mask(nic)));
    }

    /**
     * The user, if they are still external and still have this mobile number. Checked on every
     * request, so removing the row, changing MCOMPANY, EPF_NO or MOBILE_NO ends their session.
     */
    public Optional<ExtUser> findExternalUser(String userId, String mobileNo) {
        List<UserRow> rows = jdbc.query(USER_COLUMNS + """
                 WHERE TRIM(EPF_NO) = ? AND UPPER(TRIM(MCOMPANY)) = ?
                 GROUP BY TRIM(EPF_NO)""", USER_ROW, userId, ExtUser.EXTERNAL_COMPANY);
        return rows.stream().findFirst()
                .flatMap(r -> toUser(r, "user " + userId))
                .filter(u -> u.mobileNo().equals(mobileNo));
    }

    /** One usable mobile number for the user, or empty (with a warning for the administrators). */
    private static Optional<ExtUser> toUser(UserRow r, String who) {
        Optional<String> min = MobileNumber.normalise(r.mobileMin());
        Optional<String> max = MobileNumber.normalise(r.mobileMax());
        if (min.isEmpty() || max.isEmpty()) {
            log.warn("{} has no valid MOBILE_NO in REP_ROLE_NEW; login refused until fixed", who);
            return Optional.empty();
        }
        if (!min.get().equals(max.get())) {
            log.warn("{} has different MOBILE_NO values in REP_ROLE_NEW; login refused until fixed", who);
            return Optional.empty();
        }
        if (r.nic() == null || NicNumber.normalise(r.nic()).isEmpty()) {
            log.warn("{} has no valid NIC in REP_ROLE_NEW.EPF_NO; login refused until fixed", who);
            return Optional.empty();
        }
        return Optional.of(new ExtUser(r.userId(), r.nic(), min.get(), r.name()));
    }

    // ---------------------------------------------------------------- REPORT_OTP

    /** Any code still waiting for this user is cancelled when a new one is sent. Only the newest code works. */
    public void replacePendingOtps(String userId) {
        jdbc.update("UPDATE REPORT_OTP SET IS_USED = ? WHERE EPFNO = ? AND IS_USED = ?", REPLACED, userId, PENDING);
    }

    public void insertOtp(long id, String userId, String mobileNo, String otpHash, Instant createdAt, Instant expiresAt,
                          String requestIp) {
        jdbc.update("""
                INSERT INTO REPORT_OTP (ID, OTP_CODE, CREATED_AT, EXPIRES_AT, NO_OF_ATTEND, REQUEST_IP, IS_USED, TELNO, EPFNO)
                VALUES (?, ?, ?, ?, 0, ?, ?, ?, ?)""",
                id, otpHash, ts(createdAt), ts(expiresAt), requestIp, PENDING, mobileNo, userId);
    }

    /**
     * Uses up one attempt. Returns false when the code does not exist, is not pending, has
     * expired, or has no attempts left. The attempt is counted before the code is compared.
     */
    public boolean consumeAttempt(long id, Instant now, int maxAttempts) {
        int rows = jdbc.update("""
                UPDATE REPORT_OTP SET NO_OF_ATTEND = NO_OF_ATTEND + 1
                 WHERE ID = ? AND IS_USED = ? AND EXPIRES_AT > ? AND NO_OF_ATTEND < ?""",
                id, PENDING, ts(now), maxAttempts);
        return rows == 1;
    }

    public Optional<OtpRow> findPendingOtp(long id) {
        List<OtpRow> rows = jdbc.query("""
                SELECT ID, EPFNO, TELNO, OTP_CODE, NO_OF_ATTEND FROM REPORT_OTP
                 WHERE ID = ? AND IS_USED = ?""",
                (rs, i) -> new OtpRow(rs.getLong("ID"), trim(rs.getString("EPFNO")), trim(rs.getString("TELNO")),
                        rs.getString("OTP_CODE"), rs.getInt("NO_OF_ATTEND")),
                id, PENDING);
        return rows.stream().findFirst();
    }

    /** Single use: only one caller can move a pending code to used. */
    public boolean markOtpUsed(long id) {
        return jdbc.update("UPDATE REPORT_OTP SET IS_USED = ? WHERE ID = ? AND IS_USED = ?", USED, id, PENDING) == 1;
    }

    public void markOtpLocked(long id) {
        jdbc.update("UPDATE REPORT_OTP SET IS_USED = ? WHERE ID = ? AND IS_USED = ?", LOCKED, id, PENDING);
    }

    public record OtpRow(long id, String userId, String mobileNo, String otpHash, int attempts) {
    }

    // ---------------------------------------------------------------- housekeeping

    public int deleteOtpsCreatedBefore(Instant cutoff) {
        return jdbc.update("DELETE FROM REPORT_OTP WHERE CREATED_AT < ?", ts(cutoff));
    }

    private static Timestamp ts(Instant instant) {
        return Timestamp.from(instant);
    }

    private static String trim(String s) {
        return s == null ? null : s.trim();
    }
}
