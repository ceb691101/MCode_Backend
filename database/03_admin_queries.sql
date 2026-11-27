-- =============================================================================
-- MCode - admin queries. Run as PRODMIS.
-- =============================================================================
-- Users are managed in REP_ROLE_NEW:
--   can log in     MCOMPANY = 'EXT', NIC in EPF_NO (901234567V; 12-digit NICs need EPF_NO wider than 10),
--                  and MOBILE_NO = '94XXXXXXXXX' (or '07XXXXXXXX'); the login code goes to MOBILE_NO
--   cannot log in  any other MCOMPANY (internal staff rows are never accepted)
-- To stop a user: delete their row(s), or change MCOMPANY, e.g. to 'EXTOFF' (MCOMPANY is CHAR(6)).
-- Changing EPF_NO or MOBILE_NO also ends their open session.
-- Their open session ends on their next request (the row is checked every time).
--
-- Sessions are in server memory, and the audit trail (logins, logouts, report views,
-- rate limits) is in the WildFly file standalone/log/mcode-audit.log.
-- =============================================================================

-- External users
SELECT EPF_NO, MCOMPANY, USERTYPE, ROLENAME, MOBILE_NO, ADD_USER, ADD_DATE, UPDATE_USER, UPDATE_DATE
  FROM REP_ROLE_NEW
 WHERE UPPER(TRIM(MCOMPANY)) = 'EXT'
 ORDER BY EPF_NO;

-- Codes sent in the last day (IS_USED: 0 waiting, 1 used, 2 locked, 3 replaced)
SELECT ID, EPFNO, TELNO, CREATED_AT, EXPIRES_AT, NO_OF_ATTEND, IS_USED, REQUEST_IP
  FROM REPORT_OTP
 WHERE CREATED_AT > SYSTIMESTAMP - INTERVAL '1' DAY
 ORDER BY CREATED_AT DESC;

-- Codes locked after too many wrong attempts, last 7 days (possible guessing)
SELECT EPFNO, REQUEST_IP, COUNT(*) AS LOCKED_CODES
  FROM REPORT_OTP
 WHERE IS_USED = 2
   AND CREATED_AT > SYSTIMESTAMP - INTERVAL '7' DAY
 GROUP BY EPFNO, REQUEST_IP
 ORDER BY LOCKED_CODES DESC;
