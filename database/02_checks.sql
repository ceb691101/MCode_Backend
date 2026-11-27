-- =============================================================================
-- MCode - checks (read only). Run as PRODMIS (the java:/HQOracle account).
-- Each query should return NO rows, except 1.
-- =============================================================================

-- 1. REPORT_OTP column sizes. Expect OTP_CODE VARCHAR2 64 and REQUEST_IP VARCHAR2 45
--    (if not, run 01_report_otp_changes.sql)
SELECT COLUMN_NAME, DATA_TYPE, DATA_LENGTH FROM USER_TAB_COLUMNS
 WHERE TABLE_NAME = 'REPORT_OTP' AND COLUMN_NAME IN ('OTP_CODE', 'REQUEST_IP');

-- 2. External users whose mobile is not 94XXXXXXXXX or 07XXXXXXXX (they cannot log in)
SELECT EPF_NO, USERTYPE, ROLENAME, MOBILE_NO FROM REP_ROLE_NEW
 WHERE UPPER(TRIM(MCOMPANY)) = 'EXT'
   AND (MOBILE_NO IS NULL OR NOT REGEXP_LIKE(TRIM(MOBILE_NO), '^(947[0-9]{8}|07[0-9]{8})$'));

-- 3. Mobile numbers shared by more than one external user (none of them can log in)
SELECT CASE WHEN TRIM(MOBILE_NO) LIKE '0%' THEN '94' || SUBSTR(TRIM(MOBILE_NO), 2) ELSE TRIM(MOBILE_NO) END AS MOBILE,
       COUNT(DISTINCT TRIM(EPF_NO)) AS USERS
  FROM REP_ROLE_NEW
 WHERE UPPER(TRIM(MCOMPANY)) = 'EXT' AND MOBILE_NO IS NOT NULL
 GROUP BY CASE WHEN TRIM(MOBILE_NO) LIKE '0%' THEN '94' || SUBSTR(TRIM(MOBILE_NO), 2) ELSE TRIM(MOBILE_NO) END
HAVING COUNT(DISTINCT TRIM(EPF_NO)) > 1;

-- 3b. External users whose EPF_NO is not a valid NIC (they cannot log in: users log in with their NIC, kept in EPF_NO)
SELECT EPF_NO, USERTYPE, ROLENAME FROM REP_ROLE_NEW
 WHERE UPPER(TRIM(MCOMPANY)) = 'EXT'
   AND NOT REGEXP_LIKE(UPPER(TRIM(EPF_NO)), '^([0-9]{9}[VX]|[0-9]{12})$');

-- 3c. The same NIC stored with different case (e.g. 881234567v and 881234567V): none of them can log in
SELECT UPPER(TRIM(EPF_NO)) AS NIC, COUNT(DISTINCT TRIM(EPF_NO)) AS USERS FROM REP_ROLE_NEW
 WHERE UPPER(TRIM(MCOMPANY)) = 'EXT'
 GROUP BY UPPER(TRIM(EPF_NO))
HAVING COUNT(DISTINCT TRIM(EPF_NO)) > 1;

-- 3d. External users whose rows hold different mobile numbers (they cannot log in)
SELECT TRIM(EPF_NO) AS EPF_NO, COUNT(DISTINCT TRIM(MOBILE_NO)) AS MOBILES FROM REP_ROLE_NEW
 WHERE UPPER(TRIM(MCOMPANY)) = 'EXT'
 GROUP BY TRIM(EPF_NO)
HAVING COUNT(DISTINCT TRIM(MOBILE_NO)) > 1;

-- 4. External EPF_NO values that clash with an internal staff member.
--    MIS finds users by EPF_NO with leading zeros removed (SystemController.get-employee),
--    so '001234' and '1234' are the same person to MIS.
SELECT e.EPF_NO AS EXTERNAL_EPF, i.EPF_NO AS INTERNAL_EPF, i.MCOMPANY AS INTERNAL_MCOMPANY
  FROM REP_ROLE_NEW e
  JOIN REP_ROLE_NEW i ON LTRIM(TRIM(i.EPF_NO), '0') = LTRIM(TRIM(e.EPF_NO), '0')
 WHERE UPPER(TRIM(e.MCOMPANY)) = 'EXT'
   AND UPPER(TRIM(NVL(i.MCOMPANY, '-'))) <> 'EXT';

-- 5. External users whose ROLEID gives them MIS reports (REP_ROLES_REP_NEW).
--    External rows should have a ROLEID with no MIS reports, or none at all.
SELECT DISTINCT r.EPF_NO, r.ROLEID
  FROM REP_ROLE_NEW r
  JOIN REP_ROLES_REP_NEW p ON UPPER(TRIM(p.ROLEID)) = UPPER(TRIM(r.ROLEID))
 WHERE UPPER(TRIM(r.MCOMPANY)) = 'EXT';
