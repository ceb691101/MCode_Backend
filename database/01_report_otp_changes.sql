-- =============================================================================
-- MCode - changes to PRODMIS.REPORT_OTP (run once, as PRODMIS)
-- =============================================================================
-- The table as created cannot hold what the app stores in two columns:
--   OTP_CODE   VARCHAR2(6)  -> VARCHAR2(64)
--              The app stores HMAC-SHA256 of the code (64 hex characters), never the
--              code itself. Anyone who can read the table (DBAs, other apps, backups)
--              then cannot use a waiting code to log in as someone else.
--   REQUEST_IP NUMBER(1)    -> VARCHAR2(45)
--              NUMBER(1) holds one digit; an IP address needs up to 45 characters (IPv6).
-- Both columns are empty in a new table, so the change is instant and safe.
-- =============================================================================
ALTER TABLE REPORT_OTP MODIFY (OTP_CODE VARCHAR2(64), REQUEST_IP VARCHAR2(45));

-- Optional, recommended once the table grows: the app updates pending codes by EPFNO.
-- CREATE INDEX IX_REPORT_OTP_EPFNO ON REPORT_OTP (EPFNO, IS_USED) TABLESPACE PRODMIS;

-- Only if you ran the earlier script 01_tables.sql: those tables are no longer used.
-- DROP TABLE EXT_OTP_CHALLENGE PURGE;
-- DROP TABLE EXT_SESSION PURGE;
-- DROP TABLE EXT_AUDIT_LOG PURGE;
