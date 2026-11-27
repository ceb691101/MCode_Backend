-- =============================================================================
-- REPORT_OTP as the app expects it (after 01_report_otp_changes.sql).
-- Reference for new environments; also used by the automated tests (H2).
-- In PRODMIS the table already exists: do not run this there.
-- =============================================================================
-- ID            random positive number, sent to the browser with the code request
-- OTP_CODE      HMAC-SHA256 of the code, 64 hex characters (never the code)
-- NO_OF_ATTEND  attempts used (the app allows 5)
-- IS_USED       0 waiting, 1 used, 2 locked (too many wrong codes), 3 replaced by a newer code
-- TELNO         mobile number, 947XXXXXXXX
-- EPFNO         REP_ROLE_NEW.EPF_NO of the user
CREATE TABLE REPORT_OTP (
    ID            NUMBER(22,0)  NOT NULL,
    OTP_CODE      VARCHAR2(64)  NOT NULL,
    CREATED_AT    TIMESTAMP(6)  NOT NULL,
    EXPIRES_AT    TIMESTAMP(6)  NOT NULL,
    NO_OF_ATTEND  NUMBER(1,0),
    REQUEST_IP    VARCHAR2(45),
    IS_USED       NUMBER(1,0),
    TELNO         VARCHAR2(11)  NOT NULL,
    EPFNO         VARCHAR2(10)  NOT NULL,
    PRIMARY KEY (ID)
);
