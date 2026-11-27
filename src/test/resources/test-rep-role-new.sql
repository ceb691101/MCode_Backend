-- Test copy of PRODMIS.REP_ROLE_NEW (same columns, without storage clauses).
-- External users' NIC numbers are kept in EPF_NO (there is no NIC_NO column).
-- In real environments the app reads the existing table, shared with MIS.
CREATE TABLE REP_ROLE_NEW (
    EPF_NO       VARCHAR2(10)  NOT NULL,
    ROLEID       CHAR(15),
    ROLENAME     CHAR(30),
    USERTYPE     CHAR(20)      NOT NULL,
    COMPANY      VARCHAR2(40),
    USER_GROUP   VARCHAR2(10),
    MCOMPANY     CHAR(6),
    ADD_USER     CHAR(10),
    ADD_DATE     TIMESTAMP(6),
    UPDATE_USER  CHAR(10),
    UPDATE_DATE  TIMESTAMP(6),
    MOBILE_NO    VARCHAR2(11),
    CONSTRAINT PK_REP_ROLE_NEW PRIMARY KEY (EPF_NO, USERTYPE)
);
