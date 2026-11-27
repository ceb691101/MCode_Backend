package com.mcode.auth;

/**
 * An external user who may log in: a REP_ROLE_NEW row with MCOMPANY = 'EXT'.
 *
 * @param userId   REP_ROLE_NEW.EPF_NO as stored (for external users this is their NIC number)
 * @param nic      REP_ROLE_NEW.EPF_NO upper case: the NIC number the user logs in with
 * @param mobileNo REP_ROLE_NEW.MOBILE_NO in the form 947XXXXXXXX; the login code is sent here
 * @param name     REP_ROLE_NEW.ROLENAME (MIS keeps the person's name there)
 */
public record ExtUser(String userId, String nic, String mobileNo, String name) {

    /** REP_ROLE_NEW.MCOMPANY (CHAR(6)) value that marks an external user. Rows with any other value can never log in here. */
    public static final String EXTERNAL_COMPANY = "EXT";
}
