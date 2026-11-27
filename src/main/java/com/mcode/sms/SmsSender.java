package com.mcode.sms;

/** Sends one text message. Implementations must never log the message text (it contains the OTP). */
public interface SmsSender {

    /**
     * @param mobileNo number in 947XXXXXXXX format
     * @param text     message body
     * @return true if the gateway accepted the message
     */
    boolean send(String mobileNo, String text);
}
