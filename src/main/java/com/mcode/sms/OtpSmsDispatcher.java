package com.mcode.sms;

import java.time.Duration;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;

import com.mcode.auth.MobileNumber;
import com.mcode.config.AsyncConfig;

/** Sends OTP messages in the background (see AsyncConfig for why). */
@Component
public class OtpSmsDispatcher {

    private static final Logger log = LoggerFactory.getLogger(OtpSmsDispatcher.class);

    private final SmsSender sender;

    public OtpSmsDispatcher(SmsSender sender) {
        this.sender = sender;
    }

    @Async(AsyncConfig.SMS_EXECUTOR)
    public void sendOtp(String mobileNo, String otp, Duration validity) {
        String text = otpMessage(otp, validity);
        if (!sender.send(mobileNo, text)) {
            log.warn("OTP SMS was not accepted by the gateway for {}", MobileNumber.mask(mobileNo));
        }
    }

    /** The SMS text. The validity comes from mcode.security.otp.validity (5 minutes). */
    static String otpMessage(String otp, Duration validity) {
        long minutes = validity.toMinutes();
        return "Your MCode verification code is: " + otp + "\n"
                + "This code is valid for " + minutes + (minutes == 1 ? " minute" : " minutes")
                + ". For security reasons, please do not share this code with anyone.";
    }
}
