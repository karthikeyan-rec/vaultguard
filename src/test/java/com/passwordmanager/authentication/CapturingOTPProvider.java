package com.passwordmanager.authentication;

import java.util.concurrent.atomic.AtomicReference;

/** Test OTP provider: captures the last code instead of printing it. */
public class CapturingOTPProvider implements OTPDeliveryProvider {
    public final AtomicReference<String> lastCode = new AtomicReference<>();
    public final AtomicReference<String> lastDestination = new AtomicReference<>();
    @Override public void send(String destination, String code) {
        lastDestination.set(destination);
        lastCode.set(code);
    }
    public String lastCode() { return lastCode.get(); }
}
