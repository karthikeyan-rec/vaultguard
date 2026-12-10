package com.passwordmanager.authentication;

/**
 * How a one-time passcode (OTP) reaches the user.
 * Implementations must never log the code.
 */
public interface OTPDeliveryProvider {
    void send(String destination, String code) throws Exception;
}
