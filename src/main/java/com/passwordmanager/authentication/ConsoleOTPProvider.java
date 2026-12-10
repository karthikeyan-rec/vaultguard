package com.passwordmanager.authentication;

/**
 * DEV-MODE ONLY delivery: prints the OTP to the console so the app can be
 * developed/tested without an email/SMS gateway. Clearly labelled as insecure
 * for production use — anyone with console access can read the code.
 */
public class ConsoleOTPProvider implements OTPDeliveryProvider {
    @Override
    public void send(String destination, String code) {
        System.out.println("==================================================");
        System.out.println("[DEV MODE - ConsoleOTPProvider] OTP for " + destination + ": " + code);
        System.out.println("  (In production this would be delivered by email/SMS, never by console.)");
        System.out.println("==================================================");
    }
}
