package com.passwordmanager.authentication;

/**
 * STUB — SMTP delivery is NOT implemented/tested in this build.
 * There is intentionally no mail dependency in pom.xml. To enable real email
 * OTPs: add JavaMail, implement {@code send()} with the configured host/port/
 * credentials, and verify against a real SMTP server. Until then this provider
 * fails loudly instead of silently pretending to deliver.
 */
public class SmtpOTPProvider implements OTPDeliveryProvider {
    private final String host;
    private final int port;
    private final String from;

    public SmtpOTPProvider(String host, int port, String from) {
        this.host = host;
        this.port = port;
        this.from = from;
    }

    @Override
    public void send(String destination, String code) {
        throw new UnsupportedOperationException(
                "SmtpOTPProvider is a stub (host=" + host + ", port=" + port + ", from=" + from
                + "): email delivery has not been implemented or tested in this build.");
    }
}
