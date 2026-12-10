package com.passwordmanager.authentication;

import com.passwordmanager.database.SecurityRecord;
import com.passwordmanager.database.SecurityRepository;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;

/**
 * One-time passcodes: 6 digits from {@link SecureRandom}, configurable expiry
 * (default 5 minutes), max 3 verification attempts then invalidated.
 * Only a salted SHA-256 hash ("salt:hash") is ever stored; comparison is
 * constant-time; codes are single-use.
 */
public class OTPService {
    public enum VerifyResult { SUCCESS, WRONG_CODE, EXPIRED, NO_ACTIVE_OTP, ATTEMPTS_EXCEEDED }

    static final int MAX_ATTEMPTS = 3;
    private static final int SALT_BYTES = 16;

    private final SecurityRepository securityRepo;
    private final OTPDeliveryProvider delivery;
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();
    private volatile int expiryMinutes = 5;

    public OTPService(SecurityRepository securityRepo, OTPDeliveryProvider delivery, Clock clock) {
        this.securityRepo = securityRepo;
        this.delivery = delivery;
        this.clock = clock;
    }

    public OTPService(SecurityRepository s, OTPDeliveryProvider d, Clock c, int expiryMinutes) {
        this(s, d, c);
        this.expiryMinutes = expiryMinutes;
    }

    public void setExpiryMinutes(int expiryMinutes) {
        if (expiryMinutes < 1) throw new IllegalArgumentException("OTP expiry must be >= 1 minute");
        this.expiryMinutes = expiryMinutes;
    }
    public int getExpiryMinutes() { return expiryMinutes; }

    /** Generates a code, stores only its salted hash, and delivers the plaintext via the provider. */
    public void issueOtp(long userId, String destination) throws Exception {
        String code = String.format("%06d", random.nextInt(1_000_000));
        byte[] salt = new byte[SALT_BYTES];
        random.nextBytes(salt);
        String stored = Base64.getEncoder().encodeToString(salt) + ":" +
                Base64.getEncoder().encodeToString(sha256(salt, code));

        SecurityRecord r = load(userId);
        r.setOtpHash(stored);
        r.setOtpExpiry(clock.instant().plus(Duration.ofMinutes(expiryMinutes)));
        r.setOtpAttempts(0);
        securityRepo.save(r);

        delivery.send(destination, code); // plaintext exists only here + in transit
    }

    public VerifyResult verify(long userId, String code) {
        SecurityRecord r = load(userId);
        if (r.getOtpHash() == null || r.getOtpExpiry() == null) return VerifyResult.NO_ACTIVE_OTP;
        if (!clock.instant().isBefore(r.getOtpExpiry())) {
            clearOtp(r);
            securityRepo.save(r);
            return VerifyResult.EXPIRED;
        }
        if (code == null || code.length() != 6) return countWrong(r);

        String[] parts = r.getOtpHash().split(":");
        if (parts.length != 2) { clearOtp(r); securityRepo.save(r); return VerifyResult.NO_ACTIVE_OTP; }
        byte[] salt, expected;
        try {
            salt = Base64.getDecoder().decode(parts[0]);
            expected = Base64.getDecoder().decode(parts[1]);
        } catch (IllegalArgumentException e) {
            clearOtp(r); securityRepo.save(r); return VerifyResult.NO_ACTIVE_OTP;
        }
        byte[] actual = sha256(salt, code.trim());
        if (MessageDigest.isEqual(actual, expected)) {   // constant-time
            clearOtp(r);                                  // single use
            securityRepo.save(r);
            return VerifyResult.SUCCESS;
        }
        return countWrong(r);
    }

    private VerifyResult countWrong(SecurityRecord r) {
        int attempts = r.getOtpAttempts() + 1;
        if (attempts >= MAX_ATTEMPTS) {
            clearOtp(r);
            securityRepo.save(r);
            return VerifyResult.ATTEMPTS_EXCEEDED;
        }
        r.setOtpAttempts(attempts);
        securityRepo.save(r);
        return VerifyResult.WRONG_CODE;
    }

    private void clearOtp(SecurityRecord r) {
        r.setOtpHash(null);
        r.setOtpExpiry(null);
        r.setOtpAttempts(0);
    }

    private SecurityRecord load(long userId) {
        return securityRepo.findByUserId(userId)
                .orElseThrow(() -> new IllegalStateException("Security record missing for user " + userId));
    }

    private static byte[] sha256(byte[] salt, String code) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(salt);
            return md.digest(code.getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    @SuppressWarnings("unused")
    private Instant now() { return clock.instant(); }
}
