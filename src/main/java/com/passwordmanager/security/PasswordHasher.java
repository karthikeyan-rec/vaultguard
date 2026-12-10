package com.passwordmanager.security;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.security.MessageDigest;
import java.security.SecureRandom;

/**
 * Master-password hashing: PBKDF2-HMAC-SHA256, 600,000 iterations,
 * random 16-byte salt per password, 256-bit output, constant-time verify.
 * The salt and hash are stored in separate DB columns.
 */
public class PasswordHasher {
    static final int ITERATIONS = 600_000;
    static final int SALT_LENGTH = 16;
    static final int KEY_LENGTH_BITS = 256;

    private final SecureRandom secureRandom = new SecureRandom();

    public byte[] generateSalt() {
        byte[] salt = new byte[SALT_LENGTH];
        secureRandom.nextBytes(salt);
        return salt;
    }

    public byte[] hash(char[] password, byte[] salt) {
        try {
            SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHMACSHA256");
            PBEKeySpec spec = new PBEKeySpec(password, salt, ITERATIONS, KEY_LENGTH_BITS);
            return f.generateSecret(spec).getEncoded();
        } catch (Exception e) {
            throw new EncryptionService.CryptoException("Password hashing failed", e);
        }
    }

    public boolean verify(char[] password, byte[] salt, byte[] expectedHash) {
        if (password == null || salt == null || expectedHash == null) return false;
        byte[] actual = hash(password, salt);
        boolean ok = MessageDigest.isEqual(actual, expectedHash); // constant-time
        java.util.Arrays.fill(actual, (byte) 0);
        return ok;
    }
}
