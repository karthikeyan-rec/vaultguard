package com.passwordmanager.security;

import java.security.SecureRandom;
import java.util.Base64;

/**
 * Derives Key-Encryption-Keys (KEKs) with PBKDF2-HMAC-SHA256 (600,000 iterations).
 * Separate 16-byte salts are used for the master-password KEK and the
 * recovery-code KEK, so neither derivation weakens the other.
 */
public class KeyDerivationService {
    private final SecureRandom secureRandom = new SecureRandom();

    public byte[] generateSalt() {
        byte[] salt = new byte[16];
        secureRandom.nextBytes(salt);
        return salt;
    }

    public byte[] deriveKeyFromMasterPassword(char[] masterPassword, byte[] salt) {
        return EncryptionService.deriveKey(masterPassword, salt);
    }

    public byte[] deriveKeyFromRecoveryCode(String recoveryCode, byte[] salt) {
        if (recoveryCode == null || recoveryCode.isEmpty()) {
            throw new IllegalArgumentException("Recovery code cannot be empty");
        }
        return EncryptionService.deriveKey(recoveryCode.toCharArray(), salt);
    }

    /** One-time recovery code shown once at sign-up: 128 bits of entropy, base64url. */
    public String generateRecoveryCode() {
        byte[] bytes = new byte[16];
        secureRandom.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
