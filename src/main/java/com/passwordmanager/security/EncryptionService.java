package com.passwordmanager.security;

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * AES-256-GCM encryption service.
 * - Credentials: fresh random 12-byte nonce per encryption, GCM tag 128-bit,
 *   additional authenticated data (AAD) bound to user/credential ID.
 * - Key wrapping: the 256-bit vault key is encrypted with a Key-Encryption-Key
 *   (KEK derived via PBKDF2); stored as nonce||ciphertext+tag.
 */
public class EncryptionService {

    public record EncryptedData(byte[] ciphertext, byte[] nonce) {
        public EncryptedData {
            ciphertext = Arrays.copyOf(ciphertext, ciphertext.length);
            nonce = Arrays.copyOf(nonce, nonce.length);
        }
        public byte[] getCiphertext() { return Arrays.copyOf(ciphertext, ciphertext.length); }
        public byte[] getNonce() { return Arrays.copyOf(nonce, nonce.length); }
    }

    private static final String ALGO = "AES/GCM/NoPadding";
    private static final int GCM_TAG_BITS = 128;
    private static final int NONCE_LENGTH = 12;
    private static final int KEY_LENGTH_BYTES = 32;

    private final byte[] vaultKey;
    private final SecureRandom secureRandom = new SecureRandom();

    public EncryptionService(byte[] vaultKey) {
        if (vaultKey == null || vaultKey.length != KEY_LENGTH_BYTES) {
            throw new IllegalArgumentException("Vault key must be 256 bits (32 bytes)");
        }
        this.vaultKey = Arrays.copyOf(vaultKey, vaultKey.length);
    }

    public void clear() { Arrays.fill(vaultKey, (byte) 0); }

    public EncryptedData encrypt(String plaintext, byte[] aad) {
        if (plaintext == null) throw new IllegalArgumentException("Plaintext cannot be null");
        byte[] nonce = new byte[NONCE_LENGTH];
        secureRandom.nextBytes(nonce);
        try {
            Cipher cipher = Cipher.getInstance(ALGO);
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(vaultKey, "AES"),
                    new GCMParameterSpec(GCM_TAG_BITS, nonce));
            if (aad != null && aad.length > 0) cipher.updateAAD(aad);
            byte[] ct = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
            return new EncryptedData(ct, nonce);
        } catch (Exception e) {
            throw new CryptoException("Encryption failed", e);
        }
    }

    public String decrypt(byte[] ciphertext, byte[] nonce, byte[] aad) {
        if (ciphertext == null || nonce == null) throw new IllegalArgumentException("Ciphertext/nonce required");
        try {
            Cipher cipher = Cipher.getInstance(ALGO);
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(vaultKey, "AES"),
                    new GCMParameterSpec(GCM_TAG_BITS, nonce));
            if (aad != null && aad.length > 0) cipher.updateAAD(aad);
            return new String(cipher.doFinal(ciphertext), StandardCharsets.UTF_8);
        } catch (Exception e) {
            // Tampered ciphertext, wrong key or wrong AAD all land here (AEADBadTagException).
            throw new CryptoException("Decryption failed", e);
        }
    }

    public String decrypt(EncryptedData data, byte[] aad) {
        return decrypt(data.ciphertext(), data.nonce(), aad);
    }

    // ---- Key derivation ----------------------------------------------------

    public static byte[] deriveKey(char[] password, byte[] salt) {
        // PBKDF2-HMAC-SHA256, 600,000 iterations, 256-bit output.
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHMACSHA256");
            PBEKeySpec spec = new PBEKeySpec(password, salt, 600_000, 256);
            return factory.generateSecret(spec).getEncoded();
        } catch (Exception e) {
            throw new CryptoException("Key derivation failed", e);
        }
    }

    // ---- Vault-key wrapping --------------------------------------------------

    /** Encrypt {@code keyToWrap} under {@code kek}. Returns nonce||ciphertext(+tag). */
    public static byte[] wrapKey(byte[] keyToWrap, byte[] kek) {
        byte[] nonce = new byte[NONCE_LENGTH];
        new SecureRandom().nextBytes(nonce);
        try {
            Cipher cipher = Cipher.getInstance(ALGO);
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(kek, "AES"),
                    new GCMParameterSpec(GCM_TAG_BITS, nonce));
            byte[] ct = cipher.doFinal(keyToWrap);
            byte[] out = new byte[NONCE_LENGTH + ct.length];
            System.arraycopy(nonce, 0, out, 0, NONCE_LENGTH);
            System.arraycopy(ct, 0, out, NONCE_LENGTH, ct.length);
            return out;
        } catch (Exception e) {
            throw new CryptoException("Key wrapping failed", e);
        }
    }

    /** Inverse of {@link #wrapKey}. Throws CryptoException if the KEK is wrong. */
    public static byte[] unwrapKey(byte[] wrapped, byte[] kek) {
        if (wrapped == null || wrapped.length <= NONCE_LENGTH) {
            throw new CryptoException("Invalid wrapped key");
        }
        byte[] nonce = Arrays.copyOfRange(wrapped, 0, NONCE_LENGTH);
        byte[] ct = Arrays.copyOfRange(wrapped, NONCE_LENGTH, wrapped.length);
        try {
            Cipher cipher = Cipher.getInstance(ALGO);
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(kek, "AES"),
                    new GCMParameterSpec(GCM_TAG_BITS, nonce));
            return cipher.doFinal(ct);
        } catch (Exception e) {
            throw new CryptoException("Key unwrapping failed", e);
        }
    }

    public static class CryptoException extends RuntimeException {
        public CryptoException(String msg) { super(msg); }
        public CryptoException(String msg, Throwable cause) { super(msg, cause); }
    }
}
