package com.passwordmanager.security;

import org.junit.jupiter.api.Test;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import static org.junit.jupiter.api.Assertions.*;

class SecurityPrimitivesTest {
    @Test void hashAndVerify() {
        PasswordHasher h = new PasswordHasher();
        byte[] salt = h.generateSalt();
        byte[] hash = h.hash("Master1!".toCharArray(), salt);
        assertTrue(h.verify("Master1!".toCharArray(), salt, hash));
        assertFalse(h.verify("Wrong1!x".toCharArray(), salt, hash));
    }

    @Test void differentSaltsGiveDifferentHashes() {
        PasswordHasher h = new PasswordHasher();
        byte[] a = h.hash("Master1!".toCharArray(), h.generateSalt());
        byte[] b = h.hash("Master1!".toCharArray(), h.generateSalt());
        assertFalse(Arrays.equals(a, b));
    }

    @Test void encryptDecryptRoundTrip() {
        EncryptionService enc = new EncryptionService(VaultKeyManager.generateVaultKey());
        var data = enc.encrypt("s3cret!", "cred:aad".getBytes(StandardCharsets.UTF_8));
        assertEquals("s3cret!", enc.decrypt(data, "cred:aad".getBytes(StandardCharsets.UTF_8)));
    }

    @Test void noncesAreUnique() {
        EncryptionService enc = new EncryptionService(VaultKeyManager.generateVaultKey());
        var a = enc.encrypt("same", null);
        var b = enc.encrypt("same", null);
        assertFalse(Arrays.equals(a.nonce(), b.nonce()));
        assertFalse(Arrays.equals(a.ciphertext(), b.ciphertext()));
    }

    @Test void tamperedCiphertextRejected() {
        EncryptionService enc = new EncryptionService(VaultKeyManager.generateVaultKey());
        var data = enc.encrypt("s3cret!", null);
        byte[] ct = data.ciphertext().clone();
        ct[0] ^= 1;
        assertThrows(EncryptionService.CryptoException.class,
                () -> enc.decrypt(ct, data.nonce(), null));
    }

    @Test void wrongAadRejected() {
        EncryptionService enc = new EncryptionService(VaultKeyManager.generateVaultKey());
        var data = enc.encrypt("s3cret!", "user:1:credential:2".getBytes(StandardCharsets.UTF_8));
        assertThrows(EncryptionService.CryptoException.class,
                () -> enc.decrypt(data, "user:1:credential:3".getBytes(StandardCharsets.UTF_8)));
    }

    @Test void wrongKeyRejected() {
        byte[] aad = "x".getBytes(StandardCharsets.UTF_8);
        var a = new EncryptionService(VaultKeyManager.generateVaultKey());
        var b = new EncryptionService(VaultKeyManager.generateVaultKey());
        var data = a.encrypt("s3cret!", aad);
        assertThrows(EncryptionService.CryptoException.class, () -> b.decrypt(data, aad));
    }

    @Test void wrapUnwrapRoundTripAndWrongKekFails() {
        byte[] vault = VaultKeyManager.generateVaultKey();
        byte[] salt = new byte[16]; Arrays.fill(salt, (byte) 7);
        byte[] kek = EncryptionService.deriveKey("Master1!".toCharArray(), salt);
        byte[] wrapped = EncryptionService.wrapKey(vault, kek);
        assertArrayEquals(vault, EncryptionService.unwrapKey(wrapped, kek));
        byte[] wrong = EncryptionService.deriveKey("Wrong1!x".toCharArray(), salt);
        assertThrows(EncryptionService.CryptoException.class,
                () -> EncryptionService.unwrapKey(wrapped, wrong));
    }
}
