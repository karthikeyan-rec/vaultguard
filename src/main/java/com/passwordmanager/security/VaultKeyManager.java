package com.passwordmanager.security;

import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Holds the random 256-bit Vault Key in memory only, while the user is logged in.
 * The key is never persisted in plaintext: only wrapped (encrypted) copies are stored.
 * All copies are zeroed on lock/logout.
 */
public class VaultKeyManager {
    private byte[] activeKey;
    private byte[] pendingKey; // unwrapped after password check, awaiting OTP

    public static byte[] generateVaultKey() {
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        return key;
    }

    public synchronized void setActiveKey(byte[] key) {
        clearActive();
        this.activeKey = key == null ? null : Arrays.copyOf(key, key.length);
    }

    public synchronized void setPendingKey(byte[] key) {
        clearPending();
        this.pendingKey = key == null ? null : Arrays.copyOf(key, key.length);
    }

    public synchronized void promotePendingToActive() {
        if (pendingKey != null) {
            activeKey = pendingKey;
            pendingKey = null;
        }
    }

    /** Returns a defensive copy; caller should zero it after use. */
    public synchronized byte[] getActiveKey() {
        return activeKey == null ? null : Arrays.copyOf(activeKey, activeKey.length);
    }

    public synchronized byte[] getPendingKey() {
        return pendingKey == null ? null : Arrays.copyOf(pendingKey, pendingKey.length);
    }

    public synchronized boolean hasActiveKey() { return activeKey != null; }
    public synchronized boolean hasPendingKey() { return pendingKey != null; }

    public synchronized void clearActive() {
        if (activeKey != null) { Arrays.fill(activeKey, (byte) 0); activeKey = null; }
    }

    public synchronized void clearPending() {
        if (pendingKey != null) { Arrays.fill(pendingKey, (byte) 0); pendingKey = null; }
    }

    public synchronized void clearAll() { clearActive(); clearPending(); }
}
