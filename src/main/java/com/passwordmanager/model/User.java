package com.passwordmanager.model;

import java.time.LocalDateTime;
import java.util.Arrays;

/**
 * Domain model representing a single user account of the password manager.
 * Only security-relevant bytes are stored; plaintext master password is never stored.
 */
public class User {
    private long id;
    private String username;
    private byte[] passwordHash;
    private byte[] passwordSalt;
    private String kdfParams;
    private byte[] wrappedVaultKey;
    private byte[] wrappedKeySalt;
    private byte[] recoveryWrappedKey;
    private byte[] recoverySalt;
    private String email;
    private String phone;
    private LocalDateTime createdAt;

    public User() {}

    public User(long id, String username, byte[] passwordHash, byte[] passwordSalt,
                String kdfParams, byte[] wrappedVaultKey, byte[] wrappedKeySalt,
                byte[] recoveryWrappedKey, byte[] recoverySalt,
                String email, String phone) {
        this.id = id;
        this.username = username;
        this.passwordHash = copy(passwordHash);
        this.passwordSalt = copy(passwordSalt);
        this.kdfParams = kdfParams;
        this.wrappedVaultKey = copy(wrappedVaultKey);
        this.wrappedKeySalt = copy(wrappedKeySalt);
        this.recoveryWrappedKey = copy(recoveryWrappedKey);
        this.recoverySalt = copy(recoverySalt);
        this.email = email;
        this.phone = phone;
        this.createdAt = LocalDateTime.now();
    }

    public long getId() { return id; }
    public void setId(long id) { this.id = id; }

    public String getUsername() { return username; }
    public void setUsername(String username) { this.username = username; }

    public byte[] getPasswordHash() { return copy(passwordHash); }
    public void setPasswordHash(byte[] passwordHash) { this.passwordHash = copy(passwordHash); }

    public byte[] getPasswordSalt() { return copy(passwordSalt); }
    public void setPasswordSalt(byte[] passwordSalt) { this.passwordSalt = copy(passwordSalt); }

    public String getKdfParams() { return kdfParams; }
    public void setKdfParams(String kdfParams) { this.kdfParams = kdfParams; }

    public byte[] getWrappedVaultKey() { return copy(wrappedVaultKey); }
    public void setWrappedVaultKey(byte[] wrappedVaultKey) { this.wrappedVaultKey = copy(wrappedVaultKey); }

    public byte[] getWrappedKeySalt() { return copy(wrappedKeySalt); }
    public void setWrappedKeySalt(byte[] wrappedKeySalt) { this.wrappedKeySalt = copy(wrappedKeySalt); }

    public byte[] getRecoveryWrappedKey() { return copy(recoveryWrappedKey); }
    public void setRecoveryWrappedKey(byte[] recoveryWrappedKey) { this.recoveryWrappedKey = copy(recoveryWrappedKey); }

    public byte[] getRecoverySalt() { return copy(recoverySalt); }
    public void setRecoverySalt(byte[] recoverySalt) { this.recoverySalt = copy(recoverySalt); }

    public String getEmail() { return email; }
    public void setEmail(String email) { this.email = email; }

    public String getPhone() { return phone; }
    public void setPhone(String phone) { this.phone = phone; }

    public LocalDateTime getCreatedAt() { return createdAt; }
    public void setCreatedAt(LocalDateTime createdAt) { this.createdAt = createdAt; }

    public void clearSensitiveData() {
        if (passwordHash != null) Arrays.fill(passwordHash, (byte) 0);
        if (passwordSalt != null) Arrays.fill(passwordSalt, (byte) 0);
        if (wrappedVaultKey != null) Arrays.fill(wrappedVaultKey, (byte) 0);
        if (wrappedKeySalt != null) Arrays.fill(wrappedKeySalt, (byte) 0);
        if (recoveryWrappedKey != null) Arrays.fill(recoveryWrappedKey, (byte) 0);
        if (recoverySalt != null) Arrays.fill(recoverySalt, (byte) 0);
    }

    private static byte[] copy(byte[] b) { return b == null ? null : Arrays.copyOf(b, b.length); }
}