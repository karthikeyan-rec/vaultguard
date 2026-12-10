package com.passwordmanager.database;

import java.time.Instant;

/**
 * Row of the {@code security} table: lockout state, OTP state and user settings.
 * Persisted so lockouts survive application restarts.
 */
public class SecurityRecord {
    private long userId;
    private int failedAttempts;
    private int lockLevel;              // 0 = none, 1 = short (45s), 2 = long (lockoutLongHours)
    private Instant lockUntil;
    private boolean otpEnabled;
    private String otpHash;             // "saltB64:hashB64"
    private Instant otpExpiry;
    private int otpAttempts;
    private int lockoutLongHours = 12;
    private int autoLockMinutes = 5;

    public long getUserId() { return userId; }
    public void setUserId(long userId) { this.userId = userId; }

    public int getFailedAttempts() { return failedAttempts; }
    public void setFailedAttempts(int failedAttempts) { this.failedAttempts = failedAttempts; }

    public int getLockLevel() { return lockLevel; }
    public void setLockLevel(int lockLevel) { this.lockLevel = lockLevel; }

    public Instant getLockUntil() { return lockUntil; }
    public void setLockUntil(Instant lockUntil) { this.lockUntil = lockUntil; }

    public boolean isOtpEnabled() { return otpEnabled; }
    public void setOtpEnabled(boolean otpEnabled) { this.otpEnabled = otpEnabled; }

    public String getOtpHash() { return otpHash; }
    public void setOtpHash(String otpHash) { this.otpHash = otpHash; }

    public Instant getOtpExpiry() { return otpExpiry; }
    public void setOtpExpiry(Instant otpExpiry) { this.otpExpiry = otpExpiry; }

    public int getOtpAttempts() { return otpAttempts; }
    public void setOtpAttempts(int otpAttempts) { this.otpAttempts = otpAttempts; }

    public int getLockoutLongHours() { return lockoutLongHours; }
    public void setLockoutLongHours(int lockoutLongHours) { this.lockoutLongHours = lockoutLongHours; }

    public int getAutoLockMinutes() { return autoLockMinutes; }
    public void setAutoLockMinutes(int autoLockMinutes) { this.autoLockMinutes = autoLockMinutes; }

    public static Instant parseInstant(String s) {
        if (s == null || s.isBlank()) return null;
        try { return Instant.parse(s); } catch (Exception e) { return null; }
    }

    public static String toText(Instant i) { return i == null ? null : i.toString(); }
}
