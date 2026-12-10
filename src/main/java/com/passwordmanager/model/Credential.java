package com.passwordmanager.model;

import java.time.LocalDateTime;
import java.util.Arrays;

/**
 * Domain model representing a stored credential (website account).
 * The actual password is never stored plaintext; see CredentialManager for encryption details.
 */
public class Credential {
    private long id;
    private long userId;
    private String websiteName;
    private String websiteUrl;
    private String accountUsername;
    private byte[] encryptedPassword;
    private byte[] nonce;
    private String category;
    private String notes;
    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;

    public Credential() {}

    public Credential(long userId, String websiteName, String websiteUrl,
                      String accountUsername, byte[] encryptedPassword, byte[] nonce,
                      String category, String notes) {
        this.userId = userId;
        this.websiteName = websiteName;
        this.websiteUrl = websiteUrl;
        this.accountUsername = accountUsername;
        this.encryptedPassword = copy(encryptedPassword);
        this.nonce = copy(nonce);
        this.category = category;
        this.notes = notes == null ? "" : notes;
        this.createdAt = LocalDateTime.now();
        this.updatedAt = LocalDateTime.now();
    }

    public long getId() { return id; }
    public void setId(long id) { this.id = id; }

    public long getUserId() { return userId; }
    public void setUserId(long userId) { this.userId = userId; }

    public String getWebsiteName() { return websiteName; }
    public void setWebsiteName(String websiteName) { this.websiteName = websiteName; }

    public String getWebsiteUrl() { return websiteUrl; }
    public void setWebsiteUrl(String websiteUrl) { this.websiteUrl = websiteUrl; }

    public String getAccountUsername() { return accountUsername; }
    public void setAccountUsername(String accountUsername) { this.accountUsername = accountUsername; }

    public byte[] getEncryptedPassword() { return copy(encryptedPassword); }
    public void setEncryptedPassword(byte[] encryptedPassword) { this.encryptedPassword = copy(encryptedPassword); }

    public byte[] getNonce() { return copy(nonce); }
    public void setNonce(byte[] nonce) { this.nonce = copy(nonce); }

    public String getCategory() { return category; }
    public void setCategory(String category) { this.category = category; }

    public String getNotes() { return notes; }
    public void setNotes(String notes) { this.notes = notes; }

    public LocalDateTime getCreatedAt() { return createdAt; }
    public void setCreatedAt(LocalDateTime createdAt) { this.createdAt = createdAt; }

    public LocalDateTime getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(LocalDateTime updatedAt) { this.updatedAt = updatedAt; }

    public void clearSensitiveData() {
        if (encryptedPassword != null) Arrays.fill(encryptedPassword, (byte) 0);
        if (nonce != null) Arrays.fill(nonce, (byte) 0);
    }

    @Override
    public String toString() {
        return "Credential[id=" + id + ", websiteName='" + websiteName + "', category='" + category + "']";
    }

    private static byte[] copy(byte[] b) { return b == null ? null : Arrays.copyOf(b, b.length); }
}