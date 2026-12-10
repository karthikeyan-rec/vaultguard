package com.passwordmanager.manager;

import com.passwordmanager.database.CredentialRepository;
import com.passwordmanager.model.Credential;
import com.passwordmanager.security.EncryptionService;
import com.passwordmanager.security.VaultKeyManager;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.List;

/**
 * Credential operations. Passwords are encrypted with the vault key using
 * AES-256-GCM; the GCM associated data binds each record to
 * {@code userId:credentialId}, so ciphertext cannot be transplanted between
 * rows/accounts. The vault key is fetched per operation and zeroed after use.
 */
public class CredentialManager {
    private final CredentialRepository repo;
    private final VaultKeyManager vaultKeys;

    public CredentialManager(CredentialRepository repo, VaultKeyManager vaultKeys) {
        this.repo = repo;
        this.vaultKeys = vaultKeys;
    }

    private EncryptionService encryption() {
        byte[] key = vaultKeys.getActiveKey();
        if (key == null) throw new IllegalStateException("Vault is locked. Please log in again.");
        EncryptionService svc = new EncryptionService(key); // constructor copies the key
        java.util.Arrays.fill(key, (byte) 0);
        return svc;
    }

    private static byte[] aad(long userId, long credentialId) {
        return ("user:" + userId + ":credential:" + credentialId).getBytes(StandardCharsets.UTF_8);
    }

    /** Adds a credential; {@code plaintextPassword} is encrypted before storage. */
    public Credential add(long userId, String name, String url, String username,
                          char[] plaintextPassword, String category, String notes) {
        Credential c = new Credential();
        c.setUserId(userId);
        c.setWebsiteName(name);
        c.setWebsiteUrl(url);
        c.setAccountUsername(username);
        c.setCategory(category);
        c.setNotes(notes == null ? "" : notes);
        c.setEncryptedPassword(new byte[0]); // placeholder, replaced below in the same call
        c.setNonce(new byte[12]);
        long id = repo.insert(c);
        c.setId(id);

        EncryptionService enc = encryption();
        try {
            EncryptionService.EncryptedData data =
                    enc.encrypt(plaintextPassword == null ? "" : new String(plaintextPassword),
                            aad(userId, id));
            c.setEncryptedPassword(data.ciphertext());
            c.setNonce(data.nonce());
            repo.update(c);
        } finally {
            enc.clear();
        }
        return c;
    }

    /** Updates metadata; if {@code newPassword} is null the stored password is kept. */
    public void update(Credential c, char[] newPassword) {
        if (newPassword != null) {
            EncryptionService enc = encryption();
            try {
                EncryptionService.EncryptedData data = enc.encrypt(new String(newPassword), aad(c.getUserId(), c.getId()));
                c.setEncryptedPassword(data.ciphertext());
                c.setNonce(data.nonce());
            } finally {
                enc.clear();
            }
        }
        repo.update(c);
    }

    /** Decrypts a credential's password. Caller must protect/zero the result. */
    public String decryptPassword(Credential c) {
        EncryptionService enc = encryption();
        try {
            return enc.decrypt(c.getEncryptedPassword(), c.getNonce(), aad(c.getUserId(), c.getId()));
        } finally {
            enc.clear();
        }
    }

    public boolean delete(long credentialId, long userId) {
        return repo.delete(credentialId, userId);
    }

    public List<Credential> list(long userId) { return repo.findByUser(userId); }

    public List<Credential> search(long userId, String term, String category) {
        return repo.search(userId, term, category);
    }

    public List<String> categories(long userId) { return repo.findCategories(userId); }

    /** Optional password generator (used by Add/Edit screens). */
    public static String generatePassword(int length) {
        String chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%^&*";
        SecureRandom rnd = new SecureRandom();
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < length; i++) sb.append(chars.charAt(rnd.nextInt(chars.length())));
        return sb.toString();
    }
}
