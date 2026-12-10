package com.passwordmanager.manager;

import com.passwordmanager.TestSupport;
import com.passwordmanager.model.Credential;
import com.passwordmanager.security.EncryptionService;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.Path;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

class CredentialManagerTest {
    private TestSupport s;
    private long userId;

    @BeforeEach void setUp(@TempDir Path dir) {
        s = new TestSupport(dir);
        userId = s.signUpAlice();
        s.auth.login("alice", "Master1!".toCharArray());
    }
    @AfterEach void tearDown() { s.close(); }

    @Test void addAndDecryptRoundTrip() {
        Credential c = s.credentialManager.add(userId, "github.com", "https://github.com",
                "alice", "gh-pr0!".toCharArray(), "Work", "2FA note");
        assertTrue(c.getId() > 0);
        assertFalse(new String(c.getEncryptedPassword()).contains("gh-pr0")); // not plaintext
        assertEquals("gh-pr0!", s.credentialManager.decryptPassword(c));
    }

    @Test void updateMetadataAndPassword() {
        Credential c = s.credentialManager.add(userId, "github.com", "", "alice",
                "old-pass".toCharArray(), "Work", "");
        c.setWebsiteName("GitHub");
        c.setCategory("Dev");
        s.credentialManager.update(c, "new-pass1".toCharArray());
        Credential loaded = s.credentialManager.list(userId).get(0);
        assertEquals("GitHub", loaded.getWebsiteName());
        assertEquals("new-pass1", s.credentialManager.decryptPassword(loaded));
        // Null password keeps existing password.
        loaded.setNotes("n");
        s.credentialManager.update(loaded, null);
        Credential again = s.credentialManager.list(userId).get(0);
        assertEquals("new-pass1", s.credentialManager.decryptPassword(again));
    }

    @Test void deleteRemovesCredential() {
        Credential c = s.credentialManager.add(userId, "github.com", "", "alice",
                "pw".toCharArray(), "Work", "");
        assertTrue(s.credentialManager.delete(c.getId(), userId));
        assertTrue(s.credentialManager.list(userId).isEmpty());
    }

    @Test void searchByNameUrlUsernameAndCategoryFilter() {
        s.credentialManager.add(userId, "GitHub", "https://github.com", "alice", "p1".toCharArray(), "Work", "");
        s.credentialManager.add(userId, "Gmail", "https://mail.google.com", "alice@gmail.com", "p2".toCharArray(), "Personal", "");
        s.credentialManager.add(userId, "Bank", "https://bank.example", "alice2", "p3".toCharArray(), "Finance", "");

        assertEquals(3, s.credentialManager.search(userId, "", "").size());
        assertEquals(1, s.credentialManager.search(userId, "git", "").size());
        assertEquals(1, s.credentialManager.search(userId, "mail.google", "").size());
        assertEquals(1, s.credentialManager.search(userId, "alice2", "").size());
        assertEquals(List.of("Bank"), s.credentialManager.search(userId, "", "Finance")
                .stream().map(Credential::getWebsiteName).toList());
        // Alphabetical order.
        assertEquals(List.of("Bank", "GitHub", "Gmail"),
                s.credentialManager.list(userId).stream().map(Credential::getWebsiteName).toList());
    }

    @Test void tamperedStoredCiphertextRejected() {
        Credential c = s.credentialManager.add(userId, "github.com", "", "alice",
                "gh-pr0!".toCharArray(), "Work", "");
        byte[] ct = c.getEncryptedPassword().clone();
        ct[0] ^= 1;
        c.setEncryptedPassword(ct);
        s.credentialsRepo.update(c);
        Credential loaded = s.credentialManager.list(userId).get(0);
        assertThrows(EncryptionService.CryptoException.class,
                () -> s.credentialManager.decryptPassword(loaded));
    }

    @Test void ciphertextCannotMoveToAnotherRow() {
        // AAD binds userId:credentialId — swapping ciphertext between rows must fail.
        Credential a = s.credentialManager.add(userId, "GitHub", "", "alice", "pw-a".toCharArray(), "Work", "");
        Credential b = s.credentialManager.add(userId, "Gmail", "", "alice", "pw-b".toCharArray(), "Work", "");
        byte[] savedA = a.getEncryptedPassword();
        byte[] savedNonceA = a.getNonce();
        b.setEncryptedPassword(savedA);
        b.setNonce(savedNonceA);
        s.credentialsRepo.update(b);
        Credential loadedB = s.credentialManager.list(userId).stream()
                .filter(x -> x.getId() == b.getId()).findFirst().orElseThrow();
        assertThrows(EncryptionService.CryptoException.class,
                () -> s.credentialManager.decryptPassword(loadedB));
    }

    @Test void persistenceAcrossReopen() {
        s.credentialManager.add(userId, "GitHub", "", "alice", "gh-pr0!".toCharArray(), "Work", "");
        s.auth.logout();
        s.reopen();
        s.auth.login("alice", "Master1!".toCharArray());
        var all = s.credentialManager.list(userId);
        assertEquals(1, all.size());
        assertEquals("gh-pr0!", s.credentialManager.decryptPassword(all.get(0)));
    }

    @Test void lockedVaultRejectsOperations() {
        s.auth.logout();
        assertThrows(IllegalStateException.class, () ->
                s.credentialManager.add(userId, "X", "", "u", "p".toCharArray(), "", ""));
    }
}
