package com.passwordmanager.authentication;

import com.passwordmanager.TestSupport;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.Path;
import java.time.Duration;
import static org.junit.jupiter.api.Assertions.*;

class AuthenticationServiceTest {
    private TestSupport s;

    @BeforeEach void setUp(@TempDir Path dir) { s = new TestSupport(dir); }
    @AfterEach void tearDown() { s.close(); }

    @Test void firstTimeRegistrationSucceedsAndReturnsRecoveryCode() {
        long id = s.signUpAlice();
        assertTrue(id > 0);
        assertTrue(s.auth.hasAccount());
    }

    @Test void duplicateSignupRejected() {
        s.signUpAlice();
        AuthException ex = assertThrows(AuthException.class, () ->
                s.auth.signUp("alice", "Master1!".toCharArray(), "Master1!".toCharArray(),
                        "a@b.com", ""));
        assertTrue(ex.getMessage().contains("already exists"));
    }

    @Test void successfulLoginActivatesVaultKey() {
        long id = s.signUpAlice();
        var r = s.auth.login("alice", "Master1!".toCharArray());
        assertEquals(AuthenticationService.Status.SUCCESS, r.status());
        assertEquals(id, r.userId());
        assertTrue(s.vaultKeys.hasActiveKey());
    }

    @Test void wrongUsernameVsWrongPasswordSameGenericError() {
        s.signUpAlice();
        AuthException e1 = assertThrows(AuthException.class,
                () -> s.auth.login("nobody", "Master1!".toCharArray()));
        AuthException e2 = assertThrows(AuthException.class,
                () -> s.auth.login("alice", "Wrong1!x".toCharArray()));
        assertEquals("Invalid username or password", e1.getMessage());
        assertEquals(e1.getMessage(), e2.getMessage());
    }

    @Test void threeFailuresLockFor45SecondsThenExpiryUnlocks() {
        s.signUpAlice();
        for (int i = 0; i < 2; i++)
            assertThrows(AuthException.class, () -> s.auth.login("alice", "Wrong1!x".toCharArray()));
        AuthException.AccountLocked locked = assertThrows(AuthException.AccountLocked.class,
                () -> s.auth.login("alice", "Wrong1!x".toCharArray()));
        assertTrue(locked.getRemaining().toSeconds() <= 45 && locked.getRemaining().toSeconds() > 0);
        // Correct password is still refused while locked.
        assertThrows(AuthException.AccountLocked.class,
                () -> s.auth.login("alice", "Master1!".toCharArray()));
        s.clock.advance(Duration.ofSeconds(46));
        assertEquals(AuthenticationService.Status.SUCCESS,
                s.auth.login("alice", "Master1!".toCharArray()).status());
    }

    @Test void nextThreeFailuresGiveLongLock12h() {
        s.signUpAlice();
        for (int i = 0; i < 3; i++)
            assertThrows(AuthException.class, () -> s.auth.login("alice", "Wrong1!x".toCharArray()));
        s.clock.advance(Duration.ofSeconds(46)); // short lock expires
        for (int i = 0; i < 2; i++)
            assertThrows(AuthException.class, () -> s.auth.login("alice", "Wrong1!x".toCharArray()));
        AuthException.AccountLocked locked = assertThrows(AuthException.AccountLocked.class,
                () -> s.auth.login("alice", "Wrong1!x".toCharArray()));
        assertTrue(locked.getRemaining().toHours() >= 11 && locked.getRemaining().toHours() <= 12,
                "remaining was " + locked.getRemaining());
        s.clock.advance(Duration.ofHours(12).plusSeconds(1));
        assertEquals(AuthenticationService.Status.SUCCESS,
                s.auth.login("alice", "Master1!".toCharArray()).status());
    }

    @Test void longLockHonours24hSetting() {
        long id = s.signUpAlice();
        s.auth.saveSettings(id, false, 24, 5, 5);
        for (int i = 0; i < 3; i++)
            assertThrows(AuthException.class, () -> s.auth.login("alice", "Wrong1!x".toCharArray()));
        s.clock.advance(Duration.ofSeconds(46));
        for (int i = 0; i < 3; i++)
            assertThrows(AuthException.class, () -> s.auth.login("alice", "Wrong1!x".toCharArray()));
        var rem = s.loginAttempts.remainingLock(id);
        assertTrue(rem.isPresent() && rem.get().toHours() >= 23 && rem.get().toHours() <= 24,
                "remaining was " + rem);
    }

    @Test void successResetsCounters() {
        s.signUpAlice();
        assertThrows(AuthException.class, () -> s.auth.login("alice", "Wrong1!x".toCharArray()));
        s.auth.login("alice", "Master1!".toCharArray());
        // Two more failures must NOT lock (counter was reset).
        assertThrows(AuthException.class, () -> s.auth.login("alice", "Wrong1!x".toCharArray()));
        assertThrows(AuthException.class, () -> s.auth.login("alice", "Wrong1!x".toCharArray()));
        assertEquals(AuthenticationService.Status.SUCCESS,
                s.auth.login("alice", "Master1!".toCharArray()).status());
    }

    @Test void lockoutPersistsAcrossSimulatedRestart() {
        s.signUpAlice();
        for (int i = 0; i < 3; i++)
            assertThrows(AuthException.class, () -> s.auth.login("alice", "Wrong1!x".toCharArray()));
        s.reopen(); // new services + connection, same DB file, same clock instant
        assertThrows(AuthException.AccountLocked.class,
                () -> s.auth.login("alice", "Master1!".toCharArray()));
    }

    @Test void recoveryCodeResetPreservesVault() {
        String recovery = s.auth.signUp("alice", "Master1!".toCharArray(), "Master1!".toCharArray(),
                "alice@example.com", "");
        long id = s.users.findByUsername("alice").orElseThrow().getId();
        s.auth.login("alice", "Master1!".toCharArray());
        s.credentialManager.add(id, "github.com", "https://github.com", "alice", "gh-pr0!".toCharArray(), "Work", "");
        s.auth.logout();

        s.auth.resetPasswordWithRecoveryCode("alice", recovery,
                "NewMaster1!".toCharArray(), "NewMaster1!".toCharArray());
        assertThrows(AuthException.class, () -> s.auth.login("alice", "Master1!".toCharArray()));
        assertEquals(AuthenticationService.Status.SUCCESS,
                s.auth.login("alice", "NewMaster1!".toCharArray()).status());
        var cred = s.credentialManager.list(id).get(0);
        assertEquals("gh-pr0!", s.credentialManager.decryptPassword(cred));
    }

    @Test void wrongRecoveryCodeRejected() {
        s.signUpAlice();
        AuthException ex = assertThrows(AuthException.class, () ->
                s.auth.resetPasswordWithRecoveryCode("alice", "bogus-code",
                        "NewMaster1!".toCharArray(), "NewMaster1!".toCharArray()));
        assertTrue(ex.getMessage().contains("Invalid recovery code"));
    }

    @Test void changeMasterPasswordWorks() {
        long id = s.signUpAlice();
        s.auth.login("alice", "Master1!".toCharArray());
        s.auth.changeMasterPassword(id, "Master1!".toCharArray(),
                "Changed1!".toCharArray(), "Changed1!".toCharArray());
        s.auth.logout();
        assertThrows(AuthException.class, () -> s.auth.login("alice", "Master1!".toCharArray()));
        assertEquals(AuthenticationService.Status.SUCCESS,
                s.auth.login("alice", "Changed1!".toCharArray()).status());
    }

    @Test void wipeVaultRemovesAccountAndCredentials() {
        long id = s.signUpAlice();
        s.auth.login("alice", "Master1!".toCharArray());
        s.credentialManager.add(id, "github.com", "", "alice", "gh-pr0!".toCharArray(), "Work", "");
        s.auth.wipeVault();
        assertFalse(s.auth.hasAccount());
        assertTrue(s.credentialManager.list(id).isEmpty());
        assertThrows(AuthException.class, () -> s.auth.login("alice", "Master1!".toCharArray()));
    }
}
