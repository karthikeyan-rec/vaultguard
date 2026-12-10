package com.passwordmanager;

import com.passwordmanager.authentication.*;
import com.passwordmanager.database.*;
import com.passwordmanager.manager.CredentialManager;
import com.passwordmanager.model.User;
import com.passwordmanager.security.VaultKeyManager;

import java.io.File;
import java.nio.file.Path;
import java.time.Instant;

/** Wires real services against a temp SQLite file. */
public class TestSupport {
    public final MutableClock clock = new MutableClock(Instant.parse("2026-01-01T00:00:00Z"));
    public final CapturingOTPProvider otpProvider = new CapturingOTPProvider();
    public DatabaseConnection db;
    public UserRepository users;
    public SecurityRepository security;
    public CredentialRepository credentialsRepo;
    public VaultKeyManager vaultKeys;
    public LoginAttemptManager loginAttempts;
    public OTPService otpService;
    public AuthenticationService auth;
    public CredentialManager credentialManager;
    private final Path dbPath;

    public TestSupport(Path dir) {
        this.dbPath = dir.resolve("test.db");
        open();
    }

    public void open() {
        db = new DatabaseConnection("jdbc:sqlite:" + dbPath.toAbsolutePath());
        users = new UserRepository(db);
        security = new SecurityRepository(db);
        credentialsRepo = new CredentialRepository(db);
        vaultKeys = new VaultKeyManager();
        loginAttempts = new LoginAttemptManager(security, clock);
        otpService = new OTPService(security, otpProvider, clock);
        auth = new AuthenticationService(users, security, vaultKeys, loginAttempts, otpService);
        credentialManager = new CredentialManager(credentialsRepo, vaultKeys);
    }

    public void reopen() { db.close(); open(); }

    public void close() { db.close(); }

    public long signUpAlice() {
        auth.signUp("alice", "Master1!".toCharArray(), "Master1!".toCharArray(),
                "alice@example.com", "+12345678901");
        return users.findByUsername("alice").map(User::getId).orElseThrow();
    }
}
