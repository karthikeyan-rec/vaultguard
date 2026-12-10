package com.passwordmanager.app;

import com.passwordmanager.authentication.AuthenticationService;
import com.passwordmanager.authentication.ConsoleOTPProvider;
import com.passwordmanager.authentication.LoginAttemptManager;
import com.passwordmanager.authentication.OTPService;
import com.passwordmanager.database.CredentialRepository;
import com.passwordmanager.database.DatabaseConnection;
import com.passwordmanager.database.SecurityRepository;
import com.passwordmanager.database.UserRepository;
import com.passwordmanager.manager.CredentialManager;
import com.passwordmanager.security.VaultKeyManager;
import com.passwordmanager.web.WebServer;

import java.io.File;
import java.time.Clock;

/**
 * Web server entry point for the Password Manager website.
 * Port defaults to 8080 (override with -Dweb.port=8080).
 */
public class WebMain {
    public static void main(String[] args) throws Exception {
        String dbPath = System.getProperty("vault.db",
                new File(System.getProperty("user.dir"), "password_manager.db").getAbsolutePath());
        int port = Integer.parseInt(System.getProperty("web.port", "8080"));

        DatabaseConnection db = new DatabaseConnection("jdbc:sqlite:" + dbPath);
        UserRepository users = new UserRepository(db);
        SecurityRepository security = new SecurityRepository(db);
        CredentialRepository credentialsRepo = new CredentialRepository(db);
        VaultKeyManager vaultKeys = new VaultKeyManager();
        LoginAttemptManager loginAttempts = new LoginAttemptManager(security, Clock.systemUTC());
        OTPService otp = new OTPService(security, new ConsoleOTPProvider(), Clock.systemUTC());
        try {
            otp.setExpiryMinutes(Integer.parseInt(security.getSetting("otp_expiry_minutes", "5")));
        } catch (Exception ignored) {}

        AuthenticationService auth = new AuthenticationService(users, security, vaultKeys, loginAttempts, otp);
        CredentialManager credentials = new CredentialManager(credentialsRepo, vaultKeys);

        WebServer server = new WebServer(auth, credentials, vaultKeys, port);
        server.start();

        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            server.stop();
            db.close();
        }));

        System.out.println("Password Manager Web UI running at http://localhost:" + server.getPort());
        Thread.currentThread().join();
    }
}
