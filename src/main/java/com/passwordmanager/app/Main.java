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
import com.passwordmanager.ui.App;

import javax.swing.SwingUtilities;
import java.io.File;
import java.time.Clock;

/**
 * Entry point. DB file: {@code password_manager.db} in the working directory
 * (override with -Dvault.db=<path>). First run (no account) opens Sign Up;
 * later runs open Login. Sign Up is unreachable once an account exists.
 */
public class Main {
    public static void main(String[] args) throws Exception {
        for (String arg : args) {
            if ("--web".equalsIgnoreCase(arg)) {
                WebMain.main(args);
                return;
            }
        }
        String dbPath = System.getProperty("vault.db",
                new File(System.getProperty("user.dir"), "password_manager.db").getAbsolutePath());
        DatabaseConnection db = new DatabaseConnection("jdbc:sqlite:" + dbPath);

        UserRepository users = new UserRepository(db);
        SecurityRepository security = new SecurityRepository(db);
        CredentialRepository credentialsRepo = new CredentialRepository(db);
        VaultKeyManager vaultKeys = new VaultKeyManager();
        LoginAttemptManager loginAttempts = new LoginAttemptManager(security, Clock.systemUTC());
        // DEV delivery: ConsoleOTPProvider prints codes to stdout (labelled dev-mode).
        // Swap in a real SmtpOTPProvider only after implementing + testing it.
        OTPService otp = new OTPService(security, new ConsoleOTPProvider(), Clock.systemUTC());
        try { otp.setExpiryMinutes(Integer.parseInt(security.getSetting("otp_expiry_minutes", "5"))); }
        catch (Exception ignored) { /* keep default 5 */ }

        AuthenticationService auth = new AuthenticationService(users, security, vaultKeys, loginAttempts, otp);
        CredentialManager credentials = new CredentialManager(credentialsRepo, vaultKeys);
        App app = new App(auth, credentials, vaultKeys);

        Runtime.getRuntime().addShutdownHook(new Thread(db::close));

        SwingUtilities.invokeLater(() -> {
            try {
                javax.swing.UIManager.setLookAndFeel(javax.swing.UIManager.getSystemLookAndFeelClassName());
            } catch (Exception ignored) { /* keep default L&F */ }
            if (auth.hasAccount()) app.showLogin();
            else app.showSignup();
        });
    }
}
