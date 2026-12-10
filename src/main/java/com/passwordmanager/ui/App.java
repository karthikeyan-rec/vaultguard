package com.passwordmanager.ui;

import com.passwordmanager.authentication.AuthenticationService;
import com.passwordmanager.manager.CredentialManager;
import com.passwordmanager.security.VaultKeyManager;

import javax.swing.*;
import java.awt.Window;
import java.util.Arrays;

/** Navigation/coordinator between screens; owns the shared services. */
public class App {
    private final AuthenticationService auth;
    private final CredentialManager credentials;
    private final VaultKeyManager vaultKeys;

    private long currentUserId;
    private String currentUsername;
    private String lockMessage;

    public App(AuthenticationService auth, CredentialManager credentials, VaultKeyManager vaultKeys) {
        this.auth = auth;
        this.credentials = credentials;
        this.vaultKeys = vaultKeys;
    }

    public AuthenticationService auth() { return auth; }
    public CredentialManager credentials() { return credentials; }
    public VaultKeyManager vaultKeys() { return vaultKeys; }
    public long currentUserId() { return currentUserId; }
    public String currentUsername() { return currentUsername; }

    public void showLogin() {
        SwingUtilities.invokeLater(() -> {
            LoginFrame f = new LoginFrame(this);
            if (lockMessage != null) { f.setInfo(lockMessage); lockMessage = null; }
            f.setVisible(true);
        });
    }

    public void showSignup() {
        SwingUtilities.invokeLater(() -> new SignupFrame(this).setVisible(true));
    }

    public void showOtp(long userId) {
        SwingUtilities.invokeLater(() -> new OtpFrame(this, userId).setVisible(true));
    }

    public void showDashboard(long userId, String username) {
        this.currentUserId = userId;
        this.currentUsername = username;
        SwingUtilities.invokeLater(() -> new DashboardFrame(this).setVisible(true));
    }

    public void showForgot() {
        SwingUtilities.invokeLater(() -> new ForgotPasswordFrame(this).setVisible(true));
    }

    /** Clears key material and returns to the login screen (logout / auto-lock). */
    public void lockToLogin(String message) {
        auth.logout();
        currentUserId = 0;
        currentUsername = null;
        lockMessage = message;
        for (Window w : Window.getWindows()) {
            if (w.isShowing()) w.dispose();
        }
        showLogin();
    }

    static void zero(char[] a) { if (a != null) Arrays.fill(a, '\0'); }

    static String str(char[] a) { return a == null ? "" : new String(a); }
}
