package com.passwordmanager.ui;

import com.passwordmanager.authentication.AuthException;
import com.passwordmanager.authentication.AuthenticationService;

import javax.swing.*;
import java.awt.*;
import java.time.Duration;
import java.util.Optional;

public class LoginFrame extends JFrame {
    private final App app;
    private final JTextField usernameField = Theme.textField();
    private final JPasswordField passwordField = Theme.passwordField();
    private final JLabel info = Theme.muted("");
    private final JLabel error = Theme.errorLabel();
    private final JLabel countdown = Theme.muted("");
    private final JButton loginBtn = Theme.primaryButton("Login");
    private Timer countdownTimer;

    public LoginFrame(App app) {
        this.app = app;
        Theme.applyToFrame(this, "Password Manager — Login");
        setSize(430, 520);
        setDefaultCloseOperation(WindowConstants.EXIT_ON_CLOSE);
        setResizable(false);

        JPanel card = Theme.cardPanel();
        card.setLayout(new GridBagLayout());
        GridBagConstraints g = new GridBagConstraints();
        g.insets = new Insets(6, 4, 6, 4);
        g.fill = GridBagConstraints.HORIZONTAL;
        g.gridx = 0; g.gridy = 0; g.gridwidth = 2;
        card.add(Theme.titleLabel("Personal Password Manager"), g);

        g.gridy = 1; card.add(Theme.muted("Sign in to unlock your vault"), g);
        g.gridy = 2; g.gridwidth = 1; card.add(Theme.label("Username"), g);
        g.gridy = 3; card.add(usernameField, g);
        g.gridy = 4; card.add(Theme.label("Master password"), g);
        g.gridy = 5; card.add(passwordField, g);
        g.gridy = 6; g.gridwidth = 2; card.add(error, g);
        g.gridy = 7; card.add(countdown, g);
        g.gridy = 8; card.add(loginBtn, g);
        g.gridy = 9; card.add(info, g);

        JPanel links = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 4));
        links.setBackground(Theme.PANEL);
        JButton forgot = Theme.secondaryButton("Forgot password?");
        forgot.addActionListener(e -> app.showForgot());
        links.add(forgot);
        if (!app.auth().hasAccount()) {
            JButton signup = Theme.secondaryButton("Create account");
            signup.addActionListener(e -> { dispose(); app.showSignup(); });
            links.add(signup);
        }
        g.gridy = 10; card.add(links, g);
        g.gridy = 11; card.add(Theme.muted("Single-user app. Vault data is AES-256-GCM encrypted."), g);

        JPanel root = new JPanel(new GridBagLayout());
        root.setBackground(Theme.BG);
        root.add(card);
        add(root);

        loginBtn.addActionListener(e -> doLogin());
        getRootPane().setDefaultButton(loginBtn);
        passwordField.addActionListener(e -> doLogin());
        usernameField.addActionListener(e -> passwordField.requestFocusInWindow());
        usernameField.addFocusListener(new java.awt.event.FocusAdapter() {
            @Override public void focusLost(java.awt.event.FocusEvent e) { startCountdownIfLocked(); }
        });
        startCountdownIfLocked();
    }

    public void setInfo(String msg) { info.setText(msg == null ? "" : msg); }

    private void startCountdownIfLocked() {
        Optional<Duration> rem = app.auth().remainingLockForUsername(usernameField.getText());
        if (countdownTimer != null) countdownTimer.stop();
        if (rem.isEmpty()) { countdown.setText(""); loginBtn.setEnabled(true); return; }
        loginBtn.setEnabled(false);
        countdownTimer = new Timer(250, e -> {
            Optional<Duration> r = app.auth().remainingLockForUsername(usernameField.getText());
            if (r.isEmpty()) {
                countdown.setText("");
                loginBtn.setEnabled(true);
                countdownTimer.stop();
            } else {
                countdown.setText("Account locked. Try again in " + format(r.get()) + ".");
            }
        });
        countdownTimer.start();
    }

    private static String format(Duration d) {
        long s = Math.max(0, d.toSeconds());
        if (s >= 3600) return (s / 3600) + "h " + ((s % 3600) / 60) + "m";
        if (s >= 60) return (s / 60) + "m " + (s % 60) + "s";
        return s + "s";
    }

    private void doLogin() {
        error.setText("");
        String username = usernameField.getText().trim();
        char[] pw = passwordField.getPassword();
        try {
            AuthenticationService.LoginResult r = app.auth().login(username, pw);
            passwordField.setText("");
            dispose();
            if (r.status() == AuthenticationService.Status.OTP_REQUIRED) {
                app.showOtp(r.userId());
            } else {
                app.showDashboard(r.userId(), username);
            }
        } catch (AuthException.AccountLocked locked) {
            error.setText(locked.getMessage());
            startCountdownIfLocked();
            passwordField.setText("");
        } catch (AuthException ex) {
            error.setText(ex.getMessage());
            startCountdownIfLocked();
        } catch (RuntimeException ex) {
            error.setText("Something went wrong. Please try again.");
            passwordField.setText("");
        } finally {
            App.zero(pw);
        }
    }
}
