package com.passwordmanager.ui;

import com.passwordmanager.authentication.AuthException;
import com.passwordmanager.authentication.OTPService;

import javax.swing.*;
import java.awt.*;

public class OtpFrame extends JFrame {
    private final App app;
    private final long userId;
    private final JTextField codeField = Theme.textField();
    private final JLabel error = Theme.errorLabel();

    public OtpFrame(App app, long userId) {
        this.app = app;
        this.userId = userId;
        Theme.applyToFrame(this, "Password Manager — Verification");
        setSize(420, 320);
        setDefaultCloseOperation(WindowConstants.EXIT_ON_CLOSE);
        setResizable(false);

        JPanel card = Theme.cardPanel();
        card.setLayout(new GridBagLayout());
        GridBagConstraints g = new GridBagConstraints();
        g.insets = new Insets(6, 4, 6, 4);
        g.fill = GridBagConstraints.HORIZONTAL;
        g.gridx = 0; g.gridy = 0; g.gridwidth = 2;
        card.add(Theme.titleLabel("Enter verification code"), g);
        g.gridy = 1; card.add(Theme.muted("<html>We sent a 6-digit code to your email/phone.<br/>"
                + "It expires soon and allows 3 attempts.</html>"), g);
        g.gridy = 2; card.add(Theme.label("6-digit code"), g);
        g.gridy = 3; card.add(codeField, g);
        g.gridy = 4; card.add(error, g);

        JButton verify = Theme.primaryButton("Verify");
        g.gridy = 5; card.add(verify, g);
        JButton resend = Theme.secondaryButton("Resend code");
        g.gridy = 6; card.add(resend, g);
        JButton back = Theme.secondaryButton("Back to login");
        g.gridy = 7; card.add(back, g);

        JPanel root = new JPanel(new GridBagLayout());
        root.setBackground(Theme.BG);
        root.add(card);
        add(root);

        verify.addActionListener(e -> doVerify());
        codeField.addActionListener(e -> doVerify());
        getRootPane().setDefaultButton(verify);
        resend.addActionListener(e -> {
            try {
                app.auth().resendOtp(userId);
                error.setText("");
                codeField.setText("");
            } catch (AuthException ex) {
                error.setText(ex.getMessage());
            }
        });
        back.addActionListener(e -> { app.auth().logout(); dispose(); app.showLogin(); });
    }

    private void doVerify() {
        error.setText("");
        OTPService.VerifyResult r = app.auth().verifyOtp(userId, codeField.getText().trim());
        switch (r) {
            case SUCCESS -> { dispose(); app.showDashboard(userId, app.auth().usernameOf(userId)); }
            case WRONG_CODE -> error.setText("Incorrect code. Please try again.");
            case EXPIRED -> { error.setText("Code expired. Request a new one."); app.auth().logout(); }
            case ATTEMPTS_EXCEEDED -> {
                error.setText("Too many incorrect attempts. Returning to login…");
                app.auth().logout();
                dispose();
                app.showLogin();
            }
            case NO_ACTIVE_OTP -> error.setText("No active code. Please log in again.");
        }
        if (r != OTPService.VerifyResult.SUCCESS) codeField.setText("");
    }

}
