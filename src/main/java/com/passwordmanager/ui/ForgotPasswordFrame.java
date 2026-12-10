package com.passwordmanager.ui;

import com.passwordmanager.authentication.AuthException;

import javax.swing.*;
import java.awt.*;

/** Forgot-password: (a) recovery-code reset, or (b) explicit full vault wipe. */
public class ForgotPasswordFrame extends JFrame {
    private final App app;
    private final JTextField usernameField = Theme.textField();
    private final JTextField recoveryField = Theme.textField();
    private final JPasswordField newPw = Theme.passwordField();
    private final JPasswordField confirmPw = Theme.passwordField();
    private final JLabel error = Theme.errorLabel();

    public ForgotPasswordFrame(App app) {
        this.app = app;
        Theme.applyToFrame(this, "Password Manager — Forgot Password");
        setSize(480, 520);
        setResizable(false);
        setDefaultCloseOperation(WindowConstants.DISPOSE_ON_CLOSE);

        JPanel card = Theme.cardPanel();
        card.setLayout(new GridBagLayout());
        GridBagConstraints g = new GridBagConstraints();
        g.insets = new Insets(6, 4, 6, 4);
        g.fill = GridBagConstraints.HORIZONTAL;
        g.gridx = 0; g.gridy = 0; g.gridwidth = 2;
        card.add(Theme.titleLabel("Recover your vault"), g);
        g.gridy = 1; card.add(Theme.muted("<html>Enter your <b>Recovery Code</b> (shown once at sign-up) to set a new "
                + "master password. Your encrypted credentials are preserved — recovery never bypasses encryption.</html>"), g);

        int y = 2;
        y = row(card, g, y, "Username", usernameField);
        y = row(card, g, y, "Recovery Code", recoveryField);
        y = row(card, g, y, "New master password", newPw);
        y = row(card, g, y, "Confirm new master password", confirmPw);
        g.gridy = y++; card.add(error, g);

        JButton reset = Theme.primaryButton("Reset with Recovery Code");
        g.gridy = y++; card.add(reset, g);

        g.gridy = y++; card.add(Theme.muted("<html>No Recovery Code? The only remaining option is a full vault wipe — "
                + "every stored credential will be permanently deleted.</html>"), g);
        JButton wipe = Theme.dangerButton("Wipe vault and start over…");
        g.gridy = y++; card.add(wipe, g);
        JButton back = Theme.secondaryButton("Back to login");
        g.gridy = y; card.add(back, g);

        JPanel root = new JPanel(new GridBagLayout());
        root.setBackground(Theme.BG);
        root.add(card);
        add(root);

        reset.addActionListener(e -> doReset());
        wipe.addActionListener(e -> doWipe());
        back.addActionListener(e -> dispose());
    }

    private int row(JPanel card, GridBagConstraints g, int y, String label, JComponent field) {
        g.gridy = y++; card.add(Theme.label(label), g);
        g.gridy = y++; card.add(field, g);
        return y;
    }

    private void doReset() {
        error.setText("");
        char[] nw = newPw.getPassword();
        char[] cf = confirmPw.getPassword();
        try {
            app.auth().resetPasswordWithRecoveryCode(usernameField.getText(),
                    recoveryField.getText(), nw, cf);
            JOptionPane.showMessageDialog(this,
                    "Master password reset. You can now log in with your new password.",
                    "Password reset", JOptionPane.INFORMATION_MESSAGE);
            dispose();
        } catch (AuthException ex) {
            error.setText(ex.getMessage());
        } catch (RuntimeException ex) {
            error.setText("Reset failed. Please try again.");
        } finally {
            App.zero(nw); App.zero(cf);
        }
    }

    private void doWipe() {
        int ok = JOptionPane.showConfirmDialog(this,
                "Permanently delete the account and ALL stored credentials?\nThis cannot be undone.",
                "Vault wipe", JOptionPane.YES_NO_OPTION, JOptionPane.ERROR_MESSAGE);
        if (ok != JOptionPane.YES_OPTION) return;
        int ok2 = JOptionPane.showConfirmDialog(this, "Are you absolutely sure?", "Vault wipe",
                JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE);
        if (ok2 != JOptionPane.YES_OPTION) return;
        app.auth().wipeVault();
        dispose();
        for (Window w : Window.getWindows()) if (w.isShowing()) w.dispose();
        app.showSignup();
    }
}
