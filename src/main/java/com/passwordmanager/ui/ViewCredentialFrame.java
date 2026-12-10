package com.passwordmanager.ui;

import com.passwordmanager.model.Credential;

import javax.swing.*;
import java.awt.*;
import java.awt.datatransfer.StringSelection;

public class ViewCredentialFrame extends JFrame {
    private final App app;
    private final Credential credential;
    private final JLabel passwordLabel = new JLabel("••••••••••");
    private boolean revealed;
    private String revealedPassword; // held only while shown / just copied
    private Timer clipboardTimer;

    public ViewCredentialFrame(App app, Credential credential) {
        this.app = app;
        this.credential = credential;
        Theme.applyToFrame(this, "View Credential");
        setSize(520, 430);
        setResizable(false);

        JPanel card = Theme.cardPanel();
        card.setLayout(new GridBagLayout());
        GridBagConstraints g = new GridBagConstraints();
        g.insets = new Insets(6, 4, 6, 4);
        g.fill = GridBagConstraints.HORIZONTAL;
        g.gridx = 0; g.gridy = 0; g.gridwidth = 2;
        card.add(Theme.titleLabel(orEmpty(credential.getWebsiteName())), g);

        int y = 1;
        y = row(card, g, y, "URL", orEmpty(credential.getWebsiteUrl()));
        y = row(card, g, y, "Username / email", orEmpty(credential.getAccountUsername()));
        y = row(card, g, y, "Category", orEmpty(credential.getCategory()));
        y = row(card, g, y, "Notes", orEmpty(credential.getNotes()));

        g.gridx = 0; g.gridy = y++; g.gridwidth = 1;
        card.add(Theme.label("Password"), g);
        g.gridy = y++; g.gridwidth = 2;
        passwordLabel.setForeground(Theme.TEXT);
        passwordLabel.setFont(Theme.font(15));
        card.add(passwordLabel, g);

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        buttons.setBackground(Theme.PANEL);
        JButton toggle = Theme.primaryButton("Show");
        JButton copy = Theme.secondaryButton("Copy password");
        JButton close = Theme.secondaryButton("Close");
        buttons.add(toggle); buttons.add(copy); buttons.add(close);
        g.gridy = y++; card.add(buttons, g);
        g.gridy = y; card.add(Theme.muted("Revealing requires your master password. "
                + "Copied passwords auto-clear from the clipboard after ~20 seconds."), g);

        JPanel root = new JPanel(new GridBagLayout());
        root.setBackground(Theme.BG);
        root.add(card);
        add(root);

        toggle.addActionListener(e -> {
            if (revealed) {
                hidePassword();
                toggle.setText("Show");
            } else if (revealWithReauth()) {
                toggle.setText("Hide");
            }
        });
        copy.addActionListener(e -> copyPassword());
        close.addActionListener(e -> dispose());
        setDefaultCloseOperation(WindowConstants.DISPOSE_ON_CLOSE);
    }

    private int row(JPanel card, GridBagConstraints g, int y, String label, String value) {
        g.gridx = 0; g.gridy = y; g.gridwidth = 1; card.add(Theme.label(label + ":"), g);
        g.gridx = 1; g.gridwidth = 1;
        JLabel v = Theme.label(value);
        v.setFont(Theme.font(13));
        card.add(v, g);
        return y + 1;
    }

    private boolean revealWithReauth() {
        JPasswordField field = Theme.passwordField();
        int ok = JOptionPane.showConfirmDialog(this,
                new Object[]{Theme.label("Re-enter your master password to reveal:"), field},
                "Confirm identity", JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
        if (ok != JOptionPane.OK_OPTION) return false;
        char[] attempt = field.getPassword();
        boolean valid = app.auth().verifyMasterPassword(app.currentUserId(), attempt);
        App.zero(attempt);
        if (!valid) {
            JOptionPane.showMessageDialog(this, "Incorrect master password.",
                    "Authentication failed", JOptionPane.WARNING_MESSAGE);
            return false;
        }
        revealedPassword = app.credentials().decryptPassword(credential);
        passwordLabel.setText(revealedPassword);
        revealed = true;
        return true;
    }

    private void hidePassword() {
        revealed = false;
        revealedPassword = null;
        passwordLabel.setText("••••••••••");
    }

    private void copyPassword() {
        String toCopy = revealedPassword;
        if (toCopy == null) {
            if (!revealWithReauth()) return;
            toCopy = revealedPassword;
        }
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(toCopy), null);
        if (clipboardTimer != null) clipboardTimer.stop();
        final String copied = toCopy;
        clipboardTimer = new Timer(20_000, e -> {
            try {
                java.awt.datatransfer.Clipboard cb = Toolkit.getDefaultToolkit().getSystemClipboard();
                Object contents = cb.getData(java.awt.datatransfer.DataFlavor.stringFlavor);
                if (copied.equals(contents)) cb.setContents(new StringSelection(""), null);
            } catch (Exception ignored) { /* clipboard may hold non-text data */ }
        });
        clipboardTimer.setRepeats(false);
        clipboardTimer.start();
        JOptionPane.showMessageDialog(this, "Copied. The clipboard will auto-clear in ~20 seconds.",
                "Copied", JOptionPane.INFORMATION_MESSAGE);
        hidePassword();
    }

    @Override public void dispose() {
        if (clipboardTimer != null) clipboardTimer.stop();
        hidePassword();
        super.dispose();
    }

    private static String orEmpty(String s) { return s == null ? "" : s; }
}
