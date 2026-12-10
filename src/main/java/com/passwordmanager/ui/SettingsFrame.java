package com.passwordmanager.ui;

import com.passwordmanager.authentication.AuthException;
import com.passwordmanager.database.SecurityRecord;

import javax.swing.*;
import java.awt.*;

public class SettingsFrame extends JFrame {
    private final App app;
    private final JCheckBox otpToggle = new JCheckBox("Enable OTP after password (recommended)");
    private final JComboBox<String> lockoutBox = new JComboBox<>(new String[]{"12 hours", "24 hours"});
    private final JComboBox<String> autoLockBox = new JComboBox<>(new String[]{"1 minute", "5 minutes", "15 minutes", "30 minutes", "Never (0)"});
    private final JComboBox<String> otpExpiryBox = new JComboBox<>(new String[]{"2 minutes", "5 minutes", "10 minutes"});
    private final JPasswordField currentPw = Theme.passwordField();
    private final JPasswordField newPw = Theme.passwordField();
    private final JPasswordField confirmPw = Theme.passwordField();
    private final JLabel error = Theme.errorLabel();
    private final JLabel info = Theme.muted("");

    public SettingsFrame(App app) {
        this.app = app;
        Theme.applyToFrame(this, "Settings");
        setSize(540, 640);
        setResizable(false);
        setDefaultCloseOperation(WindowConstants.DISPOSE_ON_CLOSE);

        SecurityRecord sec = app.auth().getSecurity(app.currentUserId());
        otpToggle.setSelected(sec.isOtpEnabled());
        otpToggle.setBackground(Theme.PANEL);
        otpToggle.setForeground(Theme.TEXT);
        otpToggle.setFont(Theme.font(13));

        lockoutBox.setSelectedItem(sec.getLockoutLongHours() == 24 ? "24 hours" : "12 hours");
        autoLockBox.setSelectedItem(switch (sec.getAutoLockMinutes()) {
            case 1 -> "1 minute"; case 15 -> "15 minutes"; case 30 -> "30 minutes"; case 0 -> "Never (0)"; default -> "5 minutes";
        });
        otpExpiryBox.setSelectedItem(switch (app.auth().getOtpExpiryMinutes()) {
            case 2 -> "2 minutes"; case 10 -> "10 minutes"; default -> "5 minutes";
        });
        for (JComboBox<String> b : new JComboBox[]{lockoutBox, autoLockBox, otpExpiryBox}) Theme.styleCombo(b);

        JPanel card = Theme.cardPanel();
        card.setLayout(new GridBagLayout());
        GridBagConstraints g = new GridBagConstraints();
        g.insets = new Insets(6, 4, 6, 4);
        g.fill = GridBagConstraints.HORIZONTAL;
        g.gridx = 0; g.gridy = 0; g.gridwidth = 2;
        card.add(Theme.titleLabel("Settings"), g);

        int y = 1;
        g.gridy = y++; card.add(otpToggle, g);
        y = row(card, g, y, "OTP expiry", otpExpiryBox);
        y = row(card, g, y, "Long lockout (after 2nd × 3 failures)", lockoutBox);
        y = row(card, g, y, "Auto-lock after inactivity", autoLockBox);

        JButton saveSettings = Theme.primaryButton("Save settings");
        g.gridy = y++; card.add(saveSettings, g);
        g.gridy = y++; card.add(info, g);

        g.gridy = y++; card.add(Theme.titleLabel("Change master password"), g);
        y = row(card, g, y, "Current master password", currentPw);
        y = row(card, g, y, "New master password", newPw);
        y = row(card, g, y, "Confirm new master password", confirmPw);
        g.gridy = y++; card.add(error, g);

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 4));
        buttons.setBackground(Theme.PANEL);
        JButton cancel = Theme.secondaryButton("Close");
        JButton change = Theme.primaryButton("Change password");
        buttons.add(cancel); buttons.add(change);
        g.gridy = y; card.add(buttons, g);

        JPanel root = new JPanel(new GridBagLayout());
        root.setBackground(Theme.BG);
        root.add(card);
        add(root);

        saveSettings.addActionListener(e -> {
            int otpMins = parseMinutes(otpExpiryBox.getSelectedItem().toString(), 5);
            int lockHours = "24 hours".equals(lockoutBox.getSelectedItem()) ? 24 : 12;
            int auto = parseMinutes(autoLockBox.getSelectedItem().toString(), 5);
            app.auth().saveSettings(app.currentUserId(), otpToggle.isSelected(), lockHours, auto, otpMins);
            info.setText("Settings saved.");
            error.setText("");
        });
        change.addActionListener(e -> doChangePassword());
        cancel.addActionListener(e -> dispose());
    }

    private int row(JPanel card, GridBagConstraints g, int y, String label, JComponent field) {
        g.gridy = y++; card.add(Theme.label(label), g);
        g.gridy = y++; card.add(field, g);
        return y;
    }

    private static int parseMinutes(String s, int def) {
        try {
            String n = s.replaceAll("[^0-9]", "");
            return n.isEmpty() ? def : Integer.parseInt(n);
        } catch (Exception e) { return def; }
    }

    private void doChangePassword() {
        error.setText(""); info.setText("");
        char[] cur = currentPw.getPassword();
        char[] nw = newPw.getPassword();
        char[] cf = confirmPw.getPassword();
        try {
            app.auth().changeMasterPassword(app.currentUserId(), cur, nw, cf);
            info.setText("Master password changed. Your vault contents are unchanged.");
            currentPw.setText(""); newPw.setText(""); confirmPw.setText("");
        } catch (AuthException ex) {
            error.setText(ex.getMessage());
        } catch (RuntimeException ex) {
            error.setText("Could not change the master password. Please try again.");
        } finally {
            App.zero(cur); App.zero(nw); App.zero(cf);
        }
    }
}
