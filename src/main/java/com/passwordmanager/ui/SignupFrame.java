package com.passwordmanager.ui;

import com.passwordmanager.authentication.AuthException;

import javax.swing.*;
import java.awt.*;

public class SignupFrame extends JFrame {
    private final App app;
    private final JTextField usernameField = Theme.textField();
    private final JPasswordField pwField = Theme.passwordField();
    private final JPasswordField confirmField = Theme.passwordField();
    private final JTextField emailField = Theme.textField();
    private final JTextField phoneField = Theme.textField();
    private final JLabel error = Theme.errorLabel();

    public SignupFrame(App app) {
        this.app = app;
        Theme.applyToFrame(this, "Password Manager — Sign Up");
        setSize(460, 620);
        setDefaultCloseOperation(WindowConstants.EXIT_ON_CLOSE);
        setResizable(false);

        JPanel card = Theme.cardPanel();
        card.setLayout(new GridBagLayout());
        GridBagConstraints g = new GridBagConstraints();
        g.insets = new Insets(5, 4, 5, 4);
        g.fill = GridBagConstraints.HORIZONTAL;
        g.gridx = 0; g.gridy = 0; g.gridwidth = 2;
        card.add(Theme.titleLabel("Create your vault"), g);

        int y = 1;
        g.gridy = y++; card.add(Theme.muted("One master password protects everything. It is never stored."), g);
        y = addField(card, g, y, Theme.label("Username"), usernameField);
        y = addField(card, g, y, Theme.label("Master password (≥8 chars, uppercase, digit, special)"), pwField);
        y = addField(card, g, y, Theme.label("Confirm master password"), confirmField);
        y = addField(card, g, y, Theme.label("Email (used for OTP delivery)"), emailField);
        y = addField(card, g, y, Theme.label("Phone (optional, 10–15 digits)"), phoneField);

        g.gridy = y++; card.add(error, g);
        JButton create = Theme.primaryButton("Create account");
        g.gridy = y++; card.add(create, g);
        g.gridy = y; card.add(Theme.muted("You will receive a one-time Recovery Code — store it safely."), g);

        JPanel root = new JPanel(new GridBagLayout());
        root.setBackground(Theme.BG);
        root.add(card);
        add(root);

        create.addActionListener(e -> doSignup());
        getRootPane().setDefaultButton(create);
    }

    private int addField(JPanel card, GridBagConstraints g, int y, JLabel lab, JComponent field) {
        g.gridy = y++; card.add(lab, g);
        g.gridy = y++; card.add(field, g);
        return y;
    }

    private void doSignup() {
        error.setText("");
        char[] pw = pwField.getPassword();
        char[] cf = confirmField.getPassword();
        try {
            String recovery = app.auth().signUp(usernameField.getText(), pw, cf,
                    emailField.getText(), phoneField.getText());
            JTextArea area = new JTextArea(recovery);
            area.setEditable(false);
            area.setFont(new Font("Consolas", Font.BOLD, 16));
            area.setBackground(Theme.FIELD);
            area.setForeground(Theme.TEXT);
            JOptionPane.showMessageDialog(this,
                    new Object[]{"Save this Recovery Code somewhere safe.\n"
                            + "It is the ONLY way to recover your vault if you forget\n"
                            + "your master password. It will not be shown again:\n\n", area},
                    "Your Recovery Code", JOptionPane.WARNING_MESSAGE);
            dispose();
            app.showLogin();
        } catch (AuthException ex) {
            error.setText("<html><div style='width:360px'>" + ex.getMessage() + "</div></html>");
        } catch (RuntimeException ex) {
            error.setText("Could not create the account. Please check your input and try again.");
        } finally {
            App.zero(pw); App.zero(cf);
        }
    }
}
