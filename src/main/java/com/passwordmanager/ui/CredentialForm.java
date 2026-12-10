package com.passwordmanager.ui;

import com.passwordmanager.manager.CredentialManager;

import javax.swing.*;
import java.awt.*;

/** Shared form fields for Add/Edit credential screens. */
class CredentialForm extends JPanel {
    final JTextField nameField = Theme.textField();
    final JTextField urlField = Theme.textField();
    final JTextField usernameField = Theme.textField();
    final JPasswordField passwordField = Theme.passwordField();
    final JTextField categoryField = Theme.textField();
    final JTextArea notesArea = new JTextArea(4, 28);
    final JLabel error = Theme.errorLabel();

    CredentialForm() {
        setBackground(Theme.PANEL);
        setLayout(new GridBagLayout());
        GridBagConstraints g = new GridBagConstraints();
        g.insets = new Insets(5, 4, 5, 4);
        g.fill = GridBagConstraints.HORIZONTAL;
        g.gridx = 0; g.weightx = 1;
        int y = 0;
        y = row(g, y, "Website / app name *", nameField);
        y = row(g, y, "URL", urlField);
        y = row(g, y, "Username / email", usernameField);

        g.gridy = y++; add(Theme.label("Password"), g);
        JPanel pwRow = new JPanel(new BorderLayout(6, 0));
        pwRow.setBackground(Theme.PANEL);
        pwRow.add(passwordField, BorderLayout.CENTER);
        JButton gen = Theme.secondaryButton("Generate");
        gen.addActionListener(e -> passwordField.setText(CredentialManager.generatePassword(20)));
        pwRow.add(gen, BorderLayout.EAST);
        g.gridy = y++; add(pwRow, g);

        y = row(g, y, "Category (e.g. Social, Work, Finance)", categoryField);
        g.gridy = y++; add(Theme.label("Notes"), g);
        notesArea.setBackground(Theme.FIELD);
        notesArea.setForeground(Theme.TEXT);
        notesArea.setCaretColor(Theme.TEXT);
        notesArea.setFont(Theme.font(13));
        notesArea.setBorder(BorderFactory.createLineBorder(Theme.BORDER));
        g.gridy = y++; add(new JScrollPane(notesArea), g);
        g.gridy = y; add(error, g);
    }

    private int row(GridBagConstraints g, int y, String label, JComponent field) {
        g.gridy = y++; add(Theme.label(label), g);
        g.gridy = y++; add(field, g);
        return y;
    }

    boolean validateName() {
        if (nameField.getText().trim().isEmpty()) {
            error.setText("Website / app name is required.");
            return false;
        }
        error.setText("");
        return true;
    }
}
