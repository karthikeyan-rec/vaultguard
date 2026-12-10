package com.passwordmanager.ui;

import javax.swing.*;
import java.awt.*;

public class AddCredentialFrame extends JFrame {
    private final App app;
    private final CredentialForm form = new CredentialForm();
    private final Runnable onSaved;

    public AddCredentialFrame(App app, Runnable onSaved) {
        this.app = app;
        this.onSaved = onSaved;
        Theme.applyToFrame(this, "Add Credential");
        setSize(520, 640);
        setResizable(false);

        JPanel card = Theme.cardPanel();
        card.setLayout(new BorderLayout(0, 10));
        card.add(Theme.titleLabel("Add credential"), BorderLayout.NORTH);
        card.add(form, BorderLayout.CENTER);

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        buttons.setBackground(Theme.PANEL);
        JButton cancel = Theme.secondaryButton("Cancel");
        JButton save = Theme.primaryButton("Save");
        buttons.add(cancel); buttons.add(save);
        card.add(buttons, BorderLayout.SOUTH);

        JPanel root = new JPanel(new GridBagLayout());
        root.setBackground(Theme.BG);
        root.add(card);
        add(root);

        save.addActionListener(e -> doSave());
        cancel.addActionListener(e -> dispose());
        getRootPane().setDefaultButton(save);
    }

    private void doSave() {
        if (!form.validateName()) return;
        char[] pw = form.passwordField.getPassword();
        try {
            app.credentials().add(app.currentUserId(),
                    form.nameField.getText().trim(),
                    form.urlField.getText().trim(),
                    form.usernameField.getText().trim(),
                    pw,
                    form.categoryField.getText().trim(),
                    form.notesArea.getText());
            if (onSaved != null) onSaved.run();
            dispose();
        } catch (RuntimeException ex) {
            form.error.setText("Could not save the credential. Please try again.");
        } finally {
            App.zero(pw);
            form.passwordField.setText("");
        }
    }
}
