package com.passwordmanager.ui;

import com.passwordmanager.model.Credential;

import javax.swing.*;
import java.awt.*;

public class EditCredentialFrame extends JFrame {
    private final App app;
    private final Credential credential;
    private final CredentialForm form = new CredentialForm();
    private final Runnable onSaved;

    public EditCredentialFrame(App app, Credential credential, Runnable onSaved) {
        this.app = app;
        this.credential = credential;
        this.onSaved = onSaved;
        Theme.applyToFrame(this, "Edit Credential");
        setSize(520, 640);
        setResizable(false);

        form.nameField.setText(orEmpty(credential.getWebsiteName()));
        form.urlField.setText(orEmpty(credential.getWebsiteUrl()));
        form.usernameField.setText(orEmpty(credential.getAccountUsername()));
        form.categoryField.setText(orEmpty(credential.getCategory()));
        form.notesArea.setText(orEmpty(credential.getNotes()));
        form.passwordField.setText(""); // blank = keep existing password

        JPanel card = Theme.cardPanel();
        card.setLayout(new BorderLayout(0, 10));
        card.add(Theme.titleLabel("Edit credential"), BorderLayout.NORTH);
        JPanel wrap = new JPanel(new BorderLayout());
        wrap.setBackground(Theme.PANEL);
        wrap.add(form, BorderLayout.CENTER);
        wrap.add(Theme.muted("Leave password blank to keep the current one."), BorderLayout.NORTH);
        card.add(wrap, BorderLayout.CENTER);

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        buttons.setBackground(Theme.PANEL);
        JButton cancel = Theme.secondaryButton("Cancel");
        JButton save = Theme.primaryButton("Save changes");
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
            credential.setWebsiteName(form.nameField.getText().trim());
            credential.setWebsiteUrl(form.urlField.getText().trim());
            credential.setAccountUsername(form.usernameField.getText().trim());
            credential.setCategory(form.categoryField.getText().trim());
            credential.setNotes(form.notesArea.getText());
            app.credentials().update(credential, pw.length == 0 ? null : pw);
            if (onSaved != null) onSaved.run();
            dispose();
        } catch (RuntimeException ex) {
            form.error.setText("Could not save changes. Please try again.");
        } finally {
            App.zero(pw);
            form.passwordField.setText("");
        }
    }

    private static String orEmpty(String s) { return s == null ? "" : s; }
}
