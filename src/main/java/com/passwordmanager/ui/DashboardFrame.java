package com.passwordmanager.ui;

import com.passwordmanager.model.Credential;

import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.awt.event.*;
import java.util.List;

public class DashboardFrame extends JFrame {
    private final App app;
    private final DefaultTableModel model = new DefaultTableModel(
            new Object[]{"Name", "URL", "Username", "Category"}, 0) {
        @Override public boolean isCellEditable(int r, int c) { return false; }
    };
    private final JTable table = new JTable(model);
    private final JTextField searchField = Theme.textField();
    private final JComboBox<String> categoryBox = new JComboBox<>();
    private List<Credential> rows = List.of();
    private long lastActivity = System.currentTimeMillis();
    private Timer autoLockTimer;

    public DashboardFrame(App app) {
        this.app = app;
        Theme.applyToFrame(this, "Password Manager — Vault");
        setSize(980, 620);
        setMinimumSize(new Dimension(760, 480));
        setDefaultCloseOperation(WindowConstants.EXIT_ON_CLOSE);

        JPanel sidebar = new JPanel();
        sidebar.setBackground(Theme.PANEL);
        sidebar.setLayout(new BoxLayout(sidebar, BoxLayout.Y_AXIS));
        sidebar.setBorder(BorderFactory.createEmptyBorder(16, 14, 16, 14));
        sidebar.add(Theme.titleLabel("Vault"));
        sidebar.add(Box.createVerticalStrut(6));
        sidebar.add(Theme.muted("Signed in as " + app.currentUsername()));
        sidebar.add(Box.createVerticalStrut(18));

        JButton addBtn = Theme.primaryButton("＋ Add credential");
        JButton viewBtn = Theme.secondaryButton("View");
        JButton editBtn = Theme.secondaryButton("Edit");
        JButton deleteBtn = Theme.dangerButton("Delete");
        JButton settingsBtn = Theme.secondaryButton("Settings");
        JButton logoutBtn = Theme.secondaryButton("Lock / Logout");
        for (JButton b : new JButton[]{addBtn, viewBtn, editBtn, deleteBtn, settingsBtn, logoutBtn}) {
            b.setAlignmentX(Component.LEFT_ALIGNMENT);
            b.setMaximumSize(new Dimension(Integer.MAX_VALUE, 42));
            sidebar.add(b);
            sidebar.add(Box.createVerticalStrut(8));
        }

        JPanel main = new JPanel(new BorderLayout(10, 10));
        main.setBackground(Theme.BG);
        main.setBorder(BorderFactory.createEmptyBorder(14, 14, 14, 14));

        JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        toolbar.setBackground(Theme.BG);
        toolbar.add(Theme.label("Search:"));
        searchField.setPreferredSize(new Dimension(260, 32));
        toolbar.add(searchField);
        toolbar.add(Theme.label("Category:"));
        Theme.styleCombo(categoryBox);
        categoryBox.setPreferredSize(new Dimension(160, 32));
        toolbar.add(categoryBox);
        JButton clearBtn = Theme.secondaryButton("Clear filters");
        toolbar.add(clearBtn);
        main.add(toolbar, BorderLayout.NORTH);

        Theme.styleTable(table);
        JScrollPane scroll = new JScrollPane(table);
        scroll.getViewport().setBackground(Theme.PANEL);
        main.add(scroll, BorderLayout.CENTER);
        main.add(Theme.muted("Passwords are encrypted at rest. Use View to reveal a password (master password required)."),
                BorderLayout.SOUTH);

        add(sidebar, BorderLayout.WEST);
        add(main, BorderLayout.CENTER);

        addBtn.addActionListener(e -> new AddCredentialFrame(app, this::refresh).setVisible(true));
        viewBtn.addActionListener(e -> selected().ifPresent(c -> new ViewCredentialFrame(app, c).setVisible(true)));
        editBtn.addActionListener(e -> selected().ifPresent(c -> new EditCredentialFrame(app, c, this::refresh).setVisible(true)));
        deleteBtn.addActionListener(e -> selected().ifPresent(this::confirmDelete));
        settingsBtn.addActionListener(e -> new SettingsFrame(app).setVisible(true));
        logoutBtn.addActionListener(e -> app.lockToLogin("Vault locked."));

        searchField.getDocument().addDocumentListener(new javax.swing.event.DocumentListener() {
            public void insertUpdate(javax.swing.event.DocumentEvent e) { refresh(); }
            public void removeUpdate(javax.swing.event.DocumentEvent e) { refresh(); }
            public void changedUpdate(javax.swing.event.DocumentEvent e) { refresh(); }
        });
        categoryBox.addActionListener(e -> refresh());
        clearBtn.addActionListener(e -> { searchField.setText(""); categoryBox.setSelectedIndex(0); refresh(); });
        table.addMouseListener(new MouseAdapter() {
            @Override public void mouseClicked(MouseEvent e) {
                if (e.getClickCount() == 2) selected().ifPresent(c -> new ViewCredentialFrame(app, c).setVisible(true));
            }
        });

        registerActivityListeners(getContentPane());
        startAutoLockTimer();
        refresh();
    }

    public java.util.Optional<Credential> selected() {
        int r = table.getSelectedRow();
        if (r < 0 || r >= rows.size()) {
            JOptionPane.showMessageDialog(this, "Please select a credential first.",
                    "No selection", JOptionPane.INFORMATION_MESSAGE);
            return java.util.Optional.empty();
        }
        return java.util.Optional.of(rows.get(r));
    }

    private void confirmDelete(Credential c) {
        int ok = JOptionPane.showConfirmDialog(this,
                "Delete '" + c.getWebsiteName() + "'?\nThis cannot be undone.",
                "Confirm delete", JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE);
        if (ok == JOptionPane.YES_OPTION) {
            app.credentials().delete(c.getId(), app.currentUserId());
            refresh();
        }
    }

    public void refresh() {
        String term = searchField.getText();
        Object sel = categoryBox.getSelectedItem();
        String cat = (sel == null || sel.toString().equals("(All)")) ? "" : sel.toString();
        rows = app.credentials().search(app.currentUserId(), term, cat);
        model.setRowCount(0);
        for (Credential c : rows) {
            model.addRow(new Object[]{
                    nullToEmpty(c.getWebsiteName()), nullToEmpty(c.getWebsiteUrl()),
                    nullToEmpty(c.getAccountUsername()), nullToEmpty(c.getCategory())});
        }
        Object prev = categoryBox.getSelectedItem();
        categoryBox.removeAllItems();
        categoryBox.addItem("(All)");
        for (String c : app.credentials().categories(app.currentUserId())) categoryBox.addItem(c);
        if (prev != null) categoryBox.setSelectedItem(prev);
        if (table.getRowCount() > 0) table.setRowSelectionInterval(0, 0);
    }

    private static String nullToEmpty(String s) { return s == null ? "" : s; }

    // ---- auto-lock -----------------------------------------------------------
    private void registerActivityListeners(Container root) {
        MouseAdapter ma = new MouseAdapter() {
            @Override public void mouseMoved(MouseEvent e) { touch(); }
            @Override public void mousePressed(MouseEvent e) { touch(); }
            @Override public void mouseWheelMoved(MouseWheelEvent e) { touch(); }
        };
        KeyAdapter ka = new KeyAdapter() {
            @Override public void keyPressed(KeyEvent e) { touch(); }
        };
        java.util.function.Consumer<Component> walk = new java.util.function.Consumer<>() {
            @Override public void accept(Component comp) {
                comp.addMouseListener(ma);
                comp.addMouseMotionListener(ma);
                comp.addMouseWheelListener(ma);
                comp.addKeyListener(ka);
                if (comp instanceof Container ct) for (Component child : ct.getComponents()) accept(child);
            }
        };
        walk.accept(root);
    }

    private void touch() { lastActivity = System.currentTimeMillis(); }

    private void startAutoLockTimer() {
        autoLockTimer = new Timer(1000, e -> {
            int mins;
            try { mins = app.auth().getSecurity(app.currentUserId()).getAutoLockMinutes(); }
            catch (RuntimeException ex) { return; }
            if (mins > 0 && System.currentTimeMillis() - lastActivity > mins * 60_000L) {
                autoLockTimer.stop();
                app.lockToLogin("Vault locked due to inactivity.");
            }
        });
        autoLockTimer.start();
    }

    @Override public void dispose() {
        if (autoLockTimer != null) autoLockTimer.stop();
        super.dispose();
    }
}
