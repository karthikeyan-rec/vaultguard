package com.passwordmanager.ui;

import javax.swing.*;
import javax.swing.table.JTableHeader;
import javax.swing.border.Border;
import javax.swing.border.CompoundBorder;
import javax.swing.border.EmptyBorder;
import javax.swing.border.LineBorder;
import java.awt.*;

/** Shared dark navy/black theme with blue accents and card-style panels. */
public final class Theme {
    public static final Color BG = new Color(0x0B, 0x12, 0x20);
    public static final Color PANEL = new Color(0x13, 0x1E, 0x33);
    public static final Color FIELD = new Color(0x0F, 0x19, 0x2B);
    public static final Color ACCENT = new Color(0x38, 0xBD, 0xF8);
    public static final Color ACCENT_DARK = new Color(0x02, 0x84, 0xC7);
    public static final Color TEXT = new Color(0xE2, 0xE8, 0xF0);
    public static final Color MUTED = new Color(0x94, 0xA3, 0xB8);
    public static final Color ERROR = new Color(0xF8, 0x71, 0x71);
    public static final Color BORDER = new Color(0x1E, 0x3A, 0x5F);

    private Theme() {}

    public static Font font(int size) { return new Font("Segoe UI", Font.PLAIN, size); }
    public static Font fontBold(int size) { return new Font("Segoe UI", Font.BOLD, size); }

    public static void applyToFrame(JFrame f, String title) {
        f.setTitle(title);
        f.getContentPane().setBackground(BG);
        f.setLocationRelativeTo(null);
    }

    public static JPanel cardPanel() {
        JPanel p = new JPanel();
        p.setBackground(PANEL);
        Border line = new LineBorder(BORDER, 1, true);
        p.setBorder(new CompoundBorder(line, new EmptyBorder(18, 20, 18, 20)));
        return p;
    }

    public static JLabel label(String text) {
        JLabel l = new JLabel(text);
        l.setForeground(TEXT);
        l.setFont(font(13));
        return l;
    }

    public static JLabel titleLabel(String text) {
        JLabel l = new JLabel(text);
        l.setForeground(TEXT);
        l.setFont(fontBold(22));
        return l;
    }

    public static JLabel muted(String text) {
        JLabel l = new JLabel(text);
        l.setForeground(MUTED);
        l.setFont(font(12));
        return l;
    }

    public static JLabel errorLabel() {
        JLabel l = new JLabel("");
        l.setForeground(ERROR);
        l.setFont(font(12));
        return l;
    }

    public static JTextField textField() {
        JTextField f = new JTextField();
        styleField(f);
        return f;
    }

    public static JPasswordField passwordField() {
        JPasswordField f = new JPasswordField();
        styleField(f);
        return f;
    }

    private static void styleField(JComponent f) {
        f.setBackground(FIELD);
        f.setForeground(TEXT);
        if (f instanceof javax.swing.text.JTextComponent tc) tc.setCaretColor(TEXT);
        f.setFont(font(14));
        f.setBorder(new CompoundBorder(new LineBorder(BORDER, 1, true), new EmptyBorder(6, 8, 6, 8)));
    }

    public static JButton primaryButton(String text) {
        JButton b = new JButton(text);
        b.setBackground(ACCENT_DARK);
        b.setForeground(Color.WHITE);
        b.setFont(fontBold(14));
        b.setFocusPainted(false);
        b.setBorder(new EmptyBorder(9, 16, 9, 16));
        b.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        return b;
    }

    public static JButton secondaryButton(String text) {
        JButton b = new JButton(text);
        b.setBackground(PANEL);
        b.setForeground(ACCENT);
        b.setFont(font(13));
        b.setFocusPainted(false);
        b.setBorder(new CompoundBorder(new LineBorder(BORDER, 1, true), new EmptyBorder(8, 14, 8, 14)));
        b.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        return b;
    }

    public static JButton dangerButton(String text) {
        JButton b = secondaryButton(text);
        b.setForeground(ERROR);
        return b;
    }

    public static void styleCombo(JComboBox<?> c) {
        c.setBackground(FIELD);
        c.setForeground(TEXT);
        c.setFont(font(13));
    }

    public static void styleTable(JTable t) {
        t.setBackground(PANEL);
        t.setForeground(TEXT);
        t.setGridColor(BORDER);
        t.setFont(font(13));
        t.setRowHeight(26);
        t.setSelectionBackground(ACCENT_DARK);
        t.setSelectionForeground(Color.WHITE);
        JTableHeader h = t.getTableHeader();
        h.setBackground(BG);
        h.setForeground(ACCENT);
        h.setFont(fontBold(12));
    }
}
