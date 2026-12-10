package com.passwordmanager.database;

import com.passwordmanager.model.Credential;

import java.sql.*;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * All SQL for the {@code credentials} table lives here.
 * Passwords reach this layer already encrypted (CredentialManager encrypts
 * before calling the repository; decryption happens after loading).
 */
public class CredentialRepository {
    private final DatabaseConnection db;

    public CredentialRepository(DatabaseConnection db) { this.db = db; }

    /** Inserts a row (password fields may be empty placeholders) and returns the new id. */
    public long insert(Credential c) {
        String sql = "INSERT INTO credentials(user_id,website_name,website_url,account_username,"
                + "encrypted_password,nonce,category,notes,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)";
        try (PreparedStatement ps = db.getConnection().prepareStatement(sql, PreparedStatement.RETURN_GENERATED_KEYS)) {
            bind(ps, c);
            ps.executeUpdate();
            try (ResultSet keys = ps.getGeneratedKeys()) {
                if (keys.next()) return keys.getLong(1);
                throw new SQLException("No generated key");
            }
        } catch (SQLException e) { throw new DatabaseConnection.DatabaseException("insert credential failed", e); }
    }

    public void update(Credential c) {
        String sql = "UPDATE credentials SET website_name=?,website_url=?,account_username=?,"
                + "encrypted_password=?,nonce=?,category=?,notes=?,updated_at=? WHERE id=? AND user_id=?";
        try (PreparedStatement ps = db.getConnection().prepareStatement(sql)) {
            ps.setString(1, c.getWebsiteName());
            ps.setString(2, c.getWebsiteUrl());
            ps.setString(3, c.getAccountUsername());
            ps.setBytes(4, nz(c.getEncryptedPassword()));
            ps.setBytes(5, nz(c.getNonce()));
            ps.setString(6, c.getCategory());
            ps.setString(7, c.getNotes());
            ps.setString(8, LocalDateTime.now().toString());
            ps.setLong(9, c.getId());
            ps.setLong(10, c.getUserId());
            ps.executeUpdate();
        } catch (SQLException e) { throw new DatabaseConnection.DatabaseException("update credential failed", e); }
    }

    public boolean delete(long id, long userId) {
        try (PreparedStatement ps = db.getConnection().prepareStatement(
                "DELETE FROM credentials WHERE id=? AND user_id=?")) {
            ps.setLong(1, id);
            ps.setLong(2, userId);
            return ps.executeUpdate() > 0;
        } catch (SQLException e) { throw new DatabaseConnection.DatabaseException("delete credential failed", e); }
    }

    public Optional<Credential> findById(long id, long userId) {
        try (PreparedStatement ps = db.getConnection().prepareStatement(
                "SELECT * FROM credentials WHERE id=? AND user_id=?")) {
            ps.setLong(1, id);
            ps.setLong(2, userId);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? Optional.of(map(rs)) : Optional.empty();
            }
        } catch (SQLException e) { throw new DatabaseConnection.DatabaseException("find credential failed", e); }
    }

    public List<Credential> findByUser(long userId) {
        return query("SELECT * FROM credentials WHERE user_id=? ORDER BY website_name COLLATE NOCASE ASC",
                ps -> ps.setLong(1, userId));
    }

    /** Search across name/URL/username; optional exact category filter; alphabetical. */
    public List<Credential> search(long userId, String term, String category) {
        StringBuilder sql = new StringBuilder("SELECT * FROM credentials WHERE user_id=?");
        boolean hasTerm = term != null && !term.trim().isEmpty();
        boolean hasCat = category != null && !category.isEmpty();
        if (hasTerm) sql.append(" AND (website_name LIKE ? OR website_url LIKE ? OR account_username LIKE ?)");
        if (hasCat) sql.append(" AND category = ?");
        sql.append(" ORDER BY website_name COLLATE NOCASE ASC");
        String like = hasTerm ? "%" + term.trim() + "%" : null;
        return query(sql.toString(), ps -> {
            int i = 1;
            ps.setLong(i++, userId);
            if (hasTerm) { ps.setString(i++, like); ps.setString(i++, like); ps.setString(i++, like); }
            if (hasCat) ps.setString(i++, category);
        });
    }

    public List<String> findCategories(long userId) {
        List<String> out = new ArrayList<>();
        try (PreparedStatement ps = db.getConnection().prepareStatement(
                "SELECT DISTINCT category FROM credentials WHERE user_id=? AND category IS NOT NULL AND category<>'' ORDER BY category")) {
            ps.setLong(1, userId);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) out.add(rs.getString(1));
            }
        } catch (SQLException e) { throw new DatabaseConnection.DatabaseException("find categories failed", e); }
        return out;
    }

    @FunctionalInterface
    private interface Binder { void bind(PreparedStatement ps) throws SQLException; }

    private List<Credential> query(String sql, Binder binder) {
        List<Credential> out = new ArrayList<>();
        try (PreparedStatement ps = db.getConnection().prepareStatement(sql)) {
            binder.bind(ps);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) out.add(map(rs));
            }
        } catch (SQLException e) { throw new DatabaseConnection.DatabaseException("credential query failed", e); }
        return out;
    }

    private void bind(PreparedStatement ps, Credential c) throws SQLException {
        ps.setLong(1, c.getUserId());
        ps.setString(2, c.getWebsiteName());
        ps.setString(3, c.getWebsiteUrl());
        ps.setString(4, c.getAccountUsername());
        ps.setBytes(5, nz(c.getEncryptedPassword()));
        ps.setBytes(6, nz(c.getNonce()));
        ps.setString(7, c.getCategory());
        ps.setString(8, c.getNotes());
        String now = LocalDateTime.now().toString();
        ps.setString(9, now);
        ps.setString(10, now);
    }

    private Credential map(ResultSet rs) throws SQLException {
        Credential c = new Credential();
        c.setId(rs.getLong("id"));
        c.setUserId(rs.getLong("user_id"));
        c.setWebsiteName(rs.getString("website_name"));
        c.setWebsiteUrl(rs.getString("website_url"));
        c.setAccountUsername(rs.getString("account_username"));
        c.setEncryptedPassword(rs.getBytes("encrypted_password"));
        c.setNonce(rs.getBytes("nonce"));
        c.setCategory(rs.getString("category"));
        c.setNotes(rs.getString("notes"));
        c.setCreatedAt(parse(rs.getString("created_at")));
        c.setUpdatedAt(parse(rs.getString("updated_at")));
        return c;
    }

    private static LocalDateTime parse(String s) {
        if (s == null) return null;
        try { return LocalDateTime.parse(s); } catch (Exception e) { return null; }
    }

    private static byte[] nz(byte[] b) { return b == null ? new byte[0] : b; }
}
