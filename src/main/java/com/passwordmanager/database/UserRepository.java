package com.passwordmanager.database;

import com.passwordmanager.model.User;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.LocalDateTime;
import java.util.Base64;
import java.util.Optional;

/** All SQL for the {@code users} table lives here. PreparedStatements only. */
public class UserRepository {
    private final DatabaseConnection db;

    public UserRepository(DatabaseConnection db) { this.db = db; }

    public Optional<User> findByUsername(String username) {
        String sql = "SELECT * FROM users WHERE username = ?";
        try (PreparedStatement ps = db.getConnection().prepareStatement(sql)) {
            ps.setString(1, username);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? Optional.of(map(rs)) : Optional.empty();
            }
        } catch (SQLException e) { throw new DatabaseConnection.DatabaseException("findByUsername failed", e); }
    }

    public Optional<User> findById(long id) {
        String sql = "SELECT * FROM users WHERE id = ?";
        try (PreparedStatement ps = db.getConnection().prepareStatement(sql)) {
            ps.setLong(1, id);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? Optional.of(map(rs)) : Optional.empty();
            }
        } catch (SQLException e) { throw new DatabaseConnection.DatabaseException("findById failed", e); }
    }

    public boolean existsAny() {
        try (PreparedStatement ps = db.getConnection().prepareStatement("SELECT COUNT(*) FROM users");
             ResultSet rs = ps.executeQuery()) {
            return rs.next() && rs.getLong(1) > 0;
        } catch (SQLException e) { throw new DatabaseConnection.DatabaseException("existsAny failed", e); }
    }

    /** Inserts the user and its security row atomically. Returns the generated id. */
    public long create(User u) {
        Connection c = db.getConnection();
        boolean prev = false;
        try {
            prev = c.getAutoCommit();
            c.setAutoCommit(false);
            String sql = "INSERT INTO users(username,password_hash,password_salt,kdf_params,"
                    + "wrapped_vault_key,wrapped_key_salt,recovery_wrapped_key,recovery_salt,email,phone,created_at)"
                    + " VALUES(?,?,?,?,?,?,?,?,?,?,?)";
            long id;
            try (PreparedStatement ps = c.prepareStatement(sql, PreparedStatement.RETURN_GENERATED_KEYS)) {
                ps.setString(1, u.getUsername());
                ps.setString(2, b64(u.getPasswordHash()));
                ps.setString(3, b64(u.getPasswordSalt()));
                ps.setString(4, u.getKdfParams());
                ps.setBytes(5, u.getWrappedVaultKey());
                ps.setBytes(6, u.getWrappedKeySalt());
                ps.setBytes(7, u.getRecoveryWrappedKey());
                ps.setBytes(8, u.getRecoverySalt());
                ps.setString(9, u.getEmail());
                ps.setString(10, u.getPhone());
                ps.setString(11, LocalDateTime.now().toString());
                ps.executeUpdate();
                try (ResultSet keys = ps.getGeneratedKeys()) {
                    if (!keys.next()) throw new SQLException("No generated key");
                    id = keys.getLong(1);
                }
            }
            try (PreparedStatement ps = c.prepareStatement(
                    "INSERT INTO security(user_id) VALUES(?)")) {
                ps.setLong(1, id);
                ps.executeUpdate();
            }
            c.commit();
            return id;
        } catch (SQLException e) {
            try { c.rollback(); } catch (SQLException ignored) {}
            throw new DatabaseConnection.DatabaseException("create user failed", e);
        } finally {
            try { c.setAutoCommit(prev); } catch (SQLException ignored) {}
        }
    }

    /** Used by password reset / password change: replaces hash, salts and password-wrapped key. */
    public void updateCredentials(long userId, byte[] hash, byte[] salt, String kdfParams,
                                  byte[] wrappedVaultKey, byte[] wrappedKeySalt) {
        String sql = "UPDATE users SET password_hash=?, password_salt=?, kdf_params=?, "
                + "wrapped_vault_key=?, wrapped_key_salt=? WHERE id=?";
        try (PreparedStatement ps = db.getConnection().prepareStatement(sql)) {
            ps.setString(1, b64(hash));
            ps.setString(2, b64(salt));
            ps.setString(3, kdfParams);
            ps.setBytes(4, wrappedVaultKey);
            ps.setBytes(5, wrappedKeySalt);
            ps.setLong(6, userId);
            ps.executeUpdate();
        } catch (SQLException e) { throw new DatabaseConnection.DatabaseException("updateCredentials failed", e); }
    }

    /** Full vault wipe (single-user app: deletes the only account; FK cascades everything). */
    public void deleteAll() {
        try (PreparedStatement ps = db.getConnection().prepareStatement("DELETE FROM users")) {
            ps.executeUpdate();
        } catch (SQLException e) { throw new DatabaseConnection.DatabaseException("deleteAll failed", e); }
    }

    private User map(ResultSet rs) throws SQLException {
        User u = new User();
        u.setId(rs.getLong("id"));
        u.setUsername(rs.getString("username"));
        u.setPasswordHash(unb64(rs.getString("password_hash")));
        u.setPasswordSalt(unb64(rs.getString("password_salt")));
        u.setKdfParams(rs.getString("kdf_params"));
        u.setWrappedVaultKey(rs.getBytes("wrapped_vault_key"));
        u.setWrappedKeySalt(rs.getBytes("wrapped_key_salt"));
        u.setRecoveryWrappedKey(rs.getBytes("recovery_wrapped_key"));
        u.setRecoverySalt(rs.getBytes("recovery_salt"));
        u.setEmail(rs.getString("email"));
        u.setPhone(rs.getString("phone"));
        String created = rs.getString("created_at");
        if (created != null) { try { u.setCreatedAt(LocalDateTime.parse(created)); } catch (Exception ignored) {} }
        return u;
    }

    private static String b64(byte[] b) { return b == null ? "" : Base64.getEncoder().encodeToString(b); }
    private static byte[] unb64(String s) { return (s == null || s.isEmpty()) ? new byte[0] : Base64.getDecoder().decode(s); }
}
