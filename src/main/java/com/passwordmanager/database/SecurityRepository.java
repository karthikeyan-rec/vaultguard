package com.passwordmanager.database;

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Optional;

/** All SQL for the {@code security} table lives here. */
public class SecurityRepository {
    private final DatabaseConnection db;

    public SecurityRepository(DatabaseConnection db) { this.db = db; }

    public Optional<SecurityRecord> findByUserId(long userId) {
        try (PreparedStatement ps = db.getConnection().prepareStatement(
                "SELECT * FROM security WHERE user_id=?")) {
            ps.setLong(1, userId);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) return Optional.empty();
                SecurityRecord r = new SecurityRecord();
                r.setUserId(rs.getLong("user_id"));
                r.setFailedAttempts(rs.getInt("failed_attempts"));
                r.setLockLevel(rs.getInt("lock_level"));
                r.setLockUntil(SecurityRecord.parseInstant(rs.getString("lock_until")));
                r.setOtpEnabled(rs.getInt("otp_enabled") != 0);
                r.setOtpHash(rs.getString("otp_hash"));
                r.setOtpExpiry(SecurityRecord.parseInstant(rs.getString("otp_expiry")));
                r.setOtpAttempts(rs.getInt("otp_attempts"));
                r.setLockoutLongHours(rs.getInt("lockout_long_hours"));
                r.setAutoLockMinutes(rs.getInt("auto_lock_minutes"));
                return Optional.of(r);
            }
        } catch (SQLException e) { throw new DatabaseConnection.DatabaseException("find security failed", e); }
    }

    /** Persists the full record (used after any lockout/OTP/settings change). */
    public void save(SecurityRecord r) {
        String sql = "UPDATE security SET failed_attempts=?, lock_level=?, lock_until=?, otp_enabled=?,"
                + " otp_hash=?, otp_expiry=?, otp_attempts=?, lockout_long_hours=?, auto_lock_minutes=?"
                + " WHERE user_id=?";
        try (PreparedStatement ps = db.getConnection().prepareStatement(sql)) {
            ps.setInt(1, r.getFailedAttempts());
            ps.setInt(2, r.getLockLevel());
            ps.setString(3, SecurityRecord.toText(r.getLockUntil()));
            ps.setInt(4, r.isOtpEnabled() ? 1 : 0);
            ps.setString(5, r.getOtpHash());
            ps.setString(6, SecurityRecord.toText(r.getOtpExpiry()));
            ps.setInt(7, r.getOtpAttempts());
            ps.setInt(8, r.getLockoutLongHours());
            ps.setInt(9, r.getAutoLockMinutes());
            ps.setLong(10, r.getUserId());
            ps.executeUpdate();
        } catch (SQLException e) { throw new DatabaseConnection.DatabaseException("save security failed", e); }
    }

    // Simple key/value settings (meta table), e.g. otp_expiry_minutes
    public String getSetting(String key, String def) {
        try (PreparedStatement ps = db.getConnection().prepareStatement(
                "SELECT value FROM meta WHERE key=?")) {
            ps.setString(1, key);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? rs.getString(1) : def;
            }
        } catch (SQLException e) { throw new DatabaseConnection.DatabaseException("getSetting failed", e); }
    }

    public void setSetting(String key, String value) {
        try (PreparedStatement ps = db.getConnection().prepareStatement(
                "INSERT OR REPLACE INTO meta(key,value) VALUES(?,?)")) {
            ps.setString(1, key);
            ps.setString(2, value);
            ps.executeUpdate();
        } catch (SQLException e) { throw new DatabaseConnection.DatabaseException("setSetting failed", e); }
    }
}
