package com.passwordmanager.database;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;

/**
 * Owns the SQLite connection and schema.
 * Schema versioning is tracked in the {@code meta} table.
 * Foreign keys are enforced ({@code PRAGMA foreign_keys = ON}) on every connection.
 */
public class DatabaseConnection implements AutoCloseable {
    public static final String SCHEMA_VERSION = "1";

    private final Connection connection;

    public DatabaseConnection(String jdbcUrl) {
        try {
            Class.forName("org.sqlite.JDBC");
            this.connection = DriverManager.getConnection(jdbcUrl);
            try (Statement st = connection.createStatement()) {
                st.execute("PRAGMA foreign_keys = ON");
                st.execute("PRAGMA journal_mode = WAL");
            }
            initializeSchema();
        } catch (Exception e) {
            throw new DatabaseException("Failed to open database", e);
        }
    }

    public Connection getConnection() { return connection; }

    private void initializeSchema() throws SQLException {
        String users = """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                password_salt TEXT NOT NULL,
                kdf_params TEXT NOT NULL,
                wrapped_vault_key BLOB NOT NULL,
                wrapped_key_salt BLOB NOT NULL,
                recovery_wrapped_key BLOB,
                recovery_salt BLOB,
                email TEXT,
                phone TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )""";
        String credentials = """
            CREATE TABLE IF NOT EXISTS credentials (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                website_name TEXT NOT NULL,
                website_url TEXT,
                account_username TEXT,
                encrypted_password BLOB NOT NULL,
                nonce BLOB NOT NULL,
                category TEXT,
                notes TEXT DEFAULT '',
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT DEFAULT CURRENT_TIMESTAMP
            )""";
        String security = """
            CREATE TABLE IF NOT EXISTS security (
                user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                lock_level INTEGER NOT NULL DEFAULT 0,
                lock_until TEXT,
                otp_enabled INTEGER NOT NULL DEFAULT 0,
                otp_hash TEXT,
                otp_expiry TEXT,
                otp_attempts INTEGER NOT NULL DEFAULT 0,
                lockout_long_hours INTEGER NOT NULL DEFAULT 12,
                auto_lock_minutes INTEGER NOT NULL DEFAULT 5
            )""";
        String meta = """
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT
            )""";

        boolean autoCommit = connection.getAutoCommit();
        connection.setAutoCommit(false);
        try (Statement st = connection.createStatement()) {
            st.execute(users);
            st.execute(credentials);
            st.execute(security);
            st.execute(meta);
            st.execute("CREATE INDEX IF NOT EXISTS idx_creds_user ON credentials(user_id)");
            try (var ps = connection.prepareStatement(
                    "INSERT OR REPLACE INTO meta(key,value) VALUES('schema_version',?)")) {
                ps.setString(1, SCHEMA_VERSION);
                ps.executeUpdate();
            }
            connection.commit();
        } catch (SQLException e) {
            connection.rollback();
            throw e;
        } finally {
            connection.setAutoCommit(autoCommit);
        }
    }

    @Override
    public void close() {
        try { if (!connection.isClosed()) connection.close(); }
        catch (SQLException ignored) { /* nothing useful to do on close */ }
    }

    public static class DatabaseException extends RuntimeException {
        public DatabaseException(String msg, Throwable cause) { super(msg, cause); }
    }
}
