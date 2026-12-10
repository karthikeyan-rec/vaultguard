package com.passwordmanager.web;

import com.passwordmanager.authentication.AuthException;
import com.passwordmanager.authentication.AuthenticationService;
import com.passwordmanager.authentication.OTPService;
import com.passwordmanager.database.SecurityRecord;
import com.passwordmanager.manager.CredentialManager;
import com.passwordmanager.model.Credential;
import com.passwordmanager.security.VaultKeyManager;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.Executors;

/**
 * Embedded HTTP server exposing the Password Manager web UI and JSON REST API.
 * Uses a single-threaded executor so SQLite and in-memory VaultKeyManager state
 * remain strictly serialized.
 */
public class WebServer {

    private final AuthenticationService auth;
    private final CredentialManager credentials;
    private final VaultKeyManager vaultKeys;
    private final int port;
    private HttpServer server;
    private long currentUserId = -1;
    private long pendingOtpUserId = -1;

    public WebServer(AuthenticationService auth, CredentialManager credentials,
                     VaultKeyManager vaultKeys, int port) {
        this.auth = auth;
        this.credentials = credentials;
        this.vaultKeys = vaultKeys;
        this.port = port;
    }

    public void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
        server.setExecutor(Executors.newSingleThreadExecutor());
        server.createContext("/api/", this::handleApi);
        server.createContext("/", this::handleStatic);
        server.start();
    }

    public void stop() {
        if (server != null) {
            server.stop(0);
        }
    }

    public int getPort() {
        return server != null ? server.getAddress().getPort() : port;
    }

    // ------------------------------------------------------------------ Static

    private void handleStatic(HttpExchange ex) throws IOException {
        if (!"GET".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, Map.of("error", "Method not allowed"));
            return;
        }
        String path = ex.getRequestURI().getPath();
        if (path == null || path.equals("/") || path.isEmpty()) {
            path = "/index.html";
        }
        if (path.contains("..")) {
            sendText(ex, 403, "Forbidden", "text/plain");
            return;
        }

        String resourceName = path.startsWith("/") ? path.substring(1) : path;
        byte[] content = loadWebResource(resourceName);
        if (content == null) {
            // SPA fallback for unknown non-asset paths
            if (!resourceName.contains(".")) {
                content = loadWebResource("index.html");
                resourceName = "index.html";
            }
        }
        if (content == null) {
            sendText(ex, 404, "Not Found", "text/plain");
            return;
        }

        String contentType = contentTypeFor(resourceName);
        ex.getResponseHeaders().set("Content-Type", contentType);
        ex.getResponseHeaders().set("Cache-Control", "no-store");
        ex.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
        ex.sendResponseHeaders(200, content.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(content);
        }
    }

    private byte[] loadWebResource(String name) throws IOException {
        Path local = Path.of("src", "main", "resources", "web", name);
        if (Files.isRegularFile(local)) {
            return Files.readAllBytes(local);
        }
        try (InputStream is = getClass().getResourceAsStream("/web/" + name)) {
            if (is != null) {
                return is.readAllBytes();
            }
        }
        return null;
    }

    private static String contentTypeFor(String name) {
        if (name.endsWith(".html")) return "text/html; charset=UTF-8";
        if (name.endsWith(".css")) return "text/css; charset=UTF-8";
        if (name.endsWith(".js")) return "application/javascript; charset=UTF-8";
        if (name.endsWith(".svg")) return "image/svg+xml";
        if (name.endsWith(".png")) return "image/png";
        if (name.endsWith(".json")) return "application/json; charset=UTF-8";
        return "application/octet-stream";
    }

    // ------------------------------------------------------------------ API

    private void handleApi(HttpExchange ex) throws IOException {
        String method = ex.getRequestMethod().toUpperCase();
        String path = ex.getRequestURI().getPath();
        try {
            if (path.equals("/api/status") && method.equals("GET")) {
                handleStatus(ex);
            } else if (path.equals("/api/signup") && method.equals("POST")) {
                handleSignup(ex);
            } else if (path.equals("/api/login") && method.equals("POST")) {
                handleLogin(ex);
            } else if (path.equals("/api/otp/verify") && method.equals("POST")) {
                handleOtpVerify(ex);
            } else if (path.equals("/api/otp/resend") && method.equals("POST")) {
                handleOtpResend(ex);
            } else if (path.equals("/api/logout") && method.equals("POST")) {
                handleLogout(ex);
            } else if (path.equals("/api/recover") && method.equals("POST")) {
                handleRecover(ex);
            } else if (path.equals("/api/wipe") && method.equals("POST")) {
                handleWipe(ex);
            } else if (path.equals("/api/credentials") && method.equals("GET")) {
                handleListCredentials(ex);
            } else if (path.equals("/api/credentials") && method.equals("POST")) {
                handleAddCredential(ex);
            } else if (path.startsWith("/api/credentials/") && path.endsWith("/reveal") && method.equals("POST")) {
                long id = parseId(path, "/api/credentials/", "/reveal");
                handleRevealCredential(ex, id);
            } else if (path.startsWith("/api/credentials/") && method.equals("PUT")) {
                long id = parseId(path, "/api/credentials/", "");
                handleUpdateCredential(ex, id);
            } else if (path.startsWith("/api/credentials/") && method.equals("DELETE")) {
                long id = parseId(path, "/api/credentials/", "");
                handleDeleteCredential(ex, id);
            } else if (path.equals("/api/generate-password") && method.equals("GET")) {
                handleGeneratePassword(ex);
            } else if (path.equals("/api/settings") && method.equals("GET")) {
                handleGetSettings(ex);
            } else if (path.equals("/api/settings") && method.equals("PUT")) {
                handleSaveSettings(ex);
            } else if (path.equals("/api/change-password") && method.equals("POST")) {
                handleChangePassword(ex);
            } else {
                sendJson(ex, 404, Map.of("error", "Endpoint not found"));
            }
        } catch (AuthException.AccountLocked locked) {
            Map<String, Object> err = new LinkedHashMap<>();
            err.put("error", locked.getMessage());
            err.put("lockedSeconds", Math.max(1, locked.getRemaining().toSeconds()));
            sendJson(ex, 423, err);
        } catch (AuthException ae) {
            sendJson(ex, 400, Map.of("error", ae.getMessage()));
        } catch (IllegalArgumentException iae) {
            sendJson(ex, 400, Map.of("error", iae.getMessage() != null ? iae.getMessage() : "Invalid request"));
        } catch (Exception e) {
            sendJson(ex, 500, Map.of("error", "An unexpected server error occurred."));
        }
    }

    private void handleStatus(HttpExchange ex) throws IOException {
        boolean hasAccount = auth.hasAccount();
        boolean unlocked = vaultKeys.hasActiveKey() && currentUserId > 0;
        Map<String, Object> res = new LinkedHashMap<>();
        res.put("hasAccount", hasAccount);
        res.put("unlocked", unlocked);
        if (unlocked) {
            res.put("userId", currentUserId);
            res.put("username", auth.usernameOf(currentUserId));
            SecurityRecord sec = auth.getSecurity(currentUserId);
            res.put("autoLockMinutes", sec.getAutoLockMinutes());
            res.put("otpEnabled", sec.isOtpEnabled());
            res.put("lockoutLongHours", sec.getLockoutLongHours());
        }
        sendJson(ex, 200, res);
    }

    private void handleSignup(HttpExchange ex) throws IOException {
        Map<String, Object> body = readJsonBody(ex);
        String username = JsonUtil.str(body, "username");
        char[] master = toChars(JsonUtil.str(body, "masterPassword"));
        char[] confirm = toChars(JsonUtil.str(body, "confirmPassword"));
        String email = JsonUtil.str(body, "email");
        String phone = JsonUtil.str(body, "phone");
        try {
            String recoveryCode = auth.signUp(username, master, confirm, email, phone);
            sendJson(ex, 201, Map.of("recoveryCode", recoveryCode));
        } finally {
            zero(master);
            zero(confirm);
        }
    }

    private void handleLogin(HttpExchange ex) throws IOException {
        Map<String, Object> body = readJsonBody(ex);
        String username = JsonUtil.str(body, "username");
        char[] master = toChars(JsonUtil.str(body, "masterPassword"));
        try {
            AuthenticationService.LoginResult result = auth.login(username, master);
            if (result.status() == AuthenticationService.Status.OTP_REQUIRED) {
                pendingOtpUserId = result.userId();
                currentUserId = -1;
                Map<String, Object> res = new LinkedHashMap<>();
                res.put("status", "OTP_REQUIRED");
                res.put("userId", result.userId());
                res.put("username", auth.usernameOf(result.userId()));
                sendJson(ex, 200, res);
            } else {
                currentUserId = result.userId();
                pendingOtpUserId = -1;
                Map<String, Object> res = new LinkedHashMap<>();
                res.put("status", "SUCCESS");
                res.put("userId", currentUserId);
                res.put("username", auth.usernameOf(currentUserId));
                sendJson(ex, 200, res);
            }
        } catch (AuthException.AccountLocked locked) {
            throw locked;
        } catch (AuthException ae) {
            Optional<Duration> rem = auth.remainingLockForUsername(username);
            if (rem.isPresent()) {
                throw new AuthException.AccountLocked(rem.get());
            }
            sendJson(ex, 401, Map.of("error", ae.getMessage()));
        } finally {
            zero(master);
        }
    }

    private void handleOtpVerify(HttpExchange ex) throws IOException {
        Map<String, Object> body = readJsonBody(ex);
        long userId = JsonUtil.longVal(body, "userId", pendingOtpUserId);
        String code = JsonUtil.str(body, "code");
        if (userId <= 0) {
            sendJson(ex, 400, Map.of("error", "No pending OTP session. Please log in again."));
            return;
        }
        OTPService.VerifyResult r = auth.verifyOtp(userId, code);
        switch (r) {
            case SUCCESS -> {
                currentUserId = userId;
                pendingOtpUserId = -1;
                sendJson(ex, 200, Map.of(
                        "status", "SUCCESS",
                        "userId", currentUserId,
                        "username", auth.usernameOf(currentUserId)));
            }
            case WRONG_CODE -> sendJson(ex, 401, Map.of("error", "Incorrect verification code. Please try again."));
            case EXPIRED -> sendJson(ex, 401, Map.of("error", "Verification code expired. Please log in again."));
            case ATTEMPTS_EXCEEDED -> sendJson(ex, 401, Map.of("error", "Too many wrong attempts. Please log in again."));
            case NO_ACTIVE_OTP -> sendJson(ex, 400, Map.of("error", "No active verification code. Please log in again."));
        }
    }

    private void handleOtpResend(HttpExchange ex) throws IOException {
        Map<String, Object> body = readJsonBody(ex);
        long userId = JsonUtil.longVal(body, "userId", pendingOtpUserId);
        if (userId <= 0) {
            sendJson(ex, 400, Map.of("error", "No pending OTP session."));
            return;
        }
        auth.resendOtp(userId);
        sendJson(ex, 200, Map.of("message", "A new verification code was issued (check server console in dev mode)."));
    }

    private void handleLogout(HttpExchange ex) throws IOException {
        auth.logout();
        currentUserId = -1;
        pendingOtpUserId = -1;
        sendJson(ex, 200, Map.of("ok", true));
    }

    private void handleRecover(HttpExchange ex) throws IOException {
        Map<String, Object> body = readJsonBody(ex);
        String username = JsonUtil.str(body, "username");
        String recoveryCode = JsonUtil.str(body, "recoveryCode");
        char[] newMaster = toChars(JsonUtil.str(body, "newMasterPassword"));
        char[] confirm = toChars(JsonUtil.str(body, "confirmPassword"));
        try {
            auth.resetPasswordWithRecoveryCode(username, recoveryCode, newMaster, confirm);
            sendJson(ex, 200, Map.of("message", "Master password updated. You can now log in."));
        } finally {
            zero(newMaster);
            zero(confirm);
        }
    }

    private void handleWipe(HttpExchange ex) throws IOException {
        Map<String, Object> body = readJsonBody(ex);
        String confirm = JsonUtil.str(body, "confirmText");
        if (!"WIPE".equals(confirm)) {
            sendJson(ex, 400, Map.of("error", "Type WIPE to confirm vault deletion."));
            return;
        }
        auth.wipeVault();
        currentUserId = -1;
        pendingOtpUserId = -1;
        sendJson(ex, 200, Map.of("ok", true));
    }

    private void handleListCredentials(HttpExchange ex) throws IOException {
        if (!ensureUnlocked(ex)) return;
        Map<String, String> query = parseQuery(ex.getRequestURI().getRawQuery());
        String term = query.getOrDefault("q", "");
        String rawCategory = query.getOrDefault("category", "");
        String category = (rawCategory.isBlank() || "All".equalsIgnoreCase(rawCategory.trim())) ? null : rawCategory.trim();
        List<Credential> items = credentials.search(currentUserId, term, category);
        List<String> categories = credentials.categories(currentUserId);
        int totalCount = credentials.list(currentUserId).size();

        List<Map<String, Object>> dtoList = new ArrayList<>();
        for (Credential c : items) {
            dtoList.add(toCredentialDto(c));
        }

        Map<String, Object> res = new LinkedHashMap<>();
        res.put("items", dtoList);
        res.put("categories", categories);
        res.put("totalCount", totalCount);
        sendJson(ex, 200, res);
    }

    private void handleAddCredential(HttpExchange ex) throws IOException {
        if (!ensureUnlocked(ex)) return;
        Map<String, Object> body = readJsonBody(ex);
        String name = nonBlank(JsonUtil.str(body, "websiteName"), "Website name is required.");
        String url = orEmpty(JsonUtil.str(body, "websiteUrl"));
        String accountUsername = orEmpty(JsonUtil.str(body, "accountUsername"));
        char[] pw = toChars(nonBlank(JsonUtil.str(body, "password"), "Password is required."));
        String category = orDefault(JsonUtil.str(body, "category"), "General");
        String notes = orEmpty(JsonUtil.str(body, "notes"));
        try {
            Credential c = credentials.add(currentUserId, name, url, accountUsername, pw, category, notes);
            sendJson(ex, 201, toCredentialDto(c));
        } finally {
            zero(pw);
        }
    }

    private void handleUpdateCredential(HttpExchange ex, long id) throws IOException {
        if (!ensureUnlocked(ex)) return;
        Credential existing = findOwnedCredential(id);
        if (existing == null) {
            sendJson(ex, 404, Map.of("error", "Credential not found."));
            return;
        }
        Map<String, Object> body = readJsonBody(ex);
        existing.setWebsiteName(nonBlank(JsonUtil.str(body, "websiteName"), "Website name is required."));
        existing.setWebsiteUrl(orEmpty(JsonUtil.str(body, "websiteUrl")));
        existing.setAccountUsername(orEmpty(JsonUtil.str(body, "accountUsername")));
        existing.setCategory(orDefault(JsonUtil.str(body, "category"), "General"));
        existing.setNotes(orEmpty(JsonUtil.str(body, "notes")));

        String pwStr = JsonUtil.str(body, "password");
        char[] newPw = (pwStr != null && !pwStr.isEmpty()) ? pwStr.toCharArray() : null;
        try {
            credentials.update(existing, newPw);
            sendJson(ex, 200, toCredentialDto(existing));
        } finally {
            zero(newPw);
        }
    }

    private void handleDeleteCredential(HttpExchange ex, long id) throws IOException {
        if (!ensureUnlocked(ex)) return;
        boolean deleted = credentials.delete(id, currentUserId);
        if (!deleted) {
            sendJson(ex, 404, Map.of("error", "Credential not found."));
            return;
        }
        sendJson(ex, 200, Map.of("ok", true));
    }

    private void handleRevealCredential(HttpExchange ex, long id) throws IOException {
        if (!ensureUnlocked(ex)) return;
        Credential existing = findOwnedCredential(id);
        if (existing == null) {
            sendJson(ex, 404, Map.of("error", "Credential not found."));
            return;
        }
        Map<String, Object> body = readJsonBody(ex);
        char[] master = toChars(JsonUtil.str(body, "masterPassword"));
        try {
            if (!auth.verifyMasterPassword(currentUserId, master)) {
                sendJson(ex, 401, Map.of("error", "Incorrect master password."));
                return;
            }
            String password = credentials.decryptPassword(existing);
            sendJson(ex, 200, Map.of("password", password));
        } finally {
            zero(master);
        }
    }

    private void handleGeneratePassword(HttpExchange ex) throws IOException {
        Map<String, String> q = parseQuery(ex.getRequestURI().getRawQuery());
        int length = 18;
        try {
            if (q.containsKey("length")) {
                length = Math.max(8, Math.min(64, Integer.parseInt(q.get("length"))));
            }
        } catch (NumberFormatException ignored) {}
        String password = CredentialManager.generatePassword(length);
        sendJson(ex, 200, Map.of("password", password));
    }

    private void handleGetSettings(HttpExchange ex) throws IOException {
        if (!ensureUnlocked(ex)) return;
        SecurityRecord sec = auth.getSecurity(currentUserId);
        Map<String, Object> res = new LinkedHashMap<>();
        res.put("otpEnabled", sec.isOtpEnabled());
        res.put("lockoutLongHours", sec.getLockoutLongHours());
        res.put("autoLockMinutes", sec.getAutoLockMinutes());
        res.put("otpExpiryMinutes", auth.getOtpExpiryMinutes());
        sendJson(ex, 200, res);
    }

    private void handleSaveSettings(HttpExchange ex) throws IOException {
        if (!ensureUnlocked(ex)) return;
        Map<String, Object> body = readJsonBody(ex);
        boolean otpEnabled = JsonUtil.bool(body, "otpEnabled", false);
        int lockoutLongHours = JsonUtil.integer(body, "lockoutLongHours", 12);
        int autoLockMinutes = JsonUtil.integer(body, "autoLockMinutes", 5);
        int otpExpiryMinutes = JsonUtil.integer(body, "otpExpiryMinutes", 5);
        auth.saveSettings(currentUserId, otpEnabled, lockoutLongHours, autoLockMinutes, otpExpiryMinutes);
        sendJson(ex, 200, Map.of("ok", true));
    }

    private void handleChangePassword(HttpExchange ex) throws IOException {
        if (!ensureUnlocked(ex)) return;
        Map<String, Object> body = readJsonBody(ex);
        char[] current = toChars(JsonUtil.str(body, "currentPassword"));
        char[] next = toChars(JsonUtil.str(body, "newPassword"));
        char[] confirm = toChars(JsonUtil.str(body, "confirmPassword"));
        try {
            auth.changeMasterPassword(currentUserId, current, next, confirm);
            sendJson(ex, 200, Map.of("message", "Master password updated successfully."));
        } finally {
            zero(current);
            zero(next);
            zero(confirm);
        }
    }

    // ------------------------------------------------------------------ Helpers

    private boolean ensureUnlocked(HttpExchange ex) throws IOException {
        if (!vaultKeys.hasActiveKey() || currentUserId <= 0) {
            sendJson(ex, 401, Map.of("error", "Vault is locked. Please log in."));
            return false;
        }
        return true;
    }

    private Credential findOwnedCredential(long id) {
        return credentials.list(currentUserId).stream()
                .filter(c -> c.getId() == id)
                .findFirst()
                .orElse(null);
    }

    private static Map<String, Object> toCredentialDto(Credential c) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", c.getId());
        m.put("websiteName", orEmpty(c.getWebsiteName()));
        m.put("websiteUrl", orEmpty(c.getWebsiteUrl()));
        m.put("accountUsername", orEmpty(c.getAccountUsername()));
        m.put("category", orDefault(c.getCategory(), "General"));
        m.put("notes", orEmpty(c.getNotes()));
        m.put("updatedAt", c.getUpdatedAt() != null ? c.getUpdatedAt().toString() : "");
        return m;
    }

    private static Map<String, Object> readJsonBody(HttpExchange ex) throws IOException {
        String raw = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
        return JsonUtil.parseObject(raw);
    }

    private static Map<String, String> parseQuery(String rawQuery) {
        Map<String, String> map = new LinkedHashMap<>();
        if (rawQuery == null || rawQuery.isEmpty()) return map;
        for (String pair : rawQuery.split("&")) {
            int idx = pair.indexOf('=');
            if (idx > 0) {
                String k = URLDecoder.decode(pair.substring(0, idx), StandardCharsets.UTF_8);
                String v = URLDecoder.decode(pair.substring(idx + 1), StandardCharsets.UTF_8);
                map.put(k, v);
            }
        }
        return map;
    }

    private static long parseId(String path, String prefix, String suffix) {
        String sub = path.substring(prefix.length(), path.length() - suffix.length());
        return Long.parseLong(sub);
    }

    private static void sendJson(HttpExchange ex, int status, Object payload) throws IOException {
        byte[] bytes = JsonUtil.stringify(payload).getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json; charset=UTF-8");
        ex.getResponseHeaders().set("Cache-Control", "no-store");
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(bytes);
        }
    }

    private static void sendText(HttpExchange ex, int status, String text, String type) throws IOException {
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", type + "; charset=UTF-8");
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(bytes);
        }
    }

    private static char[] toChars(String s) {
        return s == null ? new char[0] : s.toCharArray();
    }

    private static void zero(char[] arr) {
        if (arr != null) Arrays.fill(arr, '\0');
    }

    private static String nonBlank(String s, String msg) {
        if (s == null || s.isBlank()) throw new IllegalArgumentException(msg);
        return s.trim();
    }

    private static String orEmpty(String s) {
        return s == null ? "" : s.trim();
    }

    private static String orDefault(String s, String def) {
        return (s == null || s.isBlank()) ? def : s.trim();
    }
}
