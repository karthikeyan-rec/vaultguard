package com.passwordmanager.authentication;

import com.passwordmanager.database.SecurityRecord;
import com.passwordmanager.database.SecurityRepository;
import com.passwordmanager.database.UserRepository;
import com.passwordmanager.model.User;
import com.passwordmanager.security.EncryptionService;
import com.passwordmanager.security.KeyDerivationService;
import com.passwordmanager.security.PasswordHasher;
import com.passwordmanager.security.VaultKeyManager;

import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;

/**
 * Sign-up, login (password + optional OTP), recovery-code password reset,
 * master-password change and vault wipe for the single-user app.
 * No SQL and no UI code lives here; secrets are handled as char[]/byte[] and
 * zeroed as soon as copies are no longer needed.
 */
public class AuthenticationService {

    public enum Status { SUCCESS, OTP_REQUIRED }

    public record LoginResult(Status status, long userId) {}

    private final UserRepository users;
    private final SecurityRepository security;
    private final PasswordHasher hasher = new PasswordHasher();
    private final KeyDerivationService kds = new KeyDerivationService();
    private final VaultKeyManager vaultKeys;
    private final LoginAttemptManager loginAttempts;
    private final OTPService otpService;

    public AuthenticationService(UserRepository users, SecurityRepository security,
                                 VaultKeyManager vaultKeys, LoginAttemptManager loginAttempts,
                                 OTPService otpService) {
        this.users = users;
        this.security = security;
        this.vaultKeys = vaultKeys;
        this.loginAttempts = loginAttempts;
        this.otpService = otpService;
    }

    public boolean hasAccount() { return users.existsAny(); }

    public String usernameOf(long userId) {
        return users.findById(userId).map(User::getUsername).orElse("");
    }

    /** Lock remaining for the login screen countdown (empty if not locked / no such user). */
    public Optional<Duration> remainingLockForUsername(String username) {
        if (username == null || username.isBlank()) return Optional.empty();
        return users.findByUsername(username.trim())
                .flatMap(u -> loginAttempts.remainingLock(u.getId()));
    }

    // ------------------------------------------------------------------ sign-up

    /** Creates the single account. Returns the one-time recovery code (shown once). */
    public String signUp(String username, char[] master, char[] confirm, String email, String phone) {
        String pw = master == null ? "" : new String(master);
        String cf = confirm == null ? "" : new String(confirm);
        try {
            List<String> errors = PasswordValidator.validateSignUp(username, pw, cf, email, phone);
            if (!errors.isEmpty()) throw new AuthException(String.join(" ", errors));
            if (users.existsAny()) {
                throw new AuthException("An account already exists. Sign-up is disabled for this single-user vault.");
            }
            if (users.findByUsername(username.trim()).isPresent()) {
                throw new AuthException("Username is already taken.");
            }

            byte[] vaultKey = VaultKeyManager.generateVaultKey();
            byte[] pwSalt = hasher.generateSalt();
            byte[] hash = hasher.hash(master, pwSalt);

            byte[] wrapSalt = kds.generateSalt();
            byte[] kek = kds.deriveKeyFromMasterPassword(master, wrapSalt);
            byte[] wrapped;
            try { wrapped = EncryptionService.wrapKey(vaultKey, kek); }
            finally { Arrays.fill(kek, (byte) 0); }

            String recoveryCode = kds.generateRecoveryCode();
            byte[] recSalt = kds.generateSalt();
            byte[] kekR = kds.deriveKeyFromRecoveryCode(recoveryCode, recSalt);
            byte[] wrappedR;
            try { wrappedR = EncryptionService.wrapKey(vaultKey, kekR); }
            finally { Arrays.fill(kekR, (byte) 0); Arrays.fill(vaultKey, (byte) 0); }

            User u = new User();
            u.setUsername(username.trim());
            u.setPasswordHash(hash);
            u.setPasswordSalt(pwSalt);
            u.setKdfParams("PBKDF2-HMAC-SHA256:600000:256");
            u.setWrappedVaultKey(wrapped);
            u.setWrappedKeySalt(wrapSalt);
            u.setRecoveryWrappedKey(wrappedR);
            u.setRecoverySalt(recSalt);
            u.setEmail(email == null ? null : email.trim());
            u.setPhone(phone == null || phone.isBlank() ? null : phone.trim());
            users.create(u);
            return recoveryCode;
        } finally {
            Arrays.fill(pw.toCharArray(), '\0');
        }
    }

    // -------------------------------------------------------------------- login

    public LoginResult login(String username, char[] master) {
        String name = username == null ? "" : username.trim();
        Optional<User> found = users.findByUsername(name);
        if (found.isEmpty()) {
            // Run one dummy hash so timing does not obviously reveal "no such user".
            hasher.hash(master == null ? new char[0] : master, hasher.generateSalt());
            throw AuthException.invalidCredentials();
        }
        User u = found.get();

        Optional<Duration> lock = loginAttempts.remainingLock(u.getId());
        if (lock.isPresent()) throw new AuthException.AccountLocked(lock.get());

        if (master == null || !hasher.verify(master, u.getPasswordSalt(), u.getPasswordHash())) {
            loginAttempts.recordFailedAttempt(u.getId());
            Optional<Duration> nowLocked = loginAttempts.remainingLock(u.getId());
            if (nowLocked.isPresent()) throw new AuthException.AccountLocked(nowLocked.get());
            throw AuthException.invalidCredentials();
        }

        byte[] vaultKey = unwrapWithMaster(u, master);
        if (vaultKey == null) {
            loginAttempts.recordFailedAttempt(u.getId());
            throw AuthException.invalidCredentials();
        }
        loginAttempts.recordSuccessfulLogin(u.getId());

        SecurityRecord sec = security.findByUserId(u.getId()).orElseThrow();
        if (sec.isOtpEnabled()) {
            vaultKeys.setPendingKey(vaultKey);
            Arrays.fill(vaultKey, (byte) 0);
            try {
                otpService.issueOtp(u.getId(), destinationFor(u));
            } catch (Exception e) {
                vaultKeys.clearPending();
                throw new AuthException("Could not send the one-time code. Please try logging in again.");
            }
            return new LoginResult(Status.OTP_REQUIRED, u.getId());
        }
        vaultKeys.setActiveKey(vaultKey);
        Arrays.fill(vaultKey, (byte) 0);
        return new LoginResult(Status.SUCCESS, u.getId());
    }

    private byte[] unwrapWithMaster(User u, char[] master) {
        byte[] kek = kds.deriveKeyFromMasterPassword(master, u.getWrappedKeySalt());
        try {
            return EncryptionService.unwrapKey(u.getWrappedVaultKey(), kek);
        } catch (RuntimeException e) {
            return null;
        } finally {
            Arrays.fill(kek, (byte) 0);
        }
    }

    private static String destinationFor(User u) {
        if (u.getEmail() != null && !u.getEmail().isBlank()) return u.getEmail();
        if (u.getPhone() != null && !u.getPhone().isBlank()) return u.getPhone();
        return u.getUsername();
    }

    // --------------------------------------------------------------------- OTP

    public OTPService.VerifyResult verifyOtp(long userId, String code) {
        OTPService.VerifyResult r = otpService.verify(userId, code);
        if (r == OTPService.VerifyResult.SUCCESS) {
            vaultKeys.promotePendingToActive();
            loginAttempts.recordSuccessfulLogin(userId);
        } else if (r == OTPService.VerifyResult.ATTEMPTS_EXCEEDED
                || r == OTPService.VerifyResult.EXPIRED
                || r == OTPService.VerifyResult.NO_ACTIVE_OTP) {
            vaultKeys.clearPending();
        }
        return r;
    }

    public void resendOtp(long userId) {
        User u = users.findById(userId).orElseThrow(() -> new AuthException("Invalid username or password"));
        try {
            otpService.issueOtp(userId, destinationFor(u));
        } catch (Exception e) {
            throw new AuthException("Could not send the one-time code. Please try again.");
        }
    }

    // ------------------------------------------------------------- recovery flow

    /**
     * Forgot-password flow: the recovery code unwraps the vault key and the
     * vault key is simply re-wrapped under the new master password, so all
     * credentials survive. Without the recovery code this is impossible by design.
     */
    public void resetPasswordWithRecoveryCode(String username, String recoveryCode,
                                              char[] newMaster, char[] confirm) {
        List<String> errors = PasswordValidator.validateMasterPassword(
                newMaster == null ? "" : new String(newMaster),
                confirm == null ? "" : new String(confirm));
        if (!errors.isEmpty()) throw new AuthException(String.join(" ", errors));

        User u = users.findByUsername(username == null ? "" : username.trim())
                .orElseThrow(() -> new AuthException("Invalid recovery code"));
        if (u.getRecoveryWrappedKey() == null || recoveryCode == null || recoveryCode.isBlank()) {
            throw new AuthException("Invalid recovery code");
        }
        byte[] kekR = kds.deriveKeyFromRecoveryCode(recoveryCode.trim(), u.getRecoverySalt());
        byte[] vaultKey;
        try {
            vaultKey = EncryptionService.unwrapKey(u.getRecoveryWrappedKey(), kekR);
        } catch (RuntimeException e) {
            throw new AuthException("Invalid recovery code");
        } finally {
            Arrays.fill(kekR, (byte) 0);
        }
        byte[] pwSalt = hasher.generateSalt();
        byte[] hash = hasher.hash(newMaster, pwSalt);
        byte[] wrapSalt = kds.generateSalt();
        byte[] kek = kds.deriveKeyFromMasterPassword(newMaster, wrapSalt);
        byte[] wrapped;
        try { wrapped = EncryptionService.wrapKey(vaultKey, kek); }
        finally { Arrays.fill(kek, (byte) 0); Arrays.fill(vaultKey, (byte) 0); }

        users.updateCredentials(u.getId(), hash, pwSalt, u.getKdfParams(), wrapped, wrapSalt);
        loginAttempts.recordSuccessfulLogin(u.getId());
    }

    /** Change master password while logged in (vault key is re-wrapped, data unchanged). */
    public void changeMasterPassword(long userId, char[] current, char[] newMaster, char[] confirm) {
        List<String> errors = PasswordValidator.validateMasterPassword(
                newMaster == null ? "" : new String(newMaster),
                confirm == null ? "" : new String(confirm));
        if (!errors.isEmpty()) throw new AuthException(String.join(" ", errors));
        User u = users.findById(userId).orElseThrow(() -> AuthException.invalidCredentials());
        if (current == null || !hasher.verify(current, u.getPasswordSalt(), u.getPasswordHash())) {
            throw AuthException.invalidCredentials();
        }
        byte[] vaultKey = unwrapWithMaster(u, current);
        if (vaultKey == null) throw AuthException.invalidCredentials();

        byte[] pwSalt = hasher.generateSalt();
        byte[] hash = hasher.hash(newMaster, pwSalt);
        byte[] wrapSalt = kds.generateSalt();
        byte[] kek = kds.deriveKeyFromMasterPassword(newMaster, wrapSalt);
        byte[] wrapped;
        try { wrapped = EncryptionService.wrapKey(vaultKey, kek); }
        finally { Arrays.fill(kek, (byte) 0); Arrays.fill(vaultKey, (byte) 0); }
        users.updateCredentials(userId, hash, pwSalt, u.getKdfParams(), wrapped, wrapSalt);
    }

    /** Re-authentication before revealing a credential password. */
    public boolean verifyMasterPassword(long userId, char[] master) {
        if (master == null) return false;
        return users.findById(userId)
                .map(u -> hasher.verify(master, u.getPasswordSalt(), u.getPasswordHash()))
                .orElse(false);
    }

    // ------------------------------------------------------------------ session

    public void logout() { vaultKeys.clearAll(); }

    /** Full wipe: deletes the account and (via FK cascade) every credential. Irreversible. */
    public void wipeVault() {
        users.deleteAll();
        vaultKeys.clearAll();
    }

    // ----------------------------------------------------------------- settings

    public SecurityRecord getSecurity(long userId) {
        return security.findByUserId(userId).orElseThrow();
    }

    public void saveSettings(long userId, boolean otpEnabled, int lockoutLongHours,
                             int autoLockMinutes, int otpExpiryMinutes) {
        SecurityRecord r = getSecurity(userId);
        r.setOtpEnabled(otpEnabled);
        r.setLockoutLongHours(lockoutLongHours == 24 ? 24 : 12);
        r.setAutoLockMinutes(Math.max(1, autoLockMinutes));
        security.save(r);
        security.setSetting("otp_expiry_minutes", String.valueOf(Math.max(1, otpExpiryMinutes)));
        otpService.setExpiryMinutes(Math.max(1, otpExpiryMinutes));
    }

    public int getOtpExpiryMinutes() {
        try { return Integer.parseInt(security.getSetting("otp_expiry_minutes", "5")); }
        catch (Exception e) { return 5; }
    }
}
