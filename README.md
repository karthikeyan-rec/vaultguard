# Personal Password Manager

Single-user desktop password manager (Java 17+ / Swing / SQLite). All credentials are
encrypted at rest with AES-256-GCM under a random 256-bit **Vault Key** that exists in
memory only while you are logged in.

## Run

Prerequisite: JDK 17+ and Maven 3.9+ on `PATH`.

```bash
mvn clean package
java -jar target/password-manager-1.0.0.jar
```

The database is created on first run as `password_manager.db` in the working directory
(override with `-Dvault.db=<path>`). First run opens **Sign Up**; every later run opens
**Login** (sign-up is disabled once the single account exists — no hardcoded credentials).

## Test

```bash
mvn clean test
```

JUnit 5 tests run against temporary SQLite files with an injected mutable `Clock`
(lockout/OTP timing is simulated, never slept through). Coverage: validators, hashing,
encrypt/decrypt round-trip, tamper & AAD-transplant rejection, nonce uniqueness,
registration, generic login errors, 45s → 12h/24h lockout, lockout persistence across a
simulated restart, OTP success/expired/wrong/attempt-limit/single-use, credential
CRUD/search/filter, recovery-code reset (vault survives), DB persistence after reopen.

## Architecture

Layers are strictly separated (UI → service → repository; no SQL outside repositories,
no UI code in services):

```
app/Main
model/{User, Credential}
authentication/{AuthenticationService, PasswordValidator, OTPService, LoginAttemptManager,
               OTPDeliveryProvider, ConsoleOTPProvider (dev), SmtpOTPProvider (stub)}
security/{PasswordHasher, KeyDerivationService, EncryptionService, VaultKeyManager}
manager/CredentialManager
database/{DatabaseConnection, UserRepository, CredentialRepository, SecurityRepository, SecurityRecord}
ui/{Theme, App, SignupFrame, LoginFrame, OtpFrame, DashboardFrame, AddCredentialFrame,
    EditCredentialFrame, ViewCredentialFrame, SettingsFrame, ForgotPasswordFrame, CredentialForm}
utils/InputValidator
```

## Security design

- **Master password:** never stored. Only a PBKDF2-HMAC-SHA256 hash (600,000 iterations,
  random 16-byte salt, constant-time verify) is kept.
- **Vault Key:** random 256-bit key generated at sign-up. It is *wrapped* (AES-256-GCM
  encrypted) twice: once under a KEK derived from the master password (separate salt),
  once under a KEK derived from the one-time **Recovery Code** shown once at sign-up
  (separate salt). Only wrapped copies are stored. The key lives in memory only while
  logged in (`char[]`/`byte[]`, zeroed on logout/auto-lock).
- **Credentials:** AES-256-GCM, one fresh random 12-byte nonce per record, with
  `userId:credentialId` as GCM associated data — ciphertext cannot be moved between
  rows or accounts. A tampered record fails decryption.
- **Forgot password:** enter the Recovery Code + a new master password. The vault key is
  unwrapped with the recovery-derived KEK and re-wrapped under the new master password —
  vault data survives, and recovery never bypasses encryption. Without the Recovery Code
  the only option is an explicit, double-confirmed **vault wipe**.
- **Lockout:** 3 failed attempts → 45 s lock; the next 3 failures → long lock
  (12 h default, 24 h selectable in Settings). Counters/level/expiry are persisted in the
  `security` table, so restarts do not bypass them; the login screen shows a live
  countdown and disables the button. *Limitation:* someone with write access to the local
  DB file could tamper with these counters — lockout is a deterrent; encryption is the
  real protection.
- **OTP (optional second factor, Settings toggle):** 6-digit `SecureRandom` codes,
  configurable expiry (default 5 min), max 3 attempts then invalidated, single-use.
  Only a salted SHA-256 hash is stored; comparison is constant-time.
  Delivery is via `OTPDeliveryProvider`. **Honest status:** the shipped provider is
  `ConsoleOTPProvider` (dev mode — prints the code to stdout, clearly labelled).
  `SmtpOTPProvider` is a stub that throws `UnsupportedOperationException`; email/SMS is
  **not** implemented or tested in this build. Plug in a real provider to enable it.
- **Reveal/Copy:** viewing a password requires re-entering the master password; Copy puts
  it on the clipboard and auto-clears it after ~20 s (only if still unchanged).
  Delete asks for confirmation. Dashboard auto-locks after configurable inactivity.
- Secrets are never logged. Errors shown to the user are friendly, without stack traces.

## Database (SQLite, foreign keys ON, schema-versioned via `meta` table)

- `users(id, username UNIQUE, password_hash, password_salt, kdf_params, wrapped_vault_key, wrapped_key_salt, recovery_wrapped_key, recovery_salt, email, phone, created_at)`
- `credentials(id, user_id FK ON DELETE CASCADE, website_name, website_url, account_username, encrypted_password, nonce, category, notes, created_at, updated_at)`
- `security(user_id FK, failed_attempts, lock_level, lock_until, otp_enabled, otp_hash, otp_expiry, otp_attempts, lockout_long_hours, auto_lock_minutes)`

## Known limitations

- **OTP email/SMS delivery is not implemented** (see above) — in dev mode codes appear on
  the console.
- The GUI was **not launched interactively** during automated verification (headless CI);
  all logic is covered by unit/integration tests, and the Swing screens compile against
  those services. Run the JAR locally to click through the UI.
- Single-user, single-device, local SQLite file only — no sync, no sharing, no browser
  autofill.
- Passwords decrypted for display are held as `String` (unavoidable for Swing text fields
  and the clipboard); key material is `byte[]` and zeroed promptly.
- Lockout counters live in the same DB file an attacker could edit (see Security design).
