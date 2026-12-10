package com.passwordmanager.authentication;

import com.passwordmanager.database.SecurityRecord;
import com.passwordmanager.database.SecurityRepository;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

/**
 * Brute-force lockout policy, persisted in the {@code security} table so restarts
 * cannot bypass it:
 * <ul>
 *   <li>3 failed attempts → 45-second lock (level 1)</li>
 *   <li>(after that lock expires) next 3 failed attempts → long lock (level 2) of
 *       {@code lockout_long_hours} (default 12h, configurable 12h/24h in Settings)</li>
 *   <li>a successful login resets all counters</li>
 * </ul>
 * Limitation: an attacker with write access to the local DB file could tamper with
 * these counters. Lockout is a deterrent; AES-GCM encryption is the real protection.
 * A {@link Clock} is injected so tests can simulate time without sleeping.
 */
public class LoginAttemptManager {
    static final int MAX_ATTEMPTS = 3;
    static final Duration SHORT_LOCK = Duration.ofSeconds(45);

    private final SecurityRepository securityRepo;
    private final Clock clock;

    public LoginAttemptManager(SecurityRepository securityRepo, Clock clock) {
        this.securityRepo = securityRepo;
        this.clock = clock;
    }

    public boolean isLocked(long userId) {
        return remainingLock(userId).isPresent();
    }

    public Optional<Duration> remainingLock(long userId) {
        SecurityRecord r = load(userId);
        Instant until = r.getLockUntil();
        if (until == null) return Optional.empty();
        Duration d = Duration.between(clock.instant(), until);
        return d.isNegative() || d.isZero() ? Optional.empty() : Optional.of(d);
    }

    /** Records a failed attempt; applies short/long lock when the threshold is hit. */
    public void recordFailedAttempt(long userId) {
        SecurityRecord r = load(userId);
        int attempts = r.getFailedAttempts() + 1;
        if (attempts >= MAX_ATTEMPTS) {
            Instant now = clock.instant();
            if (r.getLockLevel() >= 1) {
                r.setLockLevel(2);
                r.setLockUntil(now.plus(Duration.ofHours(r.getLockoutLongHours())));
            } else {
                r.setLockLevel(1);
                r.setLockUntil(now.plus(SHORT_LOCK));
            }
            r.setFailedAttempts(0);
        } else {
            r.setFailedAttempts(attempts);
        }
        securityRepo.save(r);
    }

    /** Successful login resets counters, level and lock. */
    public void recordSuccessfulLogin(long userId) {
        SecurityRecord r = load(userId);
        r.setFailedAttempts(0);
        r.setLockLevel(0);
        r.setLockUntil(null);
        securityRepo.save(r);
    }

    private SecurityRecord load(long userId) {
        return securityRepo.findByUserId(userId)
                .orElseThrow(() -> new IllegalStateException("Security record missing for user " + userId));
    }
}
