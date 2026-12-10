package com.passwordmanager.authentication;

import java.time.Duration;

/** Authentication failures shown to the user (never with stack traces or internals). */
public class AuthException extends RuntimeException {
    public AuthException(String message) { super(message); }

    /** Generic credential error — deliberately does not reveal which field was wrong. */
    public static AuthException invalidCredentials() {
        return new AuthException("Invalid username or password");
    }

    public static class AccountLocked extends AuthException {
        private final Duration remaining;
        public AccountLocked(Duration remaining) {
            super("Account is locked. Try again in " + format(remaining) + ".");
            this.remaining = remaining;
        }
        public Duration getRemaining() { return remaining; }
        private static String format(Duration d) {
            long s = Math.max(0, d.toSeconds());
            if (s >= 3600) return (s / 3600) + "h " + ((s % 3600) / 60) + "m";
            if (s >= 60) return (s / 60) + "m " + (s % 60) + "s";
            return s + "s";
        }
    }
}
