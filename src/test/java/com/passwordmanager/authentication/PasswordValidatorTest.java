package com.passwordmanager.authentication;

import org.junit.jupiter.api.Test;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

class PasswordValidatorTest {
    @Test void validSignupHasNoErrors() {
        assertTrue(PasswordValidator.validateSignUp("alice", "Master1!", "Master1!",
                "alice@example.com", "+12345678901").isEmpty());
    }
    @Test void blankUsernameRejected() {
        assertFalse(PasswordValidator.validateSignUp("", "Master1!", "Master1!",
                "a@b.com", "").isEmpty());
    }
    @Test void shortPasswordRejected() {
        assertTrue(PasswordValidator.validateMasterPassword("Ab1!", "Ab1!").stream()
                .anyMatch(e -> e.contains("at least 8")));
    }
    @Test void missingUppercaseDigitSpecialRejected() {
        assertEquals(3, PasswordValidator.validateMasterPassword("abcdefgh", "abcdefgh").size());
    }
    @Test void mismatchedConfirmRejected() {
        assertTrue(PasswordValidator.validateMasterPassword("Master1!", "Master2!").stream()
                .anyMatch(e -> e.contains("do not match")));
    }
    @Test void invalidEmailRejected() {
        assertFalse(PasswordValidator.validateSignUp("alice", "Master1!", "Master1!",
                "not-an-email", "").stream().filter(e -> e.contains("email")).toList().isEmpty());
    }
    @Test void phoneRules() {
        assertTrue(PasswordValidator.validateSignUp("alice", "Master1!", "Master1!",
                "a@b.com", "").isEmpty()); // optional
        assertFalse(PasswordValidator.validateSignUp("alice", "Master1!", "Master1!",
                "a@b.com", "123").isEmpty()); // too short
        assertTrue(PasswordValidator.validateSignUp("alice", "Master1!", "Master1!",
                "a@b.com", "123456789012345").isEmpty()); // 15 digits ok
        assertFalse(PasswordValidator.validateSignUp("alice", "Master1!", "Master1!",
                "a@b.com", "1234567890123456").isEmpty()); // 16 too many
    }
    @Test void eachRuleReportedIndividually() {
        List<String> e = PasswordValidator.validateMasterPassword("abcdefgh", "abcdefgh");
        assertTrue(e.stream().anyMatch(x -> x.contains("uppercase")));
        assertTrue(e.stream().anyMatch(x -> x.contains("digit")));
        assertTrue(e.stream().anyMatch(x -> x.contains("special")));
    }
}
