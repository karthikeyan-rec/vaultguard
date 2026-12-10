package com.passwordmanager.authentication;

import com.passwordmanager.utils.InputValidator;
import java.util.ArrayList;
import java.util.List;

/**
 * Validates sign-up input against the rules:
 * - username non-empty
 * - password >= 8 chars, at least 1 uppercase, 1 digit, 1 special
 * - password and confirm match
 * - valid email
 * - phone 10-15 digits (optional leading +); phone itself is optional
 */
public final class PasswordValidator {
    private PasswordValidator() {}

    /** Password-strength rules only (used for reset / change-master flows). */
    public static List<String> validateMasterPassword(String password, String confirm) {
        List<String> errors = new ArrayList<>();
        if (InputValidator.isBlank(password)) {
            errors.add("Master password is required.");
        } else {
            if (password.length() < 8) errors.add("Master password must be at least 8 characters long.");
            if (!password.matches(".*[A-Z].*")) errors.add("Master password must contain at least one uppercase letter.");
            if (!password.matches(".*\\d.*")) errors.add("Master password must contain at least one digit.");
            if (!password.matches(".*[^A-Za-z0-9].*")) errors.add("Master password must contain at least one special character.");
        }
        if (password != null && confirm != null && !password.equals(confirm)) {
            errors.add("Passwords do not match.");
        }
        return errors;
    }

    public static List<String> validateSignUp(String username, String password, String confirm,
                                               String email, String phone) {
        List<String> errors = new ArrayList<>();

        if (InputValidator.isBlank(username)) {
            errors.add("Username is required.");
        }
        if (InputValidator.isBlank(password)) {
            errors.add("Master password is required.");
        } else {
            if (password.length() < 8) {
                errors.add("Master password must be at least 8 characters long.");
            }
            if (!password.matches(".*[A-Z].*")) {
                errors.add("Master password must contain at least one uppercase letter.");
            }
            if (!password.matches(".*\\d.*")) {
                errors.add("Master password must contain at least one digit.");
            }
            if (!password.matches(".*[^A-Za-z0-9].*")) {
                errors.add("Master password must contain at least one special character.");
            }
        }
        if (password != null && confirm != null && !password.equals(confirm)) {
            errors.add("Passwords do not match.");
        }
        if (!InputValidator.isValidEmail(email)) {
            errors.add("A valid email is required.");
        }
        if (!InputValidator.isValidPhone(phone)) {
            errors.add("Phone must contain 10-15 digits (optional leading +).");
        }

        return errors;
    }
}