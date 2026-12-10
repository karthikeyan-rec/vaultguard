package com.passwordmanager.utils;

import java.util.regex.Pattern;

/**
 * Input validation utilities.
 * All methods are static and stateless.
 */
public final class InputValidator {
    private static final Pattern EMAIL_PATTERN = Pattern.compile(
            "^[A-Za-z0-9+_.-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}$"
    );
    private static final Pattern PHONE_PATTERN = Pattern.compile(
            "^\\+?\\d{10,15}$"
    );

    private InputValidator() {}

    public static boolean isBlank(String s) {
        return s == null || s.trim().isEmpty();
    }

    public static boolean isValidEmail(String email) {
        return email != null && EMAIL_PATTERN.matcher(email).matches();
    }

    public static boolean isValidPhone(String phone) {
        if (phone == null || phone.trim().isEmpty()) {
            return true; // phone is optional
        }
        return PHONE_PATTERN.matcher(phone.trim()).matches();
    }
}