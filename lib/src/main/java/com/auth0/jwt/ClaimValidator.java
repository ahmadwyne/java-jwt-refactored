package com.auth0.jwt;

import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Map.Entry;

/**
 * Validates claim values used when building a JWT.
 * Extracted from JWTCreator.Builder — Extract Class refactoring.
 */
class ClaimValidator {

    private ClaimValidator() {}

    static boolean validatePayload(Map<String, ?> payload) {
        for (Map.Entry<String, ?> entry : payload.entrySet()) {
            String key = entry.getKey();
            if (key == null) {
                throw new IllegalArgumentException("The Custom Claim's name can't be null.");
            }
            Object value = entry.getValue();
            if (value instanceof List && !validateClaim((List<?>) value)) {
                return false;
            } else if (value instanceof Map && !validateClaim((Map<?, ?>) value)) {
                return false;
            } else if (!isSupportedType(value)) {
                return false;
            }
        }
        return true;
    }

    static boolean validateClaim(Map<?, ?> map) {
        // do not accept null values in maps
        for (Entry<?, ?> entry : map.entrySet()) {
            Object value = entry.getValue();
            if (!isSupportedType(value)) {
                return false;
            }
            if (!(entry.getKey() instanceof String)) {
                return false;
            }
        }
        return true;
    }

    static boolean validateClaim(List<?> list) {
        // accept null values in list
        for (Object object : list) {
            if (!isSupportedType(object)) {
                return false;
            }
        }
        return true;
    }

    static boolean isSupportedType(Object value) {
        if (value instanceof List) {
            return validateClaim((List<?>) value);
        } else if (value instanceof Map) {
            return validateClaim((Map<?, ?>) value);
        } else {
            return isBasicType(value);
        }
    }

    static boolean isBasicType(Object value) {
        if (value == null) {
            return true;
        }
        Class<?> c = value.getClass();
        if (c.isArray()) {
            return c == Integer[].class || c == Long[].class || c == String[].class;
        }
        return c == String.class || c == Integer.class || c == Long.class || c == Double.class
                || c == Date.class || c == Instant.class || c == Boolean.class;
    }
}
