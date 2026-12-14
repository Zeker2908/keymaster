package ru.zeker.keymaster.domain.rules;

import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/**
 * HTTP-метод правила. {@code *} означает любой метод.
 * Методы приводятся к верхнему регистру, как в конфигурации гейтвея,
 * и ограничены набором, который допускает CHECK в БД.
 */
public final class RuleMethod {

    public static final String ANY_VALUE = "*";
    public static final RuleMethod ANY = new RuleMethod(true, ANY_VALUE);

    private static final Set<String> SUPPORTED = Set.of(
            ANY_VALUE, "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS");

    private final boolean any;
    private final String value;

    private RuleMethod(boolean any, String value) {
        this.any = any;
        this.value = value;
    }

    public static RuleMethod parse(String method) {
        String normalized = normalize(method);
        return ANY_VALUE.equals(normalized) ? ANY : new RuleMethod(false, normalized);
    }

    /**
     * Проверяет, что значение является HTTP-токеном из поддерживаемого набора,
     * и приводит его к верхнему регистру.
     * Значение {@code *} допустимо и означает «любой метод».
     */
    public static String normalize(String method) {
        if (method == null) {
            throw RulePatternException.invalidMethod(null, "must not be null");
        }
        if (method.isEmpty()) {
            throw RulePatternException.invalidMethod(method, "must not be empty");
        }
        for (int i = 0; i < method.length(); i++) {
            if (!isTokenChar(method.charAt(i))) {
                throw RulePatternException.invalidMethod(method, "must be a valid HTTP token");
            }
        }

        String normalized = method.toUpperCase(Locale.ROOT);
        if (!SUPPORTED.contains(normalized)) {
            throw RulePatternException.invalidMethod(method,
                    "must be one of *, GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS");
        }
        return normalized;
    }

    public boolean isAny() {
        return any;
    }

    public boolean matches(String method) {
        return any || value.equals(method);
    }

    public String value() {
        return value;
    }

    @Override
    public boolean equals(Object other) {
        if (this == other) {
            return true;
        }
        return other instanceof RuleMethod that && any == that.any && value.equals(that.value);
    }

    @Override
    public int hashCode() {
        return Objects.hash(any, value);
    }

    @Override
    public String toString() {
        return value;
    }

    private static boolean isTokenChar(char c) {
        return switch (c) {
            case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~' -> true;
            default -> c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z';
        };
    }
}
