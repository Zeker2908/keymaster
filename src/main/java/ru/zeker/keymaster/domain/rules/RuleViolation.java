package ru.zeker.keymaster.domain.rules;

import java.util.Objects;

public record RuleViolation(Code code, String location, String message) {

    public RuleViolation {
        Objects.requireNonNull(code, "code");
        Objects.requireNonNull(location, "location");
        Objects.requireNonNull(message, "message");
    }

    public enum Code {
        TOO_MANY_ROLES,
        TOO_MANY_RULES_FOR_ROLE,
        TOO_MANY_PUBLIC_RULES,
        TOO_MANY_TOTAL_RULES,
        PATH_TOO_LONG,
        EMPTY_ROLE,
        DUPLICATE_ROLE,
        DUPLICATE_RULE,
        NO_ROLE_RULES,
        PUBLIC_PROTECTED_PATH
    }
}
