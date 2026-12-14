package ru.zeker.keymaster.domain;

import lombok.RequiredArgsConstructor;

@RequiredArgsConstructor
public enum AuditAction {
    USER_CREATED("user.created"),
    USER_DISABLED("user.disabled"),
    USER_ENABLED("user.enabled"),
    ROLE_CREATED("role.created"),
    ROLE_ASSIGNED("role.assigned"),
    ROLE_REVOKED("role.revoked"),
    ROLE_RULE_ADDED("role_rule.added"),
    ROLE_RULE_REMOVED("role_rule.removed"),
    PUBLIC_RULE_ADDED("public_rule.added"),
    PUBLIC_RULE_REMOVED("public_rule.removed"),
    KEY_CREATED("key.created"),
    CREDENTIALS_CHANGED_AT("credentials.changed_at");

    private final String code;

    public String code() {
        return code;
    }
}
