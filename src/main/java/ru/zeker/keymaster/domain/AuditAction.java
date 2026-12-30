package ru.zeker.keymaster.domain;

import lombok.RequiredArgsConstructor;

@RequiredArgsConstructor
public enum AuditAction {
    USER_CREATED("user.created"),
    CLIENT_CREATED("client.created"),
    CLIENT_SECRET_ROTATED("client.secret_rotated"),
    USER_DISABLED("user.disabled"),
    USER_ENABLED("user.enabled"),
    CLIENT_DISABLED("client.disabled"),
    CLIENT_ENABLED("client.enabled"),
    ROLE_CREATED("role.created"),
    ROLE_ASSIGNED("role.assigned"),
    ROLE_REVOKED("role.revoked"),
    DELEGATION_ADDED("delegation.added"),
    DELEGATION_REMOVED("delegation.removed"),
    ROLE_RULE_ADDED("role_rule.added"),
    ROLE_RULE_REMOVED("role_rule.removed"),
    PUBLIC_RULE_ADDED("public_rule.added"),
    PUBLIC_RULE_REMOVED("public_rule.removed"),
    KEY_CREATED("key.created"),
    KEY_RESCHEDULED("key.rescheduled"),
    KEY_REVOKED("key.revoked"),
    KEY_PROMOTED("key.promoted"),
    KEY_REENCRYPTED("key.reencrypted"),
    CREDENTIALS_CHANGED_AT("credentials.changed_at"),
    TOTP_ENABLED("totp.enabled"),
    TOTP_DISABLED("totp.disabled"),
    TOTP_RESET("totp.reset"),
    TOTP_RECOVERY_USED("totp.recovery_used"),
    TOTP_RECOVERY_REGENERATED("totp.recovery_regenerated");

    private final String code;

    public String code() {
        return code;
    }
}
