package ru.zeker.keymaster.domain;

public enum RevokedReason {
    LOGOUT,
    REUSE,
    PASSWORD_CHANGED,
    USER_DISABLED,
    SESSION_LIMIT,
    ADMIN,
    TOTP_CHANGED
}
