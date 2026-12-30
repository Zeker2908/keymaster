package ru.zeker.keymaster.exception;

import lombok.Getter;
import lombok.RequiredArgsConstructor;

@Getter
@RequiredArgsConstructor
public enum ErrorCode {

    PRINCIPAL_ALREADY_EXISTS(409, "Principal already exists"),
    UNKNOWN_ROLE(400, "Unknown role"),
    ROLE_FORBIDDEN(400, "Role is not allowed for API clients"),
    PASSWORD_POLICY_VIOLATION(400, "Password does not meet the policy"),
    SERVICE_OVERLOADED(503, "Service capacity exceeded"),
    UNAUTHORIZED(401, "Authentication required"),
    INVALID_CREDENTIALS(401, "Invalid login or password"),
    INVALID_REFRESH_TOKEN(401, "Invalid refresh token"),
    FORBIDDEN(403, "Admin role required"),
    ROLE_NOT_DELEGATED(403, "Role is not delegated"),
    LOGIN_ALREADY_EXISTS(409, "Login already exists"),
    USER_NOT_FOUND(404, "User not found"),
    CLIENT_NOT_FOUND(404, "Client not found"),
    PRINCIPAL_NOT_FOUND(404, "Principal not found"),
    ROLE_NOT_FOUND(404, "Role not found"),
    LAST_ADMIN(409, "Cannot revoke the last active administrator role"),
    ROLE_NOT_REVOCABLE(409, "Role cannot be revoked"),
    ROLE_ALREADY_EXISTS(409, "Role already exists"),
    INVALID_RULE(400, "Invalid rule"),
    RULE_NOT_FOUND(404, "Rule not found"),
    SERVICE_NOT_FOUND(404, "Service not found"),
    RULE_ALREADY_EXISTS(409, "Rule already exists"),
    RULE_PROTECTED(409, "Rule is protected"),
    ROLE_PROTECTED(409, "Role rules are protected"),
    DELEGATION_CHAIN(409, "Role delegation chains are not allowed"),
    DELEGATION_UNSAFE(409, "Role delegation would grant access to the admin API"),
    RULES_UNAVAILABLE(503, "Rules are temporarily unavailable"),
    KEY_DECRYPTION_FAILED(500, "Unable to decrypt key"),
    KEY_SCHEDULE_CONFLICT(409, "Signing key schedule conflicts with an existing key"),
    JWK_UNAVAILABLE(503, "JWKS is temporarily unavailable"),
    KEY_NOT_FOUND(404, "Signing key not found"),
    KEY_SUCCESSOR_EXISTS(409, "Signing key successor already exists"),
    KEY_NO_READY_SUCCESSOR(409, "No ready signing key successor"),
    KEY_ALGORITHM_NOT_ALLOWED(400, "Signing key algorithm is not allowed"),
    KEY_INVALID_SCHEDULE(400, "Invalid signing key schedule"),
    SIGNING_UNAVAILABLE(503, "Signing key unavailable"),
    INVALID_TOTP_CODE(401, "Invalid verification code"),
    INVALID_LOGIN_CHALLENGE(401, "Invalid or expired login challenge"),
    TOTP_ALREADY_ENABLED(409, "TOTP is already enabled"),
    TOTP_NOT_ENABLED(409, "TOTP is not enabled"),
    TOTP_NOT_PENDING(409, "TOTP setup has not been started"),
    TOO_MANY_REQUESTS(429, "Too many requests, try later"),
    INTERNAL_SERVER_ERROR(500, "Internal server error");

    private final int status;
    private final String defaultMessage;
}
