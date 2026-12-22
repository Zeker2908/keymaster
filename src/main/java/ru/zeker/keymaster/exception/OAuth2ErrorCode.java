package ru.zeker.keymaster.exception;

import lombok.Getter;
import lombok.RequiredArgsConstructor;

@Getter
@RequiredArgsConstructor
public enum OAuth2ErrorCode {
    INVALID_REQUEST("invalid_request", 400, "The request is malformed or missing a required parameter"),
    INVALID_CLIENT("invalid_client", 401, "Client authentication failed"),
    INVALID_GRANT("invalid_grant", 400, "The provided grant or refresh token is invalid"),
    UNAUTHORIZED_CLIENT("unauthorized_client", 400, "Client is not authorized to use this grant type"),
    UNSUPPORTED_GRANT_TYPE("unsupported_grant_type", 400, "Unsupported grant type"),
    INVALID_SCOPE("invalid_scope", 400, "The requested scope is invalid"),
    SERVER_ERROR("server_error", 500, "Server error"),
    TEMPORARILY_UNAVAILABLE("temporarily_unavailable", 503, "Temporarily unavailable");

    private final String wireCode;
    private final int status;
    private final String defaultDescription;
}
