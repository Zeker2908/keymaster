package ru.zeker.keymaster.exception;

import lombok.Getter;

@Getter
public class OAuth2Exception extends RuntimeException {

    private final OAuth2ErrorCode error;

    public OAuth2Exception(OAuth2ErrorCode error) {
        this(error, error.getDefaultDescription(), null);
    }

    public OAuth2Exception(OAuth2ErrorCode error, Throwable cause) {
        this(error, error.getDefaultDescription(), cause);
    }

    public OAuth2Exception(OAuth2ErrorCode error, String description) {
        this(error, description, null);
    }

    public OAuth2Exception(OAuth2ErrorCode error, String description, Throwable cause) {
        super(description != null ? description : error.getDefaultDescription(), cause);
        this.error = error;
    }

    public boolean hasError(OAuth2ErrorCode expected) {
        return error == expected;
    }
}
