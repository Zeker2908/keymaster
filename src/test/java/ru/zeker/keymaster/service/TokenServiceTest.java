package ru.zeker.keymaster.service;

import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.exception.ErrorCode;
import ru.zeker.keymaster.exception.KeyMasterException;
import ru.zeker.keymaster.exception.OAuth2ErrorCode;
import ru.zeker.keymaster.exception.OAuth2Exception;
import ru.zeker.keymaster.exception.TooManyRequestsException;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;

class TokenServiceTest {

    @Test
    void preservesOAuthError() {
        OAuth2Exception original = new OAuth2Exception(OAuth2ErrorCode.INVALID_CLIENT);

        assertSame(original, TokenService.toOAuthError(original));
    }

    @Test
    void preservesThrottlingError() {
        TooManyRequestsException original = new TooManyRequestsException(Duration.ofSeconds(5));

        assertSame(original, TokenService.toOAuthError(original));
    }

    @Test
    void mapsUnavailableKeyInfrastructureToTemporarilyUnavailable() {
        KeyMasterException failure = new KeyMasterException(ErrorCode.SIGNING_UNAVAILABLE);

        OAuth2Exception result = assertInstanceOf(OAuth2Exception.class, TokenService.toOAuthError(failure));

        assertSame(failure, result.getCause());
        assertSame(OAuth2ErrorCode.TEMPORARILY_UNAVAILABLE, result.getError());
    }

    @Test
    void mapsUnexpectedFailureToServerError() {
        IllegalStateException failure = new IllegalStateException("database is down");

        OAuth2Exception result = assertInstanceOf(OAuth2Exception.class, TokenService.toOAuthError(failure));

        assertSame(failure, result.getCause());
        assertSame(OAuth2ErrorCode.SERVER_ERROR, result.getError());
    }

    @Test
    void mapsInternalKeyMasterFailureToServerError() {
        KeyMasterException failure = new KeyMasterException(ErrorCode.KEY_DECRYPTION_FAILED);

        OAuth2Exception result = assertInstanceOf(OAuth2Exception.class, TokenService.toOAuthError(failure));

        assertSame(failure, result.getCause());
        assertSame(OAuth2ErrorCode.SERVER_ERROR, result.getError());
    }
}
