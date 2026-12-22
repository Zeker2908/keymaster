package ru.zeker.keymaster.exception;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import ru.zeker.keymaster.domain.Consts;
import ru.zeker.keymaster.exception.dto.OAuth2ErrorResponse;

@ApplicationScoped
public class OAuth2ErrorResponseFactory {

    private static final String WWW_AUTHENTICATE_VALUE = "Basic realm=\"keymaster\", charset=\"UTF-8\"";
    private static final String RETRY_AFTER_SECONDS = "30";

    public Response create(OAuth2ErrorCode code, String description) {
        Response.ResponseBuilder builder = Response.status(code.getStatus())
                .type(MediaType.APPLICATION_JSON_TYPE)
                .header(HttpHeaders.CACHE_CONTROL, Consts.NO_STORE)
                .header("Pragma", "no-cache");

        switch (code) {
            case INVALID_CLIENT -> builder.header(HttpHeaders.WWW_AUTHENTICATE, WWW_AUTHENTICATE_VALUE);
            case TEMPORARILY_UNAVAILABLE -> builder.header("Retry-After", RETRY_AFTER_SECONDS);
            default -> { }
        }

        return builder.entity(new OAuth2ErrorResponse(code.getWireCode(), description, null)).build();
    }
}
